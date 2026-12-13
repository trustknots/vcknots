import base64
import hashlib
import json
import os
import subprocess
import sys
import unittest
import time
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keys import KeyStore, public_jwk
from repository import REPOSITORY_WIRE_VERSION, PortError, Repository, parse_json, json_text
from main import ABI, HERE, Binding, Host, Slice, Verifier, b64, b64url, encode, sign_jwt, unb64url


class VerifierTest(unittest.TestCase):
    def setUp(self):
        self.certificate = x509.load_pem_x509_certificate((HERE / "fixtures/issuer.pem").read_bytes())
        self.verifier = Verifier(self.certificate)
        self.disclosures = [b64url(encode(["salt", name, value])) for name, value in [("name", "Alice"), ("email", "private@example.com")]]
        self.header = {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(self.certificate.public_bytes(serialization.Encoding.DER))]}
        self.holder = ec.derive_private_key(4, ec.SECP256R1())
        claims = {"cnf": {"jwk": public_jwk(self.holder)}, "_sd": [b64url(hashlib.sha256(value.encode()).digest()) for value in self.disclosures]}
        self.jwt = sign_jwt(self.header, claims, ec.derive_private_key(2, ec.SECP256R1()))

    def token(self, disclosures=None, **changes):
        combined = self.jwt + "~" + "~".join(disclosures if disclosures is not None else self.disclosures[:1]) + "~"
        claims = {"nonce": self.verifier.nonce, "aud": "origin:" + self.verifier.origin, "iat": 1700000000,
                  "sd_hash": b64url(hashlib.sha256(combined.encode()).digest()), **changes}
        return combined + sign_jwt({"alg": "ES256", "typ": "kb+jwt"}, claims, self.holder)

    def test_accepts_only_requested_disclosure(self):
        self.assertEqual(self.verifier.verify_token(self.token()), {"name": "Alice"})
        with self.assertRaisesRegex(ValueError, "unexpected disclosed claims"):
            self.verifier.verify_token(self.token(self.disclosures))

    def test_rejects_bad_issuer_signature(self):
        header, payload, signature = self.jwt.split(".")
        damaged = bytearray(unb64url(signature))
        damaged[0] ^= 1
        self.jwt = header + "." + payload + "." + b64url(damaged)
        with self.assertRaises(InvalidSignature):
            self.verifier.verify_token(self.token())

    def test_rejects_uncommitted_disclosure(self):
        disclosure = b64url(encode(["salt", "name", "Mallory"]))
        with self.assertRaisesRegex(ValueError, "disclosure digest mismatch"):
            self.verifier.verify_token(self.token([disclosure]))

    def test_rejects_another_issuer(self):
        header, payload, signature = self.jwt.split(".")
        changed = json.loads(unb64url(header))
        changed["x5c"] = []
        self.jwt = b64url(encode(changed)) + "." + payload + "." + signature
        with self.assertRaisesRegex(ValueError, "unexpected issuer"):
            self.verifier.verify_token(self.token())

    def test_rejects_bearer_when_binding_required(self):
        bearer = self.token().rsplit("~", 1)[0] + "~"
        with self.assertRaisesRegex(ValueError, "expected a holder-bound SD-JWT"):
            self.verifier.verify_token(bearer)

    def test_rejects_wrong_nonce(self):
        with self.assertRaisesRegex(ValueError, "nonce mismatch"):
            self.verifier.verify_token(self.token(nonce="wrong"))

    def test_rejects_wrong_audience_and_hash(self):
        for field, value in [("aud", "https://other.example"), ("sd_hash", "wrong")]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "key-binding"):
                self.verifier.verify_token(self.token(**{field: value}))

    def test_rejects_bad_holder_signature(self):
        token = self.token()
        prefix, signature = token.rsplit(".", 1)
        damaged = bytearray(unb64url(signature))
        damaged[0] ^= 1
        with self.assertRaises(InvalidSignature):
            self.verifier.verify_token(prefix + "." + b64url(damaged))


class HostTest(unittest.TestCase):
    def test_binding_cancellation_during_key_generation_leaves_no_keys(self):
        binding = Binding.__new__(Binding)
        binding.host = Host(None, KeyStore(), None)
        binding.failures = []
        cancelled = Event()
        responses = []

        def respond(_, data):
            responses.append(parse_json(data.bytes()))
            return 1

        def export(private):
            result = public_jwk(private)
            cancelled.set()
            return result

        binding.lib = SimpleNamespace(wallet_is_cancelled=lambda _: cancelled.is_set(), python_response=respond)
        method = Slice.from_bytes(b"key_store.generate")
        request = Slice.from_bytes(encode({"input": {"algorithm": "ES256", "count": 2, "use": "credential_binding"}}))
        with patch("keys.public_jwk", side_effect=export):
            binding.invoke(0, method, request, None)
        for id in ("test-key-4", "test-key-5"):
            with self.assertRaises(PortError) as error:
                binding.host.output("key_store.sign", {"input": {
                    "id": id, "algorithm": "ES256", "message": b64(b"key batch"),
                }}, None)
            self.assertEqual(error.exception.code, "invalidated")
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["error"]["codes"], ["call_cancelled"])
        self.assertEqual(binding.failures, [])

    def test_binding_publishes_keys_only_after_delivering_response(self):
        for failure in ("encode", "allocation"):
            with self.subTest(failure=failure):
                binding = Binding.__new__(Binding)
                binding.host = Host(None, KeyStore(), None)
                binding.failures = []
                responses = []
                fail_allocation = failure == "allocation"

                def respond(_, data):
                    if fail_allocation:
                        return 0
                    responses.append(parse_json(data.bytes()))
                    return 1

                binding.lib = SimpleNamespace(wallet_is_cancelled=lambda _: 0, python_response=respond)
                method = Slice.from_bytes(b"key_store.generate")
                request = Slice.from_bytes(encode({"input": {"algorithm": "ES256", "count": 2, "use": "credential_binding"}}))
                def encode_response(response):
                    if failure == "encode" and "output" in response:
                        raise TypeError("injected response encoding failure")
                    return encode(response)

                def sign(id):
                    return binding.host.output("key_store.sign", {"input": {
                        "id": id, "algorithm": "ES256", "message": b64(b"key batch"),
                    }}, None)

                with patch("main.encode", side_effect=encode_response):
                    try:
                        binding.invoke(0, method, request, None)
                    except TypeError as error:
                        self.assertEqual(str(error), "injected response encoding failure")

                for id in ("test-key-4", "test-key-5"):
                    with self.assertRaises(PortError) as error:
                        sign(id)
                    self.assertEqual(error.exception.code, "invalidated")
                if failure == "encode":
                    self.assertIsInstance(binding.failures[0], TypeError)
                    self.assertEqual(responses[0]["error"]["codes"], ["internal"])
                else:
                    self.assertIsInstance(binding.failures[0], MemoryError)
                    self.assertEqual(responses, [])

                fail_allocation = False
                with patch("main.encode", wraps=encode) as encoder:
                    binding.invoke(0, method, request, None)
                    encoder.assert_called_once_with(responses[-1])
                self.assertEqual([ref["id"] for ref in responses[-1]["output"]], ["test-key-4", "test-key-5"])
                for ref in responses[-1]["output"]:
                    self.assertEqual(sign(ref["id"])["encoding"], "der")

    def test_key_batch_remains_unpublished_after_failure(self):
        host = Host(None, KeyStore(), None)
        spec = {"algorithm": "ES256", "use": "credential_binding"}

        def generate(count):
            return host.output("key_store.generate", {"input": {**spec, "count": count}}, None)

        def sign(id):
            return host.output("key_store.sign", {"input": {
                "id": id, "algorithm": "ES256", "message": b64(b"key batch"),
            }}, None)

        existing, = generate(1)
        with patch("keys.public_jwk", side_effect=[existing["public"], ValueError("injected export failure")]) as export:
            with self.assertRaisesRegex(ValueError, "injected export failure"):
                generate(2)
            self.assertEqual(export.call_count, 2)
        for id in ("test-key-5", "test-key-6"):
            with self.assertRaises(PortError) as error:
                sign(id)
            self.assertEqual(error.exception.code, "invalidated")

        batch = generate(2)
        self.assertEqual(len(batch), 2)
        refs = [existing, *batch]
        self.assertEqual(len({ref["id"] for ref in refs}), len(refs))
        for ref in refs:
            signed = sign(ref["id"])
            self.assertEqual(signed["encoding"], "der")
            jwk = ref["public"]
            x, y = (int.from_bytes(unb64url(jwk[axis]), "big") for axis in ("x", "y"))
            public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
            public.verify(base64.b64decode(signed["signature"]), b"key batch", ec.ECDSA(hashes.SHA256()))

    def test_key_store_returns_der_and_deletes_keys(self):
        store = KeyStore()
        ref, = store.output("generate", {"algorithm": "ES256", "count": 1, "use": "credential_binding"})
        signature = store.output("sign", {"id": ref["id"], "algorithm": "ES256", "message": b64(b"message")})
        self.assertEqual(signature["encoding"], "der")
        store.keys[ref["id"]].public_key().verify(base64.b64decode(signature["signature"]), b"message", ec.ECDSA(hashes.SHA256()))
        store.output("delete", [ref["id"]])
        with self.assertRaises(PortError) as error:
            store.output("sign", {"id": ref["id"], "algorithm": "ES256", "message": b64(b"message")})
        self.assertEqual(error.exception.code, "invalidated")

    def test_key_store_allocation_retires_one_member_and_refuses_late_release(self):
        store = KeyStore()
        spec = {"algorithm": "ES256", "count": 2, "use": "credential_binding", "storage": None, "user_authentication": None}
        refs = store.output("allocate", {"id": "allocation", "spec": spec})
        self.assertEqual(store.output("allocate", {"id": "allocation", "spec": {**spec, "storage": []}}), refs)
        other, = store.output("allocate", {"id": "other", "spec": {**spec, "count": 1}})
        def sign(id):
            return store.output("sign", {"id": id, "algorithm": "ES256", "message": b64(b"allocation")})
        def refused(method, input, code):
            with self.assertRaises(PortError) as error:
                store.output(method, input)
            self.assertEqual(error.exception.code, code)
        refused("allocate", {"id": "allocation", "spec": {**spec, "count": 3}}, "internal")
        refused("delete", [refs[0]["id"]], "internal")
        refused("retire", {"id": "allocation", "key_id": other["id"]}, "internal")
        store.output("retire", {"id": "allocation", "key_id": refs[0]["id"]})
        store.output("retire", {"id": "allocation", "key_id": refs[0]["id"]})
        refused("sign", {"id": refs[0]["id"], "algorithm": "ES256", "message": b64(b"allocation")}, "invalidated")
        refused("release", {"id": "allocation"}, "internal")
        self.assertEqual(sign(refs[1]["id"])["encoding"], "der")
        self.assertEqual(sign(other["id"])["encoding"], "der")
        refused("allocate", {"id": "allocation", "spec": spec}, "invalidated")
        store.output("release", {"id": "other"})
        refused("sign", {"id": other["id"], "algorithm": "ES256", "message": b64(b"allocation")}, "invalidated")
        store.output("release", {"id": "never-allocated"})
        refused("allocate", {"id": "never-allocated", "spec": spec}, "invalidated")
        self.assertEqual(store.output("capabilities", {}), {"key_store_version": "1.0.0"})

    def test_stdio_returns_internal_and_stays_alive_after_unexpected_error(self):
        requests = [{"method": "repository.get", "request": {"repository_version": REPOSITORY_WIRE_VERSION, "input": {"id": "credential"}}}, {"cancelled": False},
                    {"method": "repository.list", "request": {"repository_version": REPOSITORY_WIRE_VERSION, "input": {}}}, {"cancelled": False}]
        backend = """import repository
class FaultRepository(repository.Repository):
    def _output(self, method, input, cancelled):
        if method == "get":
            raise TypeError("backend fault")
        return super()._output(method, input, cancelled)
repository.Repository = FaultRepository
repository.serve()
"""
        result = subprocess.run([sys.executable, "-c", backend], cwd=HERE, input=b"not-json\n" + b"\n".join(encode(request) for request in requests) + b"\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=True)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(replies[0]["error"]["codes"], ["internal"])
        self.assertIn("JSONDecodeError", replies[0]["error"]["message"])
        self.assertEqual(replies[2]["error"]["codes"], ["internal"])
        self.assertIn("TypeError", replies[2]["error"]["message"])
        self.assertEqual(replies[-1], {"output": []})


class CBindingTest(unittest.TestCase):
    def test_deadline_observed_through_c_token_in_record_loop(self):
        observed = Event()

        class DeadlineRepository(Repository):
            def output(self, method, input, cancelled=lambda: False):
                polls = 0
                def poll():
                    nonlocal polls
                    polls += 1
                    if method == "list" and polls > 1:
                        limit = time.monotonic() + 5
                        while not cancelled():
                            if time.monotonic() >= limit:
                                raise ValueError("C cancellation token did not observe the deadline")
                            time.sleep(0.001)
                        observed.set()
                        return True
                    return cancelled()
                return super().output(method, input, poll)

        repo = DeadlineRepository()
        record = json.loads((ABI / "testdata/credential-record.json").read_text())
        repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": {"records": [record], "issuance_id": "", "grant": {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}}})
        root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
        binding = Binding(os.environ.get("WALLET_LIBRARY_DIR", "/tmp/vcknots-host-python"), Host(repo, KeyStore(), root))
        wallet = None
        try:
            wallet, = binding.call(0, "open", {"repository_version": REPOSITORY_WIRE_VERSION, "ports": {"repository": "python", "keys": "python", "http": "python"}})
            error = binding.call(wallet, "credentials.list", {}, deadline_ms=int(time.time() * 1000) + 1000, expect_error="deadline_exceeded")
            self.assertTrue(observed.is_set(), "wallet_is_cancelled did not become nonzero inside the record loop")
            self.assertIn("deadline_exceeded", error["codes"])
        finally:
            if wallet is not None:
                binding.call(wallet, "release", {})
            binding.close()


class RepositoryVersionTest(unittest.TestCase):
    def test_holder_public_presence_and_immutability(self):
        fixture = json.loads((ABI / "testdata/credential-record.json").read_text())
        public = public_jwk(ec.derive_private_key(4, ec.SECP256R1()))
        grant = {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}
        def request(input):
            return {"repository_version": REPOSITORY_WIRE_VERSION, "input": input}
        for fault in ["missing", "private", "no handle"]:
            repo = Repository()
            record = json.loads(json.dumps(fixture))
            record["bound_key"] = "admitted"
            record["holder_public"] = dict(public)
            if fault == "missing":
                del record["holder_public"]
            elif fault == "private":
                record["holder_public"]["d"] = "private"
            else:
                record["bound_key"] = ""
            with self.subTest(fault=fault), self.assertRaises(PortError):
                repo.output("add", request({"records": [record], "grant": grant, "issuance_id": ""}))
            self.assertEqual(repo.output("list", request({})), [])
        repo = Repository()
        record = json.loads(json.dumps(fixture))
        record.update(bound_key="admitted", holder_public=dict(public))
        repo.output("add", request({"records": [record], "grant": grant, "issuance_id": ""}))
        identity = b64url(hashlib.sha256(base64.b64decode(record["raw"])).digest())
        record["holder_public"]["x"] = "caller mutation"
        stored = repo.output("get", request({"id": identity}))
        self.assertEqual(stored["holder_public"], public)
        for replacement in [None, dict(public, kid="different metadata")]:
            with self.assertRaises(PortError):
                repo.output("put", request({"record": dict(stored, holder_public=replacement), "expect": stored["version"]}))
            self.assertEqual(repo.output("get", request({"id": identity})), stored)
        unbound = Repository()
        unbound.output("add", request({"records": [fixture], "grant": grant, "issuance_id": ""}))
        self.assertIsNone(unbound.output("get", request({"id": identity}))["holder_public"])

    def test_retire_holder_key(self):
        repo = Repository()
        def call(method, **input):
            return repo.output(method, {"repository_version": REPOSITORY_WIRE_VERSION, "input": input})
        empty = {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}
        def add(record, grant=empty):
            return call("add", records=[record], grant=grant, issuance_id="")
        holder = json.loads((ABI / "testdata/credential-record.json").read_text())
        holder.update(version=0, added_version=0, bound_key="shared", holder_public=None)
        id = b64url(hashlib.sha256(base64.b64decode(holder["raw"])).digest())
        def remove(method, **extra):
            stored = call("get", id=id)
            return call(method, id=id, added_version=stored["added_version"], **extra)
        add(holder)
        with self.assertRaises(PortError) as malformed:
            remove("delete", retire_holder_key=True)
        self.assertEqual(malformed.exception.code, "malformed")
        remove("delete")
        self.assertEqual(call("list_pending_key_deletions"), [])
        add(holder)
        bearer = dict(holder, raw=b64(b"grant owner"), dataset="grant-owner", bound_key="")
        version = add(bearer, dict(empty, id="grant", key_id="shared", value="YQ=="))
        remove("retire_credential")
        self.assertEqual(call("list_pending_key_deletions"), [])
        terminal = json.loads((ABI / "testdata/issuance-end-request.json").read_text())
        terminal["record"]["BoundKeys"] = [{"id": "shared", "algorithm": "ES256", "public": public_jwk(ec.derive_private_key(4, ec.SECP256R1()))}]
        self.assertEqual(call("put_issuance_end", **terminal)["end"]["holder_keys"], [])
        call("delete_grant", dataset=bearer["dataset"], expect=version)
        self.assertEqual(call("list_pending_key_deletions"), ["shared"])
        with self.assertRaises(PortError) as conflict:
            add(holder)
        self.assertEqual(conflict.exception.code, "conflict")
        call("acknowledge_key_deletion", id="shared")
        add(holder)
        remove("retire_credential")
        self.assertEqual(call("list_pending_key_deletions"), ["shared"])
        call("acknowledge_key_deletion", id="shared")
        terminal["record"]["ID"] += "-pending"
        self.assertEqual(call("put_issuance_end", **terminal)["end"]["holder_keys"], ["shared"])
        for record, grant in [(holder, empty), (dict(holder, bound_key=""), dict(empty, id="new", key_id="shared", value="YQ=="))]:
            with self.assertRaises(PortError) as conflict:
                add(record, grant)
            self.assertEqual(conflict.exception.code, "conflict")
        call("acknowledge_issuance_key_deletions", id=terminal["record"]["ID"], holder_keys=["shared"], grant_keys=[])
        add(holder)

    def test_legacy_terminal_cleanup_hides_live_keys(self):
        repo = Repository()
        def call(method, **input):
            return repo.output(method, {"repository_version": REPOSITORY_WIRE_VERSION, "input": input})
        terminal = json.loads((ABI / "testdata/issuance-end-request.json").read_text())
        end = call("put_issuance_end", **terminal)["end"]
        stored = repo.ends[end["id"]]
        stored.update(holder_keys=["shared"], grant_keys=["shared"])
        repo.grant_keys.add("shared")
        for live, reference in [(repo.records, {"bound_key": "shared"}), (repo.grants, {"key_id": "shared"})]:
            live["reference"] = reference
            observed = call("lookup_issuance_end", id=end["id"])["end"]
            self.assertEqual((observed["holder_keys"], observed["grant_keys"]), ([], []))
            with self.assertRaises(PortError) as conflict:
                call("acknowledge_key_deletion", id="shared")
            self.assertEqual(conflict.exception.code, "conflict")
            self.assertIn("shared", repo.grant_keys)
            self.assertEqual(stored["holder_keys"], ["shared"])
            del live["reference"]
        self.assertEqual(call("lookup_issuance_end", id=end["id"])["end"]["holder_keys"], ["shared"])
        call("acknowledge_key_deletion", id="shared")
        observed = call("lookup_issuance_end", id=end["id"])["end"]
        self.assertEqual((observed["holder_keys"], observed["grant_keys"]), ([], []))

    def test_version_and_presence_before_effects(self):
        repo = Repository()
        good = {"records": [], "issuance_id": "", "grant": {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}}
        for version in [None, 0, 2, 6, True, 1.5, "1"]:
            with self.subTest(version=version):
                with self.assertRaises(PortError):
                    repo.output("add", {"repository_version": version, "input": good})
        with self.assertRaises(PortError):
            repo.output("add", {"input": good})
        for field in ["issuance_id", "records", "grant"]:
            malformed = {k: v for k, v in good.items() if k != field}
            with self.subTest(field=field), self.assertRaises(PortError):
                repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": malformed})
        for field in good["grant"]:
            malformed = {**good, "grant": {k: v for k, v in good["grant"].items() if k != field}}
            with self.subTest(field=field), self.assertRaises(PortError):
                repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": malformed})
        record = json.loads((ABI / "testdata/credential-record.json").read_text())
        record.update(version=0, added_version=0)
        for schema in [True, 1.0, 3]:
            malformed = {**good, "records": [{**record, "schema_version": schema}]}
            with self.subTest(schema=schema), self.assertRaises(PortError) as refused:
                repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": malformed})
            self.assertEqual(refused.exception.code, "internal")
        self.assertEqual(repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": good}), 0)
        self.assertEqual(repo.output("list", {"repository_version": REPOSITORY_WIRE_VERSION, "input": {}}), [])

    def test_terminal_validation_precedes_stored_decision(self):
        repo = Repository()
        request = json.loads((ABI / "testdata/issuance-end-request.json").read_text())
        self.assertTrue(repo.output("put_issuance_end", {"repository_version": REPOSITORY_WIRE_VERSION, "input": request})["end"]["new_decision"])
        changes = [
            lambda r: r.pop("has_cause"),
            lambda r: r.update(has_cause=False),
            lambda r: r.update(mode="unknown"),
            lambda r: r["record"]["Policy"].update(ClockSkew=-1),
            lambda r: r["record"].update(NotBefore="2026-01-01T00:00:00Z"),
            lambda r: r["record"].update(NotBefore="0001-01-01T00:00:00.000000001Z"),
            lambda r: r["record"]["Policy"].update(Issuers=[{"CredentialIssuer": "", "KeyResolution": "x5c", "Binding": "unknown", "Mapped": None}]),
            lambda r: r["record"].update(Issued=[{"ID": "credential", "BoundKey": "", "PolicyDigest": "different"}]),
            lambda r: r["record"].update(Refresh={"GrantID": "grant", "ConfigurationID": "", "Dataset": "dataset", "Version": 0}),
        ]
        for change in changes:
            malformed = json.loads(json.dumps(request))
            change(malformed)
            with self.subTest(malformed=malformed), self.assertRaises(PortError):
                repo.output("put_issuance_end", {"repository_version": REPOSITORY_WIRE_VERSION, "input": malformed})


class MaintenanceBoundaryTest(unittest.TestCase):
    def test_sample_restart_loses_volatile_terminal_history(self):
        original = Repository()
        terminal = json.loads((ABI / "testdata/issuance-end-request.json").read_text())
        original.output("put_issuance_end", {"repository_version": REPOSITORY_WIRE_VERSION, "input": terminal})
        query = {"repository_version": REPOSITORY_WIRE_VERSION, "input": {"id": terminal["record"]["ID"]}}
        self.assertTrue(original.output("lookup_issuance_end", query)["ok"])
        fresh = Repository()
        self.assertEqual(fresh.output("capabilities", {"repository_version": REPOSITORY_WIRE_VERSION, "input": {}})["repository_version"], REPOSITORY_WIRE_VERSION)
        self.assertFalse(fresh.output("lookup_issuance_end", query)["ok"])


class HolderTransportTest(unittest.TestCase):
    def record(self):
        record = json.loads((ABI / "testdata/credential-record.json").read_text())
        record.update(version=0, added_version=0, bound_key="historical", format="dc+sd-jwt", raw=b64(b"holder transport"))
        record["verification"]["raw_digest"] = b64url(hashlib.sha256(b"holder transport").digest())
        public = public_jwk(ec.derive_private_key(4, ec.SECP256R1()))
        public["history"] = parse_json('{"holder_public":{"large":9007199254740993,"precise":1.234567890123456789,"text":"<>&日本\\u2028"}}')['holder_public']
        record["holder_public"] = public
        return record

    def test_stdio_metadata_and_recursive_duplicates(self):
        record = self.record()
        grant = {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}
        def request(method, input):
            return json_text({"method": "repository." + method, "request": {"repository_version": REPOSITORY_WIRE_VERSION, "input": input}})
        add = request("add", {"records": [record], "grant": grant, "issuance_id": ""})
        duplicate = add.replace('"large":9007199254740993', '"large":9007199254740993,"\\u006carge":2')
        frames = [duplicate, add, '{"cancelled":false}', request("list", {}), '{"cancelled":false}', '{"cancelled":false}']
        result = subprocess.run([sys.executable, "-X", "utf8=0", "repository.py"], cwd=HERE, env={**os.environ, "PYTHONIOENCODING": "ascii"}, input=("\n".join(frames) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=True)
        result.stdout.decode("ascii")
        replies = [parse_json(line) for line in result.stdout.splitlines()]
        self.assertEqual(replies[0]["error"]["codes"], ["malformed"])
        self.assertNotIn("error", replies[1])
        self.assertEqual(json_text(replies[-1]["output"][0]["holder_public"]), json_text(record["holder_public"]))

    def test_c_binding_preserves_holder_metadata(self):
        record = self.record()
        repo = Repository()
        repo.output("add", {"repository_version": REPOSITORY_WIRE_VERSION, "input": {"records": [record], "issuance_id": "", "grant": {"id": "", "key_id": "", "expect": 0, "value": None, "reference_only": False, "join_version": 0}}})
        expected = json_text(record["holder_public"])
        public = public_jwk(ec.derive_private_key(5, ec.SECP256R1()))
        class FormatHost(Host):
            def output(self, method, request, cancelled, *, deliver=None):
                if method == "format.parse":
                    return {"format": "dc+sd-jwt", "key_binding": {"method": "did", "id": "did:web:holder.example", "public": public}, "key_locators": [{"key_id": "issuer"}], "status": [check["reference"] for check in record["status"]]}
                return super().output(method, request, cancelled, deliver=deliver)
        root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
        binding = Binding(os.environ.get("WALLET_LIBRARY_DIR", "/tmp/vcknots-host-python"), FormatHost(repo, KeyStore(), root))
        wallet = None
        try:
            wallet, = binding.call(0, "open", {"repository_version": REPOSITORY_WIRE_VERSION, "ports": {"repository": "python", "keys": "python", "http": "python"}, "formats": [{"id": "dc+sd-jwt", "port": "python"}]})
            records, = binding.call(wallet, "credentials.list", {})
            self.assertEqual(json_text(records[0]["record"]["holder_public"]), expected)
        finally:
            if wallet is not None:
                binding.call(wallet, "release", {})
            binding.close()
