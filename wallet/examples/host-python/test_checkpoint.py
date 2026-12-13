from datetime import datetime, timedelta, timezone
import os
import subprocess
import sys
import unittest

from cryptography import x509

from keys import KeyStore
from main import ERROR_CODES, HERE, Binding, IssuanceDriver, b64, checkpoint_scenario, encode, new_protection_key, protected_bytes, validate
from reference import CANDIDATE_ERROR_CODES, CANDIDATE_REVISION, ReferenceEntry
from repository import PortError, parse_json
from test_reference import IDENTITY, PORTS, IssuerHost, RecordingReference, instant, offer, refusal

LIBRARY = os.environ.get("WALLET_REFERENCE_LIBRARY_DIR")
ALLOCATION = "repository.allocate_admission"


class TracedRepository(RecordingReference):
    def __init__(self, entry, reference):
        super().__init__(entry, reference, CANDIDATE_REVISION, validate)
        self.creations = []

    def forward(self, method, data, cancelled):
        if method == ALLOCATION:
            self.creations.append(parse_json(data)["input"]["request"])
        return super().forward(method, data, cancelled)


@unittest.skipUnless(LIBRARY, "set WALLET_REFERENCE_LIBRARY_DIR")
class CheckpointTest(unittest.TestCase):
    def test_protected_issuance_through_c(self):
        # The ordinary and candidate bridges depend on the same library name.
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "-v", "test_checkpoint.CheckpointTest.run_candidate"],
            cwd=HERE, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_candidate(self):
        root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
        host = IssuerHost(None, None, root)
        binding = Binding(LIBRARY, host, error_codes=ERROR_CODES | CANDIDATE_ERROR_CODES)
        self.addCleanup(binding.close)
        entry = ReferenceEntry(binding.lib, type(binding.lib.wallet_call.restype()))
        start = datetime.now(timezone.utc).replace(microsecond=0)
        lifetime = timedelta(hours=1)
        clock = {"kind": "fixture", "now": instant(start)}
        ref = entry.open(CANDIDATE_REVISION, {"kind": "memory"}, clock)
        self.addCleanup(entry.release, ref)
        repo = host.repository = TracedRepository(entry, ref)
        namespace = repo.call("repository.admission_namespace", {})["namespace"]
        host.keys = KeyStore(namespace=namespace)
        wallet, = binding.call(0, "open", {"repository_version": CANDIDATE_REVISION, "ports": dict.fromkeys(PORTS, "python"), **IDENTITY}, published=False)
        self.addCleanup(binding.call, wallet, "release", {})
        repo.lose.add(ALLOCATION)
        abi = []
        context = {"wallet_id": "wallet-a", "namespace": namespace, "protection": new_protection_key()}

        def call(ref, op, input):
            if op == "oid4vci.receive_offer_admitted":
                self.assertEqual(driver.admission["ref"], input["admission"])
            record = {"op": op, "input": input}
            abi.append(record)
            output = binding.call(ref, op, input, published=not (op.startswith("issuances.") or op.endswith("_admitted") or op == "flow.admission"))
            record["output"] = output
            return output

        driver = IssuanceDriver(call, wallet, **context)
        unseen = IssuanceDriver(call, wallet, **context)
        observed = start + timedelta(milliseconds=120)
        unseen_creation = unseen.prepare(observed, lifetime)
        creation, checkpoint = checkpoint_scenario(driver, offer(), observed, lifetime)
        admission = driver.admission
        created, replayed = [answer["output"] for answer in repo.answered(ALLOCATION)]
        self.assertEqual((created["creation"], replayed["creation"]), ("created", "replayed"))
        self.assertEqual(repo.creations[0], repo.creations[1])
        self.assertEqual(repo.creations[0]["not_after"], instant(start + lifetime).replace("Z", ".12Z"))
        self.assertEqual(created["result"]["admission"], replayed["result"]["admission"])
        self.assertEqual(admission, {key: created["result"]["admission"][key] for key in ("ref", "deadline")})
        self.assertEqual([e["op"] for e in abi[:3]], ["issuances.allocate_admission", "issuances.allocate_admission", "oid4vci.receive_offer_admitted"])
        raw, = next(e for e in abi if e["op"] == "flow.checkpoint")["output"]

        def corrupt(saved, offset):
            envelope = parse_json(saved)
            data = bytearray(protected_bytes(envelope["ciphertext"]))
            data[offset] ^= 1
            return encode({**envelope, "ciphertext": b64(data)})

        def make_driver(**patch):
            return IssuanceDriver(call, wallet, **{**context, "admission": admission, **patch})

        next_ref = entry.open(CANDIDATE_REVISION, {"kind": "memory"}, clock)
        self.addCleanup(entry.release, next_ref)
        fresh_namespace = TracedRepository(entry, next_ref).call("repository.admission_namespace", {})["namespace"]
        self.assertNotEqual(fresh_namespace, namespace)
        self.assertNotEqual(
            KeyStore(namespace=namespace).output("generate", {"count": 1, "algorithm": "ES256", "use": "credential_binding"})[0]["id"],
            KeyStore(namespace=fresh_namespace).output("generate", {"count": 1, "algorithm": "ES256", "use": "credential_binding"})[0]["id"],
        )
        baseline = host.calls.copy()
        abi_baseline = len(abi)
        old_checkpoint, old_creation = bytes(bytearray(checkpoint)), bytes(bytearray(creation))
        envelope = parse_json(checkpoint)
        self.assertEqual(envelope["version"], "1.0.0")
        key_id, key = context["protection"]
        checkpoint_context = (context["wallet_id"], namespace, admission["ref"]["id"], key_id)
        aad = "\0".join(("vcknots/oid4vci/admitted-checkpoint/v1.0.0", *checkpoint_context)).encode()
        plaintext = key.decrypt(protected_bytes(envelope["nonce"]), protected_bytes(envelope["ciphertext"]), aad)
        self.assertEqual(parse_json(plaintext), {"wallet_id": context["wallet_id"], "namespace": namespace, "admission_id": admission["ref"]["id"], "payload": raw})
        draft_nonce = os.urandom(12)
        draft_aad = "\0".join(("vcknots/oid4vci/admitted-checkpoint/v1", *checkpoint_context)).encode()
        draft_checkpoint = encode({**envelope, "nonce": b64(draft_nonce), "ciphertext": b64(key.encrypt(draft_nonce, plaintext, draft_aad))})
        changed_key = encode({**envelope, "key_id": "other-key"})
        changed_admission = {**admission, "ref": {"namespace": namespace, "id": "a/99"}}
        creation_envelope = parse_json(creation)
        creation_aad = "\0".join(("vcknots/oid4vci/creation/v1.0.0", context["wallet_id"], namespace, repo.creations[0]["retry_id"], key_id)).encode()
        creation_bytes = key.decrypt(protected_bytes(creation_envelope["nonce"]), protected_bytes(creation_envelope["ciphertext"]), creation_aad)
        self.assertEqual(parse_json(creation_bytes), {"wallet_id": context["wallet_id"], "request": repo.creations[0]})
        date_offset = creation_bytes.index(repo.creations[0]["not_after"].encode())
        for operation, saved, expected in (
            (driver.restore, protected_bytes(raw), "malformed"),
            (driver.restore, creation, "malformed"),
            (driver.restore, draft_checkpoint, "malformed"),
            (driver.allocate, checkpoint, "malformed"),
            (driver.restore, corrupt(checkpoint, 0), "malformed"),
            (driver.restore, changed_key, "unavailable"),
            (make_driver(protection=("other-key", key)).restore, changed_key, "malformed"),
            (make_driver(wallet_id="wallet-b").restore, checkpoint, "malformed"),
            (make_driver(namespace=fresh_namespace).restore, checkpoint, "malformed"),
            (make_driver(admission=changed_admission).restore, checkpoint, "malformed"),
            (make_driver(protection=None).restore, checkpoint, "unavailable"),
            (driver.allocate, corrupt(creation, date_offset), "malformed"),
            (unseen.allocate, creation, "malformed"),
            (driver.receive, offer(), "busy"),
        ):
            with self.subTest(operation=operation, expected=expected), self.assertRaises(PortError) as rejected:
                operation(saved)
            self.assertEqual(rejected.exception.code, expected)
        with self.assertRaises(PortError) as inactive:
            driver.request_token()
        self.assertEqual(inactive.exception.code, "invalidated")
        self.assertEqual((len(abi), host.calls, len(repo.creations)), (abi_baseline, baseline, 2))
        self.assertEqual((driver.checkpoint, checkpoint, creation), (old_checkpoint, old_checkpoint, old_creation))

        # An actual fresh interpreter receives only portable protected bytes.
        probe = """
import sys
from main import IssuanceDriver
from repository import PortError
def unexpected(*args):
    raise AssertionError("protected input entered the ABI")
driver = IssuanceDriver(unexpected, 0, wallet_id="wallet-a", namespace=sys.argv[1], protection=None)
try:
    driver.restore(sys.stdin.buffer.read())
except PortError as error:
    assert error.code == "unavailable", error.code
else:
    raise AssertionError("fresh host restored a checkpoint")
"""
        subprocess.run([sys.executable, "-c", probe, fresh_namespace], cwd=HERE, input=checkpoint, check=True, timeout=15)

        unexpected = make_driver(admission={**admission, "deadline": instant(start)})
        with self.assertRaises(PortError) as mismatch:
            unexpected.restore(checkpoint)
        self.assertEqual(mismatch.exception.code, "malformed")
        with self.assertRaises(PortError) as inactive:
            unexpected.request_token()
        self.assertEqual(inactive.exception.code, "invalidated")
        self.assertEqual([e["op"] for e in abi[abi_baseline:]], ["oid4vci.restore", "flow.admission", "release"])
        del abi[abi_baseline:]
        self.assertEqual(host.calls, baseline)

        driver.restore(checkpoint)
        with self.assertRaises(PortError) as busy:
            driver.restore(checkpoint)
        self.assertEqual(busy.exception.code, "busy")
        self.assertEqual([e["op"] for e in abi[abi_baseline:]], ["oid4vci.restore", "flow.admission"])
        self.assertEqual(abi[abi_baseline]["input"]["raw"], raw)
        self.assertEqual(host.calls, baseline)
        try:
            driver.request_credentials()
        finally:
            driver.pause()
        for method in ("repository.add_admitted", "key_store.sign", "http.round_trip"):
            self.assertGreater(host.calls[method], baseline[method])

        entry.control(ref, "reference.set_clock", {"now": instant(start + lifetime + timedelta(seconds=1))})
        self.assertEqual(driver.allocate(creation), admission)
        self.assertEqual(refusal(lambda: unseen.allocate(unseen_creation)), ["admission_closed"])
        replay, expired = repo.answered(ALLOCATION)[2:]
        self.assertEqual(replay["output"], replayed)
        self.assertIn("admission_closed", expired["error"]["codes"])
        self.assertEqual(repo.creations[2], repo.creations[0])
        self.assertEqual(repo.creations[3]["not_after"], repo.creations[0]["not_after"])
        self.assertEqual((checkpoint, creation), (old_checkpoint, old_creation))
