"""The reference Repository through the real C binding and Python callbacks.

Each phase runs in a fresh Python process over one bbolt file and one key
file in a temporary directory, so nothing in memory survives between them:

- issue: admissions, stopped calls, lost replies, an admitted OpenID4VCI
  issuance from a local synthetic issuer, two sibling keys of one allocation,
  a failed issuance whose key release the key store refused, a deleted
  member, and restarts of the Wallet and of the reference in one process;
- recover: the reopened reference and key store finish the failed
  issuance's key work, retire and refuse the deleted member's key, present
  the surviving sibling, and start a fresh Flow under an admission the
  first process allocated but never used. Continuing a Flow that was
  already in progress is outside this test;
- reopen: a third process finds the settled state;
- ordinary: the reference at the ordinary revision under the host's schema
  checks, and the sample Repository refused at the candidate revision.

Set WALLET_REFERENCE_LIBRARY_DIR to a candidate build (libwallet.so and
libpythonhost.so) and WALLET_ORDINARY_LIBRARY_DIR to an ordinary one. The
keys are synthetic test keys that live only in the test's directory.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keys import KeyStore
from main import ERROR_CODES, HERE, Binding, Host, Slice, Verifier, b64, b64url, encode, sign_jwt, validate
from reference import CANDIDATE_ERROR_CODES, CANDIDATE_REVISION, ReferenceEntry, ReferenceRepository, answer
from repository import REPOSITORY_WIRE_VERSION, PortError, Repository, parse_json

PORTS = ["repository", "keys", "roots", "type_metadata", "http", "log", "key_attester", "wallet_attester"]
ISSUER = "https://localhost"
IDENTITY = {"client_id": "client", "redirect_uri": "https://wallet.localhost/callback"}


def retry_id(n):
    return base64.urlsafe_b64encode(bytes([n]) * 32).rstrip(b"=").decode()


def instant(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


class FileKeyStore(KeyStore):
    """A synthetic key store that keeps its state in one test file. Keys are
    derived from their number, so the file holds numbers, not key material
    of any real holder. refuse_release refuses the next release."""

    def __init__(self, path):
        super().__init__()
        self.path, self.refuse_release = Path(path), False
        if self.path.exists():
            state = json.loads(self.path.read_text())
            self.next_key = state["next_key"]
            self.keys = {id: ec.derive_private_key(int(id.removeprefix("test-key-")), ec.SECP256R1()) for id in state["keys"]}
            self.allocations = {id: {**a, "retired": set(a["retired"])} for id, a in state["allocations"].items()}

    def output(self, method, input, *, deliver=None):
        if method == "release" and self.refuse_release:
            self.refuse_release = False
            raise PortError("unavailable", "release refused by the test")
        result = super().output(method, input, deliver=deliver)
        with self.lock:
            state = {"next_key": self.next_key, "keys": sorted(self.keys),
                     "allocations": {id: {**a, "retired": sorted(a["retired"])} for id, a in self.allocations.items()}}
            self.path.write_text(json.dumps(state))
        return result

    def signs(self, key_id):
        """Signs a probe; a removed key answers its refusal code."""
        try:
            return self.output("sign", {"id": key_id, "algorithm": "ES256", "message": b64(b"probe")})
        except PortError as error:
            return error.code


class RecordingReference(ReferenceRepository):
    """Forwards like ReferenceRepository and keeps every reference answer.
    lose drops the next successful answer of a method after it committed;
    hold waits for the Wallet's token to end, then forwards the stale
    request ("forward") or answers call_cancelled itself ("cancel")."""

    def __init__(self, *args):
        super().__init__(*args)
        self.answers, self.lose, self.hold = [], set(), {}

    def forward(self, method, data, cancelled):
        mode = self.hold.pop(method, None)
        if mode is not None:
            limit = time.monotonic() + 10
            while not cancelled() and time.monotonic() < limit:
                time.sleep(0.005)
            if not cancelled():
                raise RuntimeError("the Wallet never cancelled the held call")
            if mode == "cancel":
                self.answers.append((method, "not forwarded"))
                raise PortError("call_cancelled", "host call cancelled")
        answer = super().forward(method, data, cancelled)
        response = parse_json(answer)
        self.answers.append((method, response))
        if method in self.lose and "output" in response:
            self.lose.discard(method)
            return encode({"error": {"codes": ["unavailable"], "message": "reply lost after commit"}})
        return answer

    def answered(self, method):
        return [response for name, response in self.answers if name == method]


class Process:
    """One host process image: a Binding over the library, a key store and
    at most one reference."""

    def __init__(self, library, directory, *, candidate=True):
        self.directory = Path(directory)
        root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
        self.keys = FileKeyStore(self.directory / "keys.json")
        self.host = IssuerHost(None, self.keys, root)
        # A candidate process opens its Wallets at the candidate revision,
        # so its binding accepts the candidate refusal codes too.
        self.binding = Binding(library, self.host, error_codes=ERROR_CODES | CANDIDATE_ERROR_CODES if candidate else ERROR_CODES)
        self.entry = ReferenceEntry(self.binding.lib, type(self.binding.lib.wallet_call.restype()))
        self.path = str(self.directory / "wallet.db")
        self.wallet = None

    def open_reference(self, now, *, create=False, version=CANDIDATE_REVISION):
        handle = self.entry.open(version, {"kind": "bolt", "path": self.path, "create": create}, {"kind": "fixture", "now": instant(now)})
        self.host.repository = RecordingReference(self.entry, handle, version, validate)
        return self.host.repository

    def release_reference(self):
        self.entry.release(self.host.repository.handle)
        self.host.repository.handle = None

    def open(self, version=CANDIDATE_REVISION, **options):
        wallet, = self.binding.call(0, "open", {"repository_version": version, "ports": {name: "python" for name in PORTS}, **IDENTITY},
                                    published=version == REPOSITORY_WIRE_VERSION, **options)
        self.wallet = wallet
        return wallet

    def open_refused(self, version, code):
        """The codes of an open refused with code, through Binding.call,
        which also fails when an earlier callback left the binding failed."""
        input = {"repository_version": version, "ports": {name: "python" for name in PORTS}, **IDENTITY}
        return self.binding.call(0, "open", input, published=version == REPOSITORY_WIRE_VERSION, expect_error=code)["codes"]

    def open_raw(self, version):
        """The codes of a refused open, read past the binding's checks."""
        response = self.binding.consume(self.binding.lib.wallet_call(0, *slices(b"open", encode({"input": {"repository_version": version, "ports": {name: "python" for name in PORTS}, **IDENTITY}}))))
        # A refusal may carry a null output beside its error.
        return response["error"]["codes"] if "error" in response else None

    def release(self):
        self.binding.call(self.wallet, "release", {})
        self.wallet = None

    def call(self, op, input, **options):
        return self.binding.call(self.wallet, op, input, **options)

    def candidate(self, op, input, **options):
        return self.binding.call(self.wallet, op, input, published=False, **options)

    def listed(self):
        return sorted(item["id"] for item in self.call("credentials.list", {})[0])

    def pending_ends(self):
        return self.host.repository.call("repository.list_pending_issuance_ends", {})

    def close(self):
        """Releases in order: the Wallet, the port, then the reference."""
        if self.wallet is not None:
            self.release()
        self.binding.close()
        if self.host.repository is not None and self.host.repository.handle is not None:
            self.release_reference()


def slices(*values):
    return [Slice.from_bytes(value) for value in values]


def credential(public):
    certificate = x509.load_pem_x509_certificate((HERE / "fixtures/issuer.pem").read_bytes())
    disclosures = [b64url(encode(["fixed-name-salt", "name", "Alice"])), b64url(encode(["fixed-email-salt", "email", "private@example.com"]))]
    claims = {"iss": ISSUER, "vct": "https://localhost/type", "iat": 1577836800, "exp": 4102444800, "_sd_alg": "sha-256",
              "_sd": [b64url(hashlib.sha256(value.encode()).digest()) for value in disclosures], "cnf": {"jwk": public}}
    jwt = sign_jwt({"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(certificate.public_bytes(serialization.Encoding.DER))]}, claims, ec.derive_private_key(2, ec.SECP256R1()))
    return (jwt + "~" + "~".join(disclosures) + "~").encode()


def allocate(p, namespace, n, start, **options):
    request = {"namespace": namespace, "retry_id": retry_id(n), "not_after": instant(start + timedelta(hours=1)), "kind": "initial", "dataset": ""}
    return p.candidate("issuances.allocate_admission", {"request": request}, **options)


def jwt_payload(token):
    return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))


def jwt_header(token):
    return json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))


class IssuerHost(Host):
    """The sample host ports plus a synthetic local OpenID4VCI issuer behind
    http.round_trip. No request leaves the process. The issuer signs one
    SD-JWT VC per proven key, deterministically, so a repeated request
    yields the same credentials; fail_credentials refuses the next one."""

    METADATA = {
        "credential_issuer": ISSUER, "credential_endpoint": ISSUER + "/credential", "nonce_endpoint": ISSUER + "/nonce",
        "batch_credential_issuance": {"batch_size": 2},
        "credential_configurations_supported": {"identity": {
            "format": "dc+sd-jwt", "vct": "https://localhost/type", "scope": "identity", "cryptographic_binding_methods_supported": ["jwk"],
            "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"], "key_attestations_required": {}}}}},
    }
    SERVER = {
        "issuer": ISSUER, "token_endpoint": ISSUER + "/token", "authorization_endpoint": ISSUER + "/authorize",
        "pushed_authorization_request_endpoint": ISSUER + "/par", "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256"], "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"],
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"], "scopes_supported": ["identity"],
    }

    def __init__(self, *args):
        super().__init__(*args)
        self.fail_credentials, self.credential_requests = False, 0
        self.attester = ec.derive_private_key(5, ec.SECP256R1())

    def output(self, method, request, cancelled, *, deliver=None):
        input = request["input"]
        if method == "http.round_trip":
            self.calls[method] += 1
            status, value = self.http(input["url"], base64.b64decode(input.get("body") or ""))
            return {"status_code": status, "header": {"Content-Type": ["application/json"]}, "body": b64(encode(value))}
        if method == "key_attester.attest":
            self.calls[method] += 1
            now = int(time.time())
            claims = {"iat": now, "exp": now + 3600, "aud": input["audience"], "nonce": input["nonce"], "attested_keys": input["keys"]}
            return {"jwt": sign_jwt({"alg": "ES256", "typ": "key-attestation+jwt"}, claims, self.attester)}
        if method == "wallet_attester.attest":
            self.calls[method] += 1
            now = int(time.time())
            claims = {"iss": "https://attester.localhost", "sub": "client", "iat": now, "exp": now + 3600, "cnf": {"jwk": input["instance_key"]}}
            return {"jwt": sign_jwt({"alg": "ES256", "typ": "oauth-client-attestation+jwt"}, claims, self.attester), "client_id": "client"}
        return super().output(method, request, cancelled, deliver=deliver)

    def http(self, url, body):
        if url.endswith("/.well-known/openid-credential-issuer"):
            return 200, self.METADATA
        if url.endswith("/.well-known/oauth-authorization-server"):
            return 200, self.SERVER
        if url.endswith("/token"):
            return 200, {"access_token": "synthetic", "token_type": "DPoP", "authorization_details": [
                {"type": "openid_credential", "credential_configuration_id": "identity", "credential_identifiers": ["dataset"]}]}
        if url.endswith("/nonce"):
            return 200, {"c_nonce": "nonce"}
        if url.endswith("/credential"):
            self.credential_requests += 1
            if self.fail_credentials:
                self.fail_credentials = False
                return 400, {"error": "invalid_credential_request"}
            request = json.loads(body)
            keys = []
            for proof in request.get("proofs", {}).get("jwt", []):
                header = jwt_header(proof)
                for public in jwt_payload(header["key_attestation"])["attested_keys"] if "key_attestation" in header else [header["jwk"]]:
                    if public not in keys:
                        keys.append(public)
            return 200, {"credentials": [{"credential": credential(public).decode()} for public in keys]}
        raise PortError("unavailable", f"no synthetic endpoint for {url}")


def refusal(call):
    """The codes of a refused call, or None when it succeeded."""
    try:
        call()
        return None
    except RuntimeError as error:
        if not isinstance(error.args[0], dict):
            raise
        return error.args[0]["codes"]


def holder_keys(keys):
    return [ref["id"] for a in keys.allocations.values() if a["spec"]["use"] == "credential_binding" for ref in a["refs"]]


def members(p):
    """Each listed credential with its bound key's ID and public JWK."""
    publics = {ref["id"]: ref["public"] for a in p.keys.allocations.values() for ref in a["refs"]}
    return sorted(({"credential": item["id"], "key": {"id": item["record"]["bound_key"], "public": publics[item["record"]["bound_key"]]}}
                   for item in p.call("credentials.list", {})[0]), key=lambda m: m["credential"])


def issue_siblings(p):
    """A host-driven ordinary issuance of two credentials whose keys are
    members of one allocation; it writes through repository.add."""
    issuance, = p.call("issuances.begin", {"credential_issuer": ISSUER, "types": ["https://localhost/type"]})
    refs, = p.call("issuances.bind_keys", {"issuance": issuance, "spec": {"algorithm": "ES256", "count": 2, "use": "credential_binding"}})
    batch = {"format": "dc+sd-jwt", "credential_identifier": "identity", "credentials": [b64(credential(ref["public"])) for ref in refs]}
    result, = p.call("issuances.receive_issued_batch", {"issuance": issuance, "batch": batch})
    return result


def offer():
    value = {"credential_issuer": ISSUER, "credential_configuration_ids": ["identity"],
             "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {"pre-authorized_code": "code"}}}
    return "openid-credential-offer://?credential_offer=" + json.dumps(value, separators=(",", ":"))


def receive(p, admission, **options):
    """Starts an admitted flow and requests its token; returns the flow."""
    flow, = p.candidate("oid4vci.receive_offer_admitted", {"offer_url": offer(), "admission": admission})
    p.binding.call(flow, "flow.request_token", {"tx_code": ""})
    return flow


def present(p, credential_id):
    verifier = Verifier(x509.load_pem_x509_certificate((HERE / "fixtures/issuer.pem").read_bytes()))
    exchange, = p.binding.call(p.wallet, "oid4vp.receive_dcapi_request", {"invocation": verifier.request()})
    session, = p.binding.call(exchange, "exchange.session", {})
    p.binding.call(session, "session.select", {"selections": [{"query_id": "identity", "credential_id": credential_id, "disclose": [["name"]]}]})
    view, = p.binding.call(session, "session.view", {})
    p.binding.call(session, "session.approve", {"version": view["version"]})
    delivery, = p.binding.call(exchange, "exchange.send", {})
    return verifier.verify(delivery)


def verify_signature(public, signature):
    numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(base64.urlsafe_b64decode(public["x"] + "=="), "big"),
                                            int.from_bytes(base64.urlsafe_b64decode(public["y"] + "=="), "big"), ec.SECP256R1())
    numbers.public_key().verify(base64.b64decode(signature["signature"]), b"probe", ec.ECDSA(hashes.SHA256()))
    return True


def phase_issue(library, directory):
    out = {}
    start = datetime.now(timezone.utc).replace(microsecond=0)
    out["start"] = instant(start)
    p = Process(library, directory)
    repo = p.open_reference(start, create=True)
    namespace = repo.call("repository.admission_namespace", {})["namespace"]
    out["namespace"] = namespace
    # A Wallet at the ordinary revision does not open over the candidate reference.
    out["ordinary_wallet_over_candidate"] = p.open_refused(REPOSITORY_WIRE_VERSION, "schema")
    p.open()
    out["listed_empty"] = p.listed()

    # Deadline: the held callback forwards the request after its deadline_ms;
    # the reference refuses it before any effect.
    repo.hold["repository.allocate_admission"] = "forward"
    out["deadline_wallet"] = allocate(p, namespace, 1, start, deadline_ms=int(time.time() * 1000) + 300, expect_error="deadline_exceeded")["codes"]
    out["deadline_reference"] = repo.answered("repository.allocate_admission")[-1]["error"]["codes"]
    # Cancellation: the callback finds its token cancelled and answers without forwarding.
    repo.hold["repository.allocate_admission"] = "cancel"
    before = len(repo.answered("repository.allocate_admission"))
    out["cancel_wallet"] = allocate(p, namespace, 1, start, deadline_ms=int(time.time() * 1000) + 300, expect_error="deadline_exceeded")["codes"]
    out["cancel_forwarded"] = repo.answered("repository.allocate_admission")[before:]

    # Response loss: the allocation commits, its reply is dropped, and the
    # retry with the same retry_id replays the same admission.
    repo.lose.add("repository.allocate_admission")
    out["lost_allocation_wallet"] = allocate(p, namespace, 1, start, expect_error="unavailable")["codes"]
    first, = allocate(p, namespace, 1, start)
    effective = [r["output"] for r in repo.answered("repository.allocate_admission") if "output" in r]
    out["allocation_creations"] = [r["creation"] for r in effective]
    out["allocation_refs_equal"] = all(r["result"]["admission"]["ref"] == first["admission"]["ref"] for r in effective)
    a1 = first["admission"]["ref"]

    # A two-key batch under the admission; the reply of its Add is lost
    # once, and the same flow retries.
    flow = receive(p, a1)
    repo.lose.add("repository.add_admitted")
    requests = p.host.credential_requests
    out["lost_add_wallet"] = refusal(lambda: p.binding.call(flow, "flow.request_credentials", {}))
    out["retry_add"] = refusal(lambda: p.binding.call(flow, "flow.request_credentials", {}))
    out["credential_requests_for_lost_add"] = p.host.credential_requests - requests
    p.binding.call(flow, "release", {})
    out["add_outcomes"] = [r["output"]["outcome"] for r in repo.answered("repository.add_admitted") if "output" in r]
    out["admitted"] = p.listed()
    out["add_answers"] = repo.answered("repository.add_admitted")
    # Two sibling members of one allocation through the ordinary Add.
    out["sibling_events"] = len(issue_siblings(p)["events"])
    out["listed_after_batch"] = p.listed()
    out["members"] = [m for m in members(p) if m["credential"] not in out["admitted"]]
    p.release()

    # A failed admitted issuance whose key release the key store refuses
    # leaves a pending terminal decision.
    p.open()
    a2 = allocate(p, namespace, 2, start)[0]["admission"]["ref"]
    before = holder_keys(p.keys)
    flow = receive(p, a2)
    p.host.fail_credentials = True
    p.keys.refuse_release = True
    out["fail_wallet"] = refusal(lambda: p.binding.call(flow, "flow.request_credentials", {}))
    p.binding.call(flow, "release", {})
    out["pending_ends"] = p.pending_ends()
    out["failed_keys"] = sorted(set(holder_keys(p.keys)) - set(before))
    # A third admission is allocated and left unused for the next process.
    out["unused_admission"] = allocate(p, namespace, 3, start)[0]["admission"]["ref"]

    # Delete one member; its key is queued, not yet retired.
    deleted = out["members"][0]
    p.call("credentials.delete", {"id": deleted["credential"]})
    out["listed_after_delete"] = p.listed()
    out["deleted_key_signs_before_reconcile"] = isinstance(p.keys.signs(deleted["key"]["id"]), dict)

    # Wallet restart over the same reference.
    p.release()
    p.open()
    out["listed_after_wallet_restart"] = p.listed()
    p.release()

    # Reference restart in the same process: a Wallet over the released
    # reference is refused; the reopened file serves the same state.
    p.release_reference()
    out["wallet_over_released_reference"] = p.open_refused(CANDIDATE_REVISION, "unavailable")
    try:
        p.entry.open(REPOSITORY_WIRE_VERSION, {"kind": "bolt", "path": p.path}, {"kind": "host"})
        out["ordinary_open_of_candidate_file"] = "opened"
    except PortError as error:
        out["ordinary_open_of_candidate_file"] = error.codes
    p.open_reference(start + timedelta(minutes=1))
    p.open()
    out["listed_after_reference_restart"] = p.listed()
    out["calls"] = dict(p.host.calls)
    p.close()
    return out


def phase_recover(library, directory, state):
    out = {}
    start = datetime.strptime(state["start"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    p = Process(library, directory)
    deleted, surviving = state["members"]
    # The reopened key store still holds the queued key and the refused release.
    out["deleted_key_signs_after_key_store_restart"] = isinstance(p.keys.signs(deleted["key"]["id"]), dict)
    out["failed_key_signs_after_key_store_restart"] = isinstance(p.keys.signs(state["failed_keys"][0]), dict)
    p.open_reference(start + timedelta(minutes=10))
    p.open()
    out["listed"] = p.listed()
    out["pending_ends_before"] = p.pending_ends()
    p.call("wallet.reconcile_key_cleanup", {})
    out["pending_ends_after"] = p.pending_ends()
    # Key Store restart inside the process: a fresh store over the same file.
    p.keys = p.host.keys = FileKeyStore(p.directory / "keys.json")
    out["deleted_key_sign"] = p.keys.signs(deleted["key"]["id"])
    # The retired member is refused when a credential names it again.
    retired = {"id": deleted["key"]["id"], "algorithm": "ES256", "public": deleted["key"]["public"]}
    adds = len(p.host.repository.answered("repository.add"))
    out["retired_member_import"] = refusal(lambda: p.call("credentials.import", {"raw": b64(credential(retired["public"])), "format": "dc+sd-jwt", "bound_keys": [retired]}))
    out["retired_member_add_answers"] = p.host.repository.answered("repository.add")[adds:]
    out["listed_after_retired_import"] = p.listed()
    out["failed_key_sign"] = p.keys.signs(state["failed_keys"][0])
    out["surviving_signature_verifies"] = verify_signature(surviving["key"]["public"], p.keys.signs(surviving["key"]["id"]))
    out["presented"] = present(p, surviving["credential"])
    # A fresh Flow starts under the unused admission the first process
    # persisted; no Flow of it was in progress.
    admission = state["unused_admission"]
    flow = receive(p, admission)
    p.binding.call(flow, "flow.request_credentials", {})
    p.binding.call(flow, "release", {})
    out["listed_after_unused_admission"] = p.listed()
    out["calls"] = dict(p.host.calls)
    p.close()
    return out


def phase_reopen(library, directory, state):
    out = {}
    start = datetime.strptime(state["start"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    p = Process(library, directory)
    p.open_reference(start + timedelta(minutes=20))
    p.open()
    out["listed"] = p.listed()
    out["pending_ends"] = p.pending_ends()
    p.call("wallet.reconcile_key_cleanup", {})
    out["deleted_key_sign"] = p.keys.signs(state["members"][0]["key"]["id"])
    # A candidate refusal crosses from the reference to the Wallet: an
    # admission past the longest admission lifetime sends no issuer request.
    now = start + timedelta(minutes=20)
    admission = allocate(p, state["namespace"], 4, now)[0]["admission"]["ref"]
    p.entry.control(p.host.repository.handle, "reference.set_clock", {"now": instant(now + timedelta(days=366))})
    requests = p.host.calls["http.round_trip"]
    out["expired_admission"] = p.candidate("oid4vci.receive_offer_admitted", {"offer_url": offer(), "admission": admission}, expect_error="admission_expired")["codes"]
    out["expired_admission_requests"] = p.host.calls["http.round_trip"] - requests
    p.close()
    return out


def phase_ordinary(library, directory):
    """The reference at the ordinary revision with the host's request
    schema, then the sample Repository refused at the candidate revision."""
    out = {}
    p = Process(library, directory, candidate=False)
    handle = p.entry.open(REPOSITORY_WIRE_VERSION, {"kind": "bolt", "path": p.path, "create": True}, {"kind": "host"})
    p.host.repository = RecordingReference(p.entry, handle, REPOSITORY_WIRE_VERSION, validate)
    p.open(REPOSITORY_WIRE_VERSION)
    holder, = p.keys.output("generate", {"algorithm": "ES256", "count": 1, "use": "credential_binding"})
    bound, = p.call("credentials.import", {"raw": b64(credential(holder["public"])), "format": "dc+sd-jwt", "bound_keys": [holder]})
    out["presented"] = present(p, bound["id"])
    p.release()
    # The host's check refuses the known revision mismatch with schema and
    # leaves the binding usable: an ordinary Wallet opens on it next.
    out["candidate_wallet_over_ordinary_reference"] = p.open_refused(CANDIDATE_REVISION, "schema")
    p.open(REPOSITORY_WIRE_VERSION)
    out["listed_after_refused_open"] = p.listed()
    p.release()
    p.entry.release(handle)
    p.host.repository = Repository()
    # The sample path fails its revision check, an internal
    # callback failure; this stays the last call on the binding.
    out["candidate_wallet_over_sample_repository"] = p.open_raw(CANDIDATE_REVISION)
    out["calls"] = dict(p.host.calls)
    out["credential"] = bound["id"]
    p.binding.close()
    return out


def phase_ordinary_reopen(library, directory, state):
    """Another process reopens the ordinary file and presents again."""
    p = Process(library, directory, candidate=False)
    handle = p.entry.open(REPOSITORY_WIRE_VERSION, {"kind": "bolt", "path": p.path}, {"kind": "host"})
    p.host.repository = RecordingReference(p.entry, handle, REPOSITORY_WIRE_VERSION, validate)
    p.open(REPOSITORY_WIRE_VERSION)
    out = {"listed": p.listed(), "presented": present(p, state["credential"])}
    p.close()
    return out


def phase_without_entry(library, directory):
    root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
    binding = Binding(library, Host(None, KeyStore(), root))
    try:
        ReferenceEntry(binding.lib, type(binding.lib.wallet_call.restype()))
        return {"entry": "present"}
    except PortError as error:
        return {"entry": error.code}
    finally:
        binding.close()


PHASES = {"issue": phase_issue, "recover": phase_recover, "reopen": phase_reopen, "ordinary": phase_ordinary, "ordinary_reopen": phase_ordinary_reopen, "without_entry": phase_without_entry}


def run_phase(name, library, directory, state=None):
    """Runs one phase in a fresh interpreter and returns its JSON."""
    arguments = [sys.executable, __file__, name, library, directory]
    if state is not None:
        arguments.append(json.dumps(state))
    done = subprocess.run(arguments, capture_output=True, text=True, timeout=300, cwd=HERE)
    if done.returncode != 0:
        raise AssertionError(f"phase {name} failed:\n{done.stderr}")
    return json.loads(done.stdout.splitlines()[-1])


CANDIDATE = os.environ.get("WALLET_REFERENCE_LIBRARY_DIR")
ORDINARY = os.environ.get("WALLET_ORDINARY_LIBRARY_DIR")


@unittest.skipUnless(CANDIDATE, "set WALLET_REFERENCE_LIBRARY_DIR to a candidate build")
class DurableReferenceTest(unittest.TestCase):
    maxDiff = None

    def test_three_processes_over_one_bbolt_file_and_key_file(self):
        with tempfile.TemporaryDirectory() as directory:
            issued = run_phase("issue", CANDIDATE, directory)
            print(json.dumps({"issue": issued}, sort_keys=True), file=sys.stderr)
            self.assertEqual(issued["listed_empty"], [])
            self.assertIn("deadline_exceeded", issued["deadline_wallet"])
            self.assertEqual(issued["deadline_reference"], ["unavailable", "deadline_exceeded"])
            self.assertIn("deadline_exceeded", issued["cancel_wallet"])
            self.assertEqual(issued["cancel_forwarded"], ["not forwarded"])
            self.assertIn("unavailable", issued["lost_allocation_wallet"])
            # Neither stopped call had an effect, and the retry replays.
            self.assertEqual(issued["allocation_creations"], ["created", "replayed"])
            self.assertTrue(issued["allocation_refs_equal"])
            self.assertIn("unavailable", issued["lost_add_wallet"])
            # The retry after the lost Add reply settles without a second
            # issuer request or a second record.
            self.assertIsNone(issued["retry_add"])
            self.assertEqual(issued["credential_requests_for_lost_add"], 1)
            self.assertEqual(issued["add_outcomes"], ["committed"])
            self.assertEqual(len(issued["admitted"]), 1)
            self.assertEqual(issued["sibling_events"], 2)
            self.assertEqual(issued["listed_after_batch"], sorted(issued["admitted"] + [m["credential"] for m in issued["members"]]))
            self.assertEqual(len({m["key"]["id"] for m in issued["members"]}), 2)
            self.assertIn("oid4vci_refused", issued["fail_wallet"])
            self.assertEqual(len(issued["pending_ends"]), 1)
            self.assertEqual(len(issued["failed_keys"]), 1)
            surviving = sorted(issued["admitted"] + [issued["members"][1]["credential"]])
            self.assertEqual(issued["listed_after_delete"], surviving)
            self.assertTrue(issued["deleted_key_signs_before_reconcile"])
            self.assertEqual(issued["listed_after_wallet_restart"], surviving)
            self.assertEqual(issued["ordinary_wallet_over_candidate"], ["schema"])
            self.assertEqual(issued["wallet_over_released_reference"], ["unavailable"])
            self.assertEqual(issued["ordinary_open_of_candidate_file"], ["schema"])
            self.assertEqual(issued["listed_after_reference_restart"], surviving)
            for method in ["repository.allocate_admission", "repository.add_admitted", "repository.add", "repository.list", "repository.retire_credential", "repository.put_issuance_end_admitted"]:
                self.assertGreater(issued["calls"].get(method, 0), 0, method)

            recovered = run_phase("recover", CANDIDATE, directory, issued)
            print(json.dumps({"recover": recovered}, sort_keys=True), file=sys.stderr)
            self.assertTrue(recovered["deleted_key_signs_after_key_store_restart"])
            self.assertTrue(recovered["failed_key_signs_after_key_store_restart"])
            self.assertEqual(recovered["listed"], surviving)
            self.assertEqual(recovered["pending_ends_before"], issued["pending_ends"])
            self.assertEqual(recovered["pending_ends_after"], [])
            self.assertEqual(recovered["deleted_key_sign"], "invalidated")
            # bbolt refused the attachment, and the Wallet reports its conflict.
            self.assertEqual(recovered["retired_member_import"], ["conflict"])
            self.assertEqual([answer["error"]["codes"] for answer in recovered["retired_member_add_answers"]], [["conflict"]])
            self.assertEqual(recovered["listed_after_retired_import"], surviving)
            self.assertEqual(recovered["failed_key_sign"], "invalidated")
            self.assertTrue(recovered["surviving_signature_verifies"])
            self.assertEqual(recovered["presented"], {"name": "Alice"})
            self.assertEqual(len(recovered["listed_after_unused_admission"]), len(surviving) + 1)
            self.assertLess(set(surviving), set(recovered["listed_after_unused_admission"]))

            reopened = run_phase("reopen", CANDIDATE, directory, issued)
            print(json.dumps({"reopen": reopened}, sort_keys=True), file=sys.stderr)
            self.assertEqual(reopened["listed"], recovered["listed_after_unused_admission"])
            self.assertEqual(reopened["pending_ends"], [])
            self.assertEqual(reopened["deleted_key_sign"], "invalidated")
            self.assertEqual(reopened["expired_admission"], ["admission_expired"])
            self.assertEqual(reopened["expired_admission_requests"], 0)

    def test_ordinary_revision_and_refusals(self):
        with tempfile.TemporaryDirectory() as directory:
            ordinary = run_phase("ordinary", CANDIDATE, directory)
            print(json.dumps({"ordinary": ordinary}, sort_keys=True), file=sys.stderr)
            self.assertEqual(ordinary["presented"], {"name": "Alice"})
            self.assertEqual(ordinary["candidate_wallet_over_ordinary_reference"], ["schema"])
            self.assertEqual(ordinary["listed_after_refused_open"], [ordinary["credential"]])
            self.assertEqual(ordinary["candidate_wallet_over_sample_repository"], ["internal"])
            reopened = run_phase("ordinary_reopen", CANDIDATE, directory, ordinary)
            print(json.dumps({"ordinary_reopen": reopened}, sort_keys=True), file=sys.stderr)
            self.assertEqual(reopened, {"listed": [ordinary["credential"]], "presented": {"name": "Alice"}})


class ErrorCodeTest(unittest.TestCase):
    def binding(self, error_codes, codes):
        """A binding whose library answers every call with codes."""
        binding = Binding.__new__(Binding)
        if error_codes is not None:
            binding.error_codes = error_codes
        binding.failures = []
        answer = encode({"output": None, "error": {"codes": codes, "message": "refused"}})
        binding.lib = type("Library", (), {"wallet_call": staticmethod(lambda *_: Slice.from_bytes(answer)), "wallet_free": staticmethod(lambda _: None)})
        return binding

    def test_only_a_candidate_binding_accepts_candidate_codes(self):
        for codes in (["admission_expired"], ["unavailable", "admission_closed"]):
            with self.assertRaisesRegex(ValueError, "unknown ABI error codes"):
                self.binding(None, codes).call(1, "credentials.list", {}, expect_error=codes[0])
            error = self.binding(ERROR_CODES | CANDIDATE_ERROR_CODES, codes).call(1, "credentials.list", {}, expect_error=codes[0])
            self.assertEqual(error["codes"], codes)
        # The registry codes stay accepted, and other codes refused, either way.
        for error_codes in (None, ERROR_CODES | CANDIDATE_ERROR_CODES):
            self.assertEqual(self.binding(error_codes, ["conflict"]).call(1, "credentials.list", {}, expect_error="conflict")["codes"], ["conflict"])
            with self.assertRaisesRegex(ValueError, "unknown ABI error codes"):
                self.binding(error_codes, ["invented"]).call(1, "credentials.list", {}, expect_error="invented")

    def test_candidate_codes_match_the_go_registry(self):
        source = (HERE.parents[1] / "abi/admission_wire.go").read_text()
        block = source[source.index("var admissionErrorCodes"):]
        block = block[:block.index("\n}")]
        self.assertEqual(set(re.findall(r'\{"([a-z_]+)",', block)), CANDIDATE_ERROR_CODES)
        self.assertFalse(CANDIDATE_ERROR_CODES & ERROR_CODES)

    def test_reference_uses_the_first_refusal_code(self):
        for codes in (["stale_writer", "unavailable", "admission_closed"], ["unavailable", "admission_closed", "stale_writer"]):
            with self.assertRaises(PortError) as raised:
                answer("repository.update_admission_status", encode({"error": {"codes": codes, "message": "refused"}}))
            self.assertEqual(raised.exception.code, codes[0])
            self.assertEqual(raised.exception.codes, codes)


@unittest.skipUnless(ORDINARY, "set WALLET_ORDINARY_LIBRARY_DIR to an ordinary build")
class OrdinaryLibraryTest(unittest.TestCase):
    def test_an_ordinary_library_has_no_reference_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(run_phase("without_entry", ORDINARY, directory), {"entry": "unavailable"})


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] in PHASES:
    name, library, directory = sys.argv[1:4]
    arguments = [library, directory] + ([json.loads(sys.argv[4])] if len(sys.argv) > 4 else [])
    # Wallet calls run on a worker thread, as in main.py.
    with ThreadPoolExecutor(max_workers=1) as worker:
        print(json.dumps(worker.submit(PHASES[name], *arguments).result(), sort_keys=True))
elif __name__ == "__main__":
    unittest.main()
