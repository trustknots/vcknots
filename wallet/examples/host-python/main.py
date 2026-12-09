import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from datetime import timezone
from functools import wraps
import hashlib
import json
import struct
from pathlib import Path
from secrets import token_bytes
import sys
from threading import Lock
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from jsonschema import Draft202012Validator

from repository import REPOSITORY_WIRE_VERSION, PortError, Repository, parse_json, json_text
from keys import KeyStore, public_jwk


HERE = Path(__file__).resolve().parent
ABI = HERE.parents[1] / "abi"
ERROR_CODES = {row["code"] for row in json.loads((ABI / "testdata/error-codes.json").read_text())}


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode(value):
    return json_text(value).encode()


def validate(name, value):
    schema = json.loads((ABI / "schema" / (name + ".json")).read_text())
    Draft202012Validator(schema).validate(value)


def validate_goldens():
    paths = sorted((ABI / "schema").rglob("*.json"))
    for schema in paths:
        name = schema.relative_to(ABI / "schema").with_suffix("").as_posix()
        validate(name, json.loads((ABI / "testdata" / (name + ".json")).read_text()))
    return len(paths)


class Slice(C.Structure):
    _fields_ = [("data", C.c_void_p), ("len", C.c_size_t)]

    @classmethod
    def from_bytes(cls, data):
        return cls(C.cast(C.c_char_p(data), C.c_void_p), len(data))

    def bytes(self):
        return C.string_at(self.data, self.len)


class Registration(C.Structure):
    _fields_ = [("handle", C.c_uint64), ("error", Slice)]


Callback = C.CFUNCTYPE(None, C.c_uint64, Slice, Slice, C.POINTER(Slice))


class Binding:
    # The registry codes a response may carry. A binding whose Wallets open
    # at the candidate revision passes the candidate codes as well.
    error_codes = ERROR_CODES

    def __init__(self, directory, host, *, error_codes=ERROR_CODES):
        self.error_codes = error_codes
        self.lib = C.CDLL(str(Path(directory).resolve() / "libpythonhost.so"))
        self.lib.python_register.argtypes = [Slice, Callback]
        self.lib.python_register.restype = Registration
        self.lib.python_response.argtypes = [C.POINTER(Slice), Slice]
        self.lib.python_response.restype = C.c_int
        self.lib.wallet_call.argtypes = [C.c_uint64, Slice, Slice]
        self.lib.wallet_call.restype = Slice
        self.lib.wallet_free.argtypes = [Slice]
        self.lib.wallet_free.restype = None
        self.lib.wallet_release_port.argtypes = [C.c_uint64]
        self.lib.wallet_release_port.restype = Slice
        self.lib.wallet_is_cancelled.argtypes = [C.c_uint64]
        self.lib.wallet_is_cancelled.restype = C.c_int
        self.failures = []
        self.host = host
        self.callback = Callback(self.invoke)
        registration = self.lib.python_register(Slice.from_bytes(b"python"), self.callback)
        if registration.error.len:
            raise RuntimeError(self.consume(registration.error))
        self.registration = registration.handle

    def consume(self, buffer):
        try:
            return parse_json(buffer.bytes()) if buffer.len else None
        finally:
            self.lib.wallet_free(buffer)

    def invoke(self, token, method, request, out):
        def deliver(data):
            if self.lib.python_response(out, Slice.from_bytes(data)):
                return True
            self.failures.append(MemoryError("host response allocation"))
            return False

        def respond(response, *, check_cancelled=False):
            data = encode(response)
            if check_cancelled and self.lib.wallet_is_cancelled(token):
                raise PortError("call_cancelled", "host call cancelled")
            return deliver(data)

        try:
            if self.lib.wallet_is_cancelled(token):
                raise PortError("call_cancelled", "host call cancelled")

            def cancelled():
                return bool(self.lib.wallet_is_cancelled(token))

            data = request.bytes()
            method = method.bytes().decode()
            forward = getattr(getattr(self.host, "repository", None), "forward", None)
            if forward is not None and method.startswith("repository."):
                # A selected Repository checks its own revision's envelope
                # and answers with a whole response.
                self.host.calls[method] += 1
                deliver(forward(method, data, cancelled))
                return
            document = parse_json(data)
            validate("repository-request" if method.startswith("repository.") else "request", document)

            if method in ("key_store.generate", "key_store.allocate"):
                # The bridge exposes the copied response only after this callback returns.
                self.host.output(method, document, cancelled, deliver=lambda refs: respond({"output": refs}, check_cancelled=True))
                return
            output = self.host.output(method, document, cancelled)
            response = {"output": output}
        except PortError as error:
            response = {"error": {"codes": [error.code], "message": str(error)}}
        except Exception as error:
            self.failures.append(error)
            response = {"error": {"codes": ["internal"], "message": repr(error)}}
        respond(response)

    def call(self, handle, op, input, *, deadline_ms=None, expect_error=None, published=True):
        """Calls op. An operation outside the published schemas, such as a
        candidate operation, passes published=False and is checked only for
        its response shape."""
        request = {"input": input}
        if deadline_ms is not None:
            request["deadline_ms"] = deadline_ms
        if published:
            validate("op/" + op + "-request", request)
        data = encode(request)
        buffer = self.lib.wallet_call(handle, Slice.from_bytes(op.encode()), Slice.from_bytes(data))
        response = self.consume(buffer)
        if published:
            validate("op/" + op + "-response", response)
        elif not isinstance(response, dict) or not {"output", "error"} >= set(response) or not response:
            raise ValueError(f"{op} answered {response}")
        if self.failures:
            raise RuntimeError("Python callback failed") from self.failures[0]
        if "error" in response:
            error = response["error"]
            if not set(error["codes"]) <= self.error_codes:
                raise ValueError(f"unknown ABI error codes: {error}")
            if expect_error in error["codes"]:
                return error
            raise RuntimeError(error)
        if expect_error:
            raise ValueError(f"expected {expect_error}, received success")
        return response["output"]

    def close(self):
        error = self.consume(self.lib.wallet_release_port(self.registration))
        if error:
            raise RuntimeError(error)


def sign_jwt(header, claims, private_key):
    message = (b64url(encode(header)) + "." + b64url(encode(claims))).encode()
    der = private_key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    return message.decode() + "." + b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class Verifier:
    def __init__(self, certificate):
        self.certificate = certificate
        self.origin = "https://localhost"
        self.nonce = "python-host-example"
        self.encryption_key = ec.derive_private_key(3, ec.SECP256R1())

    def request(self):
        return {
            "protocol": "openid4vp-v1-unsigned", "origin": self.origin,
            "data": {"response_type": "vp_token", "response_mode": "dc_api.jwt", "nonce": self.nonce,
                     "client_metadata": {"jwks": {"keys": [self.public_key()]}, "encrypted_response_enc_values_supported": ["A256GCM"]},
                     "dcql_query": {"credentials": [{"id": "identity", "format": "dc+sd-jwt",
                         "claims": [{"path": ["name"]}]}]}},
        }

    def public_key(self):
        return {**public_jwk(self.encryption_key), "alg": "ECDH-ES", "use": "enc", "kid": "sample-verifier"}

    def verify(self, delivery):
        protected, encrypted_key, iv, ciphertext, tag = delivery["dcapi"]["data"]["response"].split(".")
        header = json.loads(unb64url(protected))
        if header["alg"] != "ECDH-ES" or header["enc"] != "A256GCM" or encrypted_key:
            raise ValueError("unexpected response encryption")
        epk = header["epk"]
        if epk["kty"] != "EC" or epk["crv"] != "P-256":
            raise ValueError("unexpected ephemeral key")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64url(epk["x"]), "big"), int.from_bytes(unb64url(epk["y"]), "big"), ec.SECP256R1()).public_key()
        shared = self.encryption_key.exchange(ec.ECDH(), public)
        fields = [b"A256GCM", unb64url(header.get("apu", "")), unb64url(header.get("apv", ""))]
        other_info = b"".join(struct.pack(">I", len(field)) + field for field in fields) + struct.pack(">I", 256)
        key = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=other_info).derive(shared)
        plaintext = AESGCM(key).decrypt(unb64url(iv), unb64url(ciphertext) + unb64url(tag), protected.encode())
        token, = json.loads(plaintext)["vp_token"]["identity"]
        return self.verify_token(token)

    def verify_token(self, token):
        jwt, *disclosures, kb = token.split("~")
        if not kb:
            raise ValueError("expected a holder-bound SD-JWT")
        header, payload, signature = jwt.split(".")
        protected = json.loads(unb64url(header))
        if protected["alg"] != "ES256" or protected["x5c"] != [b64(self.certificate.public_bytes(serialization.Encoding.DER))]:
            raise ValueError("unexpected issuer key or algorithm")
        raw_signature = unb64url(signature)
        if len(raw_signature) != 64:
            raise ValueError("invalid ES256 signature length")
        der = utils.encode_dss_signature(int.from_bytes(raw_signature[:32], "big"), int.from_bytes(raw_signature[32:], "big"))
        self.certificate.public_key().verify(der, (header + "." + payload).encode(), ec.ECDSA(hashes.SHA256()))
        claims = json.loads(unb64url(payload))
        disclosed = {}
        for disclosure in disclosures:
            if b64url(hashlib.sha256(disclosure.encode()).digest()) not in claims["_sd"]:
                raise ValueError("disclosure digest mismatch")
            _, name, value = json.loads(unb64url(disclosure))
            if name in disclosed:
                raise ValueError("duplicate disclosure")
            disclosed[name] = value
        if disclosed != {"name": "Alice"}:
            raise ValueError(f"unexpected disclosed claims: {disclosed}")
        holder = claims["cnf"]["jwk"]
        if holder["kty"] != "EC" or holder["crv"] != "P-256":
            raise ValueError("unexpected holder key")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64url(holder["x"]), "big"), int.from_bytes(unb64url(holder["y"]), "big"), ec.SECP256R1()).public_key()
        kb_header, kb_payload, kb_signature = kb.split(".")
        if json.loads(unb64url(kb_header)) != {"alg": "ES256", "typ": "kb+jwt"}:
            raise ValueError("unexpected key-binding header")
        signature = unb64url(kb_signature)
        if len(signature) != 64:
            raise ValueError("invalid holder signature length")
        der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        public.verify(der, (kb_header + "." + kb_payload).encode(), ec.ECDSA(hashes.SHA256()))
        binding = json.loads(unb64url(kb_payload))
        if binding["nonce"] != self.nonce:
            raise ValueError("key-binding nonce mismatch")
        if binding["aud"] != "origin:" + self.origin:
            raise ValueError("key-binding audience mismatch")
        combined = token.rsplit("~", 1)[0] + "~"
        if binding["sd_hash"] != b64url(hashlib.sha256(combined.encode()).digest()):
            raise ValueError("key-binding sd_hash mismatch")
        return disclosed


class Host:
    def __init__(self, repository, keys, root):
        self.repository, self.keys, self.root = repository, keys, root
        self.calls = Counter()

    def output(self, method, request, cancelled, *, deliver=None):
        input = request["input"]
        self.calls[method] += 1
        if method.startswith("repository."):
            return self.repository.output(method.removeprefix("repository."), request, cancelled)
        if method.startswith("key_store."):
            return self.keys.output(method.removeprefix("key_store."), input, deliver=deliver)
        if method == "roots_of_trust.roots":
            return [{"certificate": b64(self.root.public_bytes(serialization.Encoding.DER))}]
        if method == "type_metadata.fetch":
            return b64(encode({"vct": "https://localhost/type", "name": "Example identity"}))
        if method == "log.handle":
            return {}
        raise PortError("unavailable", f"sample does not supply {method}")



CREATION_PURPOSE = "vcknots/oid4vci/creation/v1"
CHECKPOINT_PURPOSE = "vcknots/oid4vci/admitted-checkpoint/v1"


def protected_bytes(value):
    if not isinstance(value, str):
        raise ValueError("expected base64")
    raw = base64.b64decode(value, validate=True)
    if b64(raw) != value:
        raise ValueError("expected canonical base64")
    return raw


def new_protection_key():
    return str(uuid4()), AESGCM(AESGCM.generate_key(bit_length=256))


def exclusive(operation):
    @wraps(operation)
    def run(self, *args, **kwargs):
        if not self._lock.acquire(blocking=False):
            raise PortError("busy", "issuance driver is busy")
        try:
            return operation(self, *args, **kwargs)
        finally:
            self._lock.release()
    return run


class IssuanceDriver:
    def __init__(self, call, wallet, *, wallet_id, namespace, protection, admission=None):
        self._call, self._wallet = call, wallet
        self._wallet_id, self._namespace = wallet_id, namespace
        self._key_id, self._key = protection if protection is not None else (None, None)
        self._admission = parse_json(encode(admission))
        self._creation = self._retry_id = self._flow = self._checkpoint = None
        self._lock = Lock()

    @property
    def admission(self):
        return parse_json(encode(self._admission))

    @property
    def checkpoint(self):
        return self._checkpoint

    def _context(self, purpose, identity):
        fields = (purpose, self._wallet_id, self._namespace, identity, self._key_id)
        if any(not isinstance(value, str) or not value or "\0" in value for value in fields):
            raise PortError("malformed", "invalid protected context")
        return "\0".join(fields).encode()

    def _seal(self, purpose, identity, value):
        if self._key is None:
            raise PortError("unavailable", "protected state key unavailable")
        nonce = token_bytes(12)
        ciphertext = self._key.encrypt(nonce, encode(value), self._context(purpose, identity))
        return encode({"version": 1, "key_id": self._key_id, "nonce": b64(nonce), "ciphertext": b64(ciphertext)})

    def _open(self, purpose, identity, saved):
        try:
            if not isinstance(saved, bytes):
                raise ValueError("expected protected bytes")
            envelope = parse_json(saved.decode("utf-8"))
            if (not isinstance(envelope, dict) or set(envelope) != {"version", "key_id", "nonce", "ciphertext"}
                    or type(envelope["version"]) is not int or envelope["version"] != 1 or not isinstance(envelope["key_id"], str)):
                raise ValueError("invalid protected envelope fields")
            nonce, ciphertext = protected_bytes(envelope["nonce"]), protected_bytes(envelope["ciphertext"])
            if len(nonce) != 12 or len(ciphertext) < 16:
                raise ValueError("invalid protected envelope lengths")
        except (TypeError, ValueError, RecursionError):
            raise PortError("malformed", "invalid protected envelope") from None
        if self._key is None or envelope["key_id"] != self._key_id:
            raise PortError("unavailable", "protected state key unavailable")
        try:
            return parse_json(self._key.decrypt(nonce, ciphertext, self._context(purpose, identity)).decode("utf-8"))
        except (InvalidTag, ValueError):
            raise PortError("malformed", "protected state authentication failed") from None

    @exclusive
    def prepare(self, observed_at, lifetime):
        if self._creation is not None or self._admission is not None:
            raise PortError("busy", "creation is already recorded")
        retry_id = b64url(token_bytes(32))
        end = (observed_at + lifetime).astimezone(timezone.utc)
        not_after = end.isoformat(timespec="microseconds").removesuffix("+00:00").rstrip("0").rstrip(".") + "Z"
        request = {"namespace": self._namespace, "retry_id": retry_id, "not_after": not_after, "kind": "initial", "dataset": ""}
        self._creation = self._seal(CREATION_PURPOSE, retry_id, {"wallet_id": self._wallet_id, "request": request})
        self._retry_id = retry_id
        return self._creation

    @exclusive
    def allocate(self, saved=None):
        saved = self._creation if saved is None else saved
        value = self._open(CREATION_PURPOSE, self._retry_id, saved)
        request = value.get("request") if isinstance(value, dict) else None
        if (saved != self._creation or not isinstance(request, dict) or value.get("wallet_id") != self._wallet_id
                or set(request) != {"namespace", "retry_id", "not_after", "kind", "dataset"}
                or request["namespace"] != self._namespace or request["retry_id"] != self._retry_id
                or request["kind"] != "initial" or request["dataset"] != "" or not isinstance(request["not_after"], str)):
            raise PortError("malformed", "creation context mismatch")
        result, = self._call(self._wallet, "issuances.allocate_admission", {"request": request})
        admission = {field: result["admission"][field] for field in ("ref", "deadline")}
        if admission["ref"]["namespace"] != self._namespace or (self._admission and admission != self._admission):
            raise PortError("malformed", "returned admission mismatch")
        self._admission = admission
        return self.admission

    def _require_idle(self):
        if self._flow is not None:
            raise PortError("busy", "an issuance Flow is already live")

    def _require_flow(self):
        if self._flow is None:
            raise PortError("invalidated", "no live Flow")
        return self._flow

    @exclusive
    def receive(self, offer_url):
        self._require_idle()
        if self._admission is None or self._retry_id is None:
            raise PortError("invalidated", "no recorded creation")
        if self._checkpoint is not None:
            raise PortError("busy", "use the saved checkpoint to resume")
        self._flow, = self._call(self._wallet, "oid4vci.receive_offer_admitted", {"offer_url": offer_url, "admission": self._admission["ref"]})

    @exclusive
    def request_token(self):
        return self._call(self._require_flow(), "flow.request_token", {"tx_code": ""})

    @exclusive
    def request_credentials(self):
        return self._call(self._require_flow(), "flow.request_credentials", {})

    @exclusive
    def pause(self):
        flow = self._require_flow()
        raw, = self._call(flow, "flow.checkpoint", {})
        admission_id = self._admission["ref"]["id"]
        self._checkpoint = self._seal(CHECKPOINT_PURPOSE, admission_id, {
            "wallet_id": self._wallet_id, "namespace": self._namespace, "admission_id": admission_id, "payload": raw,
        })
        self._call(flow, "release", {})
        self._flow = None
        return self._checkpoint

    @exclusive
    def restore(self, saved):
        admission_id = self._admission["ref"]["id"] if self._admission else None
        self._require_idle()
        value = self._open(CHECKPOINT_PURPOSE, admission_id, saved)
        try:
            if (not isinstance(value, dict) or set(value) != {"wallet_id", "namespace", "admission_id", "payload"}
                    or value["wallet_id"] != self._wallet_id or value["namespace"] != self._namespace or value["admission_id"] != admission_id
                    or self._admission["ref"]["namespace"] != self._namespace or not protected_bytes(value["payload"])):
                raise ValueError("checkpoint context mismatch")
        except ValueError:
            raise PortError("malformed", "checkpoint context mismatch") from None
        flow, = self._call(self._wallet, "oid4vci.restore", {"raw": value["payload"]})
        try:
            restored, found = self._call(flow, "flow.admission", {})
            if not found or restored != self._admission:
                raise PortError("malformed", "restored admission mismatch")
        except Exception:
            self._call(flow, "release", {})
            raise
        self._flow = flow


def checkpoint_scenario(driver, offer_url, observed_at, lifetime):
    creation = driver.prepare(observed_at, lifetime)
    try:
        driver.allocate(creation)
    except RuntimeError as error:
        response, = error.args
        if not isinstance(response, dict) or "unavailable" not in response.get("codes", ()):
            raise
        driver.allocate()
    driver.receive(offer_url)
    try:
        driver.request_token()
    finally:
        checkpoint = driver.pause()
    return creation, checkpoint


def sample(directory):
    certificate = x509.load_pem_x509_certificate((HERE / "fixtures/issuer.pem").read_bytes())
    root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
    verifier = Verifier(certificate)
    repo = Repository()
    keys = KeyStore(namespace=str(uuid4()))
    holder, = keys.output("generate", {"algorithm": "ES256", "count": 1, "use": "credential_binding"})

    host = Host(repo, keys, root)
    binding = Binding(directory, host)
    wallet = None
    try:
        ports = {name: "python" for name in ["repository", "keys", "roots", "type_metadata", "http", "log", "key_attester", "wallet_attester"]}
        wallet, = binding.call(0, "open", {"repository_version": REPOSITORY_WIRE_VERSION, "ports": ports})
        binding.call(wallet, "credentials.list", {}, deadline_ms=1, expect_error="deadline_exceeded")
        disclosures = [b64url(encode(["fixed-name-salt", "name", "Alice"])), b64url(encode(["fixed-email-salt", "email", "private@example.com"]))]
        claims = {"iss": "https://localhost", "vct": "https://localhost/type", "iat": 1577836800,
                  "exp": 4102444800, "_sd_alg": "sha-256",
                  "_sd": [b64url(hashlib.sha256(value.encode()).digest()) for value in disclosures]}
        jwt = sign_jwt({"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(certificate.public_bytes(serialization.Encoding.DER))]}, claims, ec.derive_private_key(2, ec.SECP256R1()))
        raw = (jwt + "~" + "~".join(disclosures) + "~").encode()
        event, = binding.call(wallet, "credentials.receive", {"raw": b64(raw), "format": "dc+sd-jwt", "expectation": {"dataset": "bearer-example"}})
        listed, = binding.call(wallet, "credentials.list", {})
        if len(listed) != 1 or listed[0]["id"] != event["id"]:
            raise ValueError("received credential missing from host repository")
        bound_claims = {**claims, "cnf": {"jwk": holder["public"]}}
        jwt = sign_jwt({"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(certificate.public_bytes(serialization.Encoding.DER))]}, bound_claims, ec.derive_private_key(2, ec.SECP256R1()))
        bound_raw = (jwt + "~" + "~".join(disclosures) + "~").encode()
        bound, = binding.call(wallet, "credentials.import", {"raw": b64(bound_raw), "format": "dc+sd-jwt", "bound_keys": [holder]})
        listed, = binding.call(wallet, "credentials.list", {})
        if len(listed) != 2 or not any(item["id"] == bound["id"] and item["record"]["bound_key"] == holder["id"] for item in listed):
            raise ValueError("bound credential missing from host repository")
        exchange, = binding.call(wallet, "oid4vp.receive_dcapi_request", {"invocation": verifier.request()})
        session, = binding.call(exchange, "exchange.session", {})
        binding.call(session, "session.select", {"selections": [{"query_id": "identity", "credential_id": bound["id"], "disclose": [["name"]]}]})
        view, = binding.call(session, "session.view", {})
        binding.call(session, "session.approve", {"version": view["version"]})
        delivery, = binding.call(exchange, "exchange.send", {})
        disclosed = verifier.verify(delivery)
        if not all(host.calls[method] > 0 for method in ["repository.add", "repository.list", "repository.get", "repository.put", "key_store.sign"]):
            raise ValueError(f"host repository was bypassed: {host.calls}")
        print(json.dumps({"disclosed": disclosed, "host_calls": dict(host.calls)}, sort_keys=True))
        binding.call(wallet, "release", {})
        wallet = None
    finally:
        if wallet is not None:
            binding.call(wallet, "release", {})
        binding.close()


if __name__ == "__main__":
    print(f"Validated {validate_goldens()} ABI golden documents with jsonschema")
    with ThreadPoolExecutor(max_workers=1) as worker:
        worker.submit(sample, sys.argv[1]).result()
