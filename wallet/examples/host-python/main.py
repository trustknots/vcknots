import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import hashlib
import json
import struct
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from jsonschema import Draft202012Validator

from repository import PortError, Repository, parse_json, json_text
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
    def __init__(self, directory, host):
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
        try:
            if self.lib.wallet_is_cancelled(token):
                raise PortError("call_cancelled", "host call cancelled")
            document = parse_json(request.bytes())
            validate("repository-request" if method.bytes().decode().startswith("repository.") else "request", document)
            output = self.host.output(method.bytes().decode(), document, lambda: bool(self.lib.wallet_is_cancelled(token)))
            response = {"output": output}
        except PortError as error:
            response = {"error": {"codes": [error.code], "message": str(error)}}
        except Exception as error:
            self.failures.append(error)
            response = {"error": {"codes": ["internal"], "message": repr(error)}}
        data = encode(response)
        if not self.lib.python_response(out, Slice.from_bytes(data)):
            self.failures.append(MemoryError("host response allocation"))

    def call(self, handle, op, input, *, deadline_ms=None, expect_error=None):
        request = {"input": input}
        if deadline_ms is not None:
            request["deadline_ms"] = deadline_ms
        validate("op/" + op + "-request", request)
        data = encode(request)
        buffer = self.lib.wallet_call(handle, Slice.from_bytes(op.encode()), Slice.from_bytes(data))
        response = self.consume(buffer)
        validate("op/" + op + "-response", response)
        if self.failures:
            raise RuntimeError("Python callback failed") from self.failures[0]
        if "error" in response:
            error = response["error"]
            if not set(error["codes"]) <= ERROR_CODES:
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

    def output(self, method, request, cancelled):
        input = request["input"]
        self.calls[method] += 1
        if method.startswith("repository."):
            return self.repository.output(method.removeprefix("repository."), request, cancelled)
        if method.startswith("key_store."):
            return self.keys.output(method.removeprefix("key_store."), input)
        if method == "roots_of_trust.roots":
            return [{"certificate": b64(self.root.public_bytes(serialization.Encoding.DER))}]
        if method == "type_metadata.fetch":
            return b64(encode({"vct": "https://localhost/type", "name": "Example identity"}))
        if method == "log.handle":
            return {}
        raise PortError("unavailable", f"sample does not supply {method}")


def sample(directory):
    certificate = x509.load_pem_x509_certificate((HERE / "fixtures/issuer.pem").read_bytes())
    root = x509.load_pem_x509_certificate((HERE / "fixtures/root.pem").read_bytes())
    verifier = Verifier(certificate)
    repo = Repository()
    keys = KeyStore()
    holder, = keys.output("generate", {"algorithm": "ES256", "count": 1, "use": "credential_binding"})

    host = Host(repo, keys, root)
    binding = Binding(directory, host)
    wallet = None
    try:
        ports = {name: "python" for name in ["repository", "keys", "roots", "type_metadata", "http", "log", "key_attester", "wallet_attester"]}
        wallet, = binding.call(0, "open", {"repository_version": 2, "ports": ports})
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
