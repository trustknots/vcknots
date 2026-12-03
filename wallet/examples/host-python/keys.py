import base64
from threading import Lock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from repository import PortError


def public_jwk(key):
    numbers = key.public_key().public_numbers()
    def coordinate(value):
        return base64.urlsafe_b64encode(value.to_bytes(32, "big")).rstrip(b"=").decode()
    return {"kty": "EC", "crv": "P-256", "x": coordinate(numbers.x), "y": coordinate(numbers.y)}


class KeyStore:
    def __init__(self):
        self.keys = {}
        self.next_key = 4
        self.lock = Lock()

    def output(self, method, input):
        with self.lock:
            if method == "algorithms":
                return ["ES256"]
            if method == "generate":
                if input["algorithm"] != "ES256" or input.get("storage") or input.get("user_authentication"):
                    raise PortError("unsupported", "test store supports only unprotected ES256")
                if input["count"] < 1 or input["use"] not in ["credential_binding", "client_instance", "dpop"]:
                    raise PortError("internal", "invalid key specification")
                refs = []
                for _ in range(input["count"]):
                    private = ec.derive_private_key(self.next_key, ec.SECP256R1())
                    id = f"test-key-{self.next_key}"
                    self.next_key += 1
                    self.keys[id] = private
                    refs.append({"id": id, "algorithm": "ES256", "public": public_jwk(private)})
                return refs
            if method == "sign":
                if input["algorithm"] != "ES256":
                    raise PortError("unsupported", "test store supports only ES256")
                private = self.keys.get(input["id"])
                if private is None:
                    raise PortError("invalidated", "test key does not exist")
                message = base64.b64decode(input["message"], validate=True)
                signature = private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
                return {"signature": base64.b64encode(signature).decode(), "encoding": "der"}
            if method == "delete":
                for id in input:
                    self.keys.pop(id, None)
                return {}
            raise PortError("internal", f"unknown key method: {method}")
