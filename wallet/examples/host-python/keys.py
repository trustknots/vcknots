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


KEY_STORE_WIRE_VERSION = "1.0.0"


def spec_key(spec):
    # Protection lists compare in order, with null and empty lists equal.
    return (spec.get("algorithm"), spec.get("count"), spec.get("use"), spec.get("storage") or [], spec.get("user_authentication") or [])


def id_value(value):
    if not isinstance(value, str) or not value:
        raise PortError("malformed", "invalid ID")


class KeyStore:
    def __init__(self, *, namespace=None):
        self._prefix = f"test-key-{namespace}" if namespace else "test-key"
        self.keys = {}
        self.allocations = {}
        self.next_key = 4
        self.lock = Lock()

    def allocated(self, id):
        return any(any(ref["id"] == id for ref in a["refs"]) for a in self.allocations.values())

    def create(self, input, deliver, on_publish=None):
        if input["algorithm"] != "ES256" or input.get("storage") or input.get("user_authentication"):
            raise PortError("unsupported", "test store supports only unprotected ES256")
        if input["count"] < 1 or input["use"] not in ["credential_binding", "client_instance", "dpop"]:
            raise PortError("internal", "invalid key specification")
        keys, refs = self.keys.copy(), []
        end = self.next_key + input["count"]
        for number in range(self.next_key, end):
            private = ec.derive_private_key(number, ec.SECP256R1())
            id = f"{self._prefix}-{number}"
            keys[id] = private
            refs.append({"id": id, "algorithm": "ES256", "public": public_jwk(private)})
        if deliver is not None and not deliver(refs):
            return
        self.keys = keys
        self.next_key = end
        if on_publish is not None:
            on_publish(refs)
        return refs

    def output(self, method, input, *, deliver=None):
        with self.lock:
            if method == "algorithms":
                return ["ES256"]
            if method == "capabilities":
                return {"key_store_version": KEY_STORE_WIRE_VERSION}
            if method == "generate":
                return self.create(input, deliver)
            if method == "allocate":
                id_value(input["id"])
                stored = self.allocations.get(input["id"])
                if stored is not None and (stored["released"] or stored["retired"]):
                    raise PortError("invalidated", "allocation was released")
                if stored is not None:
                    if spec_key(stored["spec"]) != spec_key(input["spec"]):
                        raise PortError("internal", "allocation has another Spec")
                    refs = [dict(ref) for ref in stored["refs"]]
                    if deliver is not None:
                        deliver(refs)
                        return
                    return refs
                # The allocation exists once its keys are published, so a retry
                # after a lost reply returns the same batch.
                def publish(refs):
                    self.allocations[input["id"]] = {"spec": dict(input["spec"]), "refs": [dict(ref) for ref in refs], "released": False, "retired": set()}
                return self.create(input["spec"], deliver, publish)
            if method == "release":
                id_value(input["id"])
                stored = self.allocations.get(input["id"], {"spec": {}, "refs": [], "released": False, "retired": set()})
                if stored["retired"]:
                    raise PortError("internal", "release after a member retired")
                for ref in stored["refs"]:
                    self.keys.pop(ref["id"], None)
                self.allocations[input["id"]] = {**stored, "released": True}
                return {}
            if method == "retire":
                id_value(input["id"])
                id_value(input["key_id"])
                stored = self.allocations.get(input["id"])
                if stored is None or not any(ref["id"] == input["key_id"] for ref in stored["refs"]):
                    raise PortError("internal", "key outside the allocation")
                self.keys.pop(input["key_id"], None)
                stored["retired"].add(input["key_id"])
                return {}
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
                if any(self.allocated(id) for id in input):
                    raise PortError("internal", "allocated keys leave only by release or retire")
                for id in input:
                    self.keys.pop(id, None)
                return {}
            raise PortError("internal", f"unknown key method: {method}")
