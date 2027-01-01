"""Test-only hardware substitute. Never imported or selected by GitKeep."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from gitkeep_cli import tpm

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class FakeTPM:
    def __init__(self):
        self.keys = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def create(self, name):
        tpm.check_name(name)
        if name in self.keys:
            raise tpm.TPMError("Key already exists")
        self.keys[name] = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def _key(self, name):
        if name not in self.keys:
            raise tpm.TPMError("Missing hardware protector")
        return self.keys[name]

    def wrap(self, name, secret):
        return self._key(name).public_key().encrypt(secret, OAEP)

    def unwrap(self, name, wrapped):
        return self._key(name).decrypt(wrapped, OAEP)

    def delete(self, name):
        self.keys.pop(name, None)
