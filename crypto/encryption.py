"""
Hybrid end-to-end encryption for the Real-Time Messaging App.

Each user has a long-lived RSA-2048 keypair. Every chat message is
encrypted with a fresh AES-256-GCM key (fast, authenticated), and that
one-time AES key is wrapped with the recipient's RSA public key
(RSA-OAEP). The server only ever stores/relays the resulting ciphertext
blob, so it never has access to plaintext or key material -- messages
are only readable by the intended recipient.
"""

import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_KEY_SIZE = 2048
AES_KEY_BITS = 256
GCM_NONCE_SIZE = 12


def generate_rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    return private_key, private_key.public_key()


def serialize_public_key(public_key) -> str:
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")


def load_public_key(pem_str: str):
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))


def serialize_private_key(private_key, password: bytes = None) -> bytes:
    encryption = (
        serialization.NoEncryption()
        if password is None
        else serialization.BestAvailableEncryption(password)
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def load_private_key(pem_bytes: bytes, password: bytes = None):
    return serialization.load_pem_private_key(pem_bytes, password=password)


def _rsa_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _rsa_decrypt(private_key, data: bytes) -> bytes:
    return private_key.decrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


class E2EEncryptor:
    """Envelope encryption: AES-256-GCM payload + RSA-OAEP wrapped key."""

    @staticmethod
    def encrypt_message(plaintext: str, recipient_public_key) -> dict:
        aes_key = AESGCM.generate_key(bit_length=AES_KEY_BITS)
        nonce = os.urandom(GCM_NONCE_SIZE)
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), None)
        wrapped_key = _rsa_encrypt(recipient_public_key, aes_key)
        return {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "wrapped_key": base64.b64encode(wrapped_key).decode(),
        }

    @staticmethod
    def decrypt_message(payload: dict, recipient_private_key) -> str:
        aes_key = _rsa_decrypt(recipient_private_key, base64.b64decode(payload["wrapped_key"]))
        nonce = base64.b64decode(payload["nonce"])
        ciphertext = base64.b64decode(payload["ciphertext"])
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
