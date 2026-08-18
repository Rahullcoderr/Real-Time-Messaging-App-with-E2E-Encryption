"""
Real-Time Messaging App CLI client.

Connects (usually through the load balancer, but a chat_server address
works directly too), registers an RSA public key, and from then on:
  - a background thread continuously reads framed messages off the
    socket so incoming chat and directory updates are delivered in
    real time without blocking the input prompt.
  - outgoing text is end-to-end encrypted client-side (see
    crypto/encryption.py) before it ever touches the socket -- the
    server only relays/stores ciphertext.
"""

import argparse
import os
import sys
import socket
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from common.protocol import recv_msg, send_msg
from crypto.encryption import (
    E2EEncryptor,
    generate_rsa_keypair,
    load_private_key,
    load_public_key,
    serialize_private_key,
    serialize_public_key,
)

KEY_DIR = os.path.join(os.path.dirname(__file__), "..", "keys")


class ChatClient:
    def __init__(self, username: str, host: str, port: int):
        self.username = username
        self.host = host
        self.port = port
        self.sock: socket.socket | None = None
        self.send_lock = threading.Lock()

        self.public_keys_cache: dict[str, object] = {}
        self.pubkey_events: dict[str, threading.Event] = {}
        self.pubkey_results: dict[str, str | None] = {}
        self.cache_lock = threading.Lock()

        self.known_users: list[str] = []

        self.private_key, self.public_key = self._load_or_create_keys()

    def _load_or_create_keys(self):
        os.makedirs(KEY_DIR, exist_ok=True)
        priv_path = os.path.join(KEY_DIR, f"{self.username}_private.pem")
        if os.path.exists(priv_path):
            with open(priv_path, "rb") as f:
                private_key = load_private_key(f.read())
            return private_key, private_key.public_key()

        private_key, public_key = generate_rsa_keypair()
        with open(priv_path, "wb") as f:
            f.write(serialize_private_key(private_key))
        return private_key, public_key

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port))
        self._send({
            "type": "REGISTER",
            "username": self.username,
            "public_key": serialize_public_key(self.public_key),
        })
        threading.Thread(target=self._listen_loop, daemon=True).start()

    def _send(self, obj: dict):
        with self.send_lock:
            send_msg(self.sock, obj)

    def _listen_loop(self):
        while True:
            msg = recv_msg(self.sock)
            if msg is None:
                print("\n[disconnected from server]")
                os._exit(1)
            self._dispatch(msg)

    def _dispatch(self, msg: dict):
        mtype = msg.get("type")

        if mtype == "MESSAGE":
            try:
                plaintext = E2EEncryptor.decrypt_message(msg["payload"], self.private_key)
            except Exception:
                plaintext = "<decryption failed>"
            print(f"\n[{msg['from']}] {plaintext}\n> ", end="", flush=True)

        elif mtype == "USER_LIST":
            self.known_users = msg["users"]

        elif mtype == "REGISTER_OK":
            print(f"[connected as {msg['username']}]")

        elif mtype == "PUBLIC_KEY":
            username = msg["username"]
            with self.cache_lock:
                self.pubkey_results[username] = msg["public_key"]
                event = self.pubkey_events.get(username)
            if event:
                event.set()

    def get_public_key(self, username: str, timeout: float = 5.0):
        with self.cache_lock:
            if username in self.public_keys_cache:
                return self.public_keys_cache[username]
            event = threading.Event()
            self.pubkey_events[username] = event

        self._send({"type": "GET_PUBLIC_KEY", "username": username})

        if not event.wait(timeout=timeout):
            with self.cache_lock:
                self.pubkey_events.pop(username, None)
            return None

        with self.cache_lock:
            pem = self.pubkey_results.pop(username, None)
            self.pubkey_events.pop(username, None)

        if pem is None:
            return None

        key = load_public_key(pem)
        with self.cache_lock:
            self.public_keys_cache[username] = key
        return key

    def send_message(self, recipient: str, text: str):
        public_key = self.get_public_key(recipient)
        if public_key is None:
            print(f"[unknown user: {recipient}]")
            return
        payload = E2EEncryptor.encrypt_message(text, public_key)
        self._send({"type": "SEND", "from": self.username, "to": recipient, "payload": payload})

    def request_user_list(self):
        self._send({"type": "LIST_USERS"})


def main():
    parser = argparse.ArgumentParser(description="Real-Time Messaging App CLI client")
    parser.add_argument("--username", required=True)
    parser.add_argument("--host", default="127.0.0.1", help="load balancer or server host")
    parser.add_argument("--port", type=int, default=9000, help="load balancer or server port")
    args = parser.parse_args()

    client = ChatClient(args.username, args.host, args.port)
    client.connect()

    print("Commands: /users   /msg <user> <text>   /quit")
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            break

        if not line:
            continue
        if line == "/quit":
            break
        elif line == "/users":
            client.request_user_list()
            import time
            time.sleep(0.3)
            print("online/known users:", client.known_users)
        elif line.startswith("/msg "):
            try:
                _, rest = line.split(" ", 1)
                recipient, text = rest.split(" ", 1)
            except ValueError:
                print("usage: /msg <user> <text>")
                continue
            client.send_message(recipient, text)
        else:
            print("Unknown command. Commands: /users   /msg <user> <text>   /quit")

    sys.exit(0)


if __name__ == "__main__":
    main()
