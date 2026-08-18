"""
Real-Time Messaging App backend server: one thread per client connection, a shared
in-memory registry of who's online for instant relay, and SQLite for
durable storage / offline delivery. Several instances of this process
can run behind loadbalancer/load_balancer.py to scale horizontally.

The server is deliberately blind to message content: SEND payloads are
already AES-GCM ciphertext with an RSA-wrapped key (see crypto/encryption.py),
so it only ever routes and stores bytes it cannot decrypt.
"""

import argparse
import socket
import threading
import time

from common.protocol import recv_msg, send_msg
from server.database import Database


class ClientHandle:
    """A connected client's socket plus a lock so concurrent senders
    (the client's own handler thread, plus other threads relaying or
    broadcasting to it) never interleave writes on the same socket."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.send_lock = threading.Lock()

    def send(self, obj: dict) -> bool:
        try:
            with self.send_lock:
                send_msg(self.sock, obj)
            return True
        except OSError:
            return False


class ChatServer:
    def __init__(self, host: str, port: int, db_path: str):
        self.host = host
        self.port = port
        self.db = Database(db_path)
        self.clients: dict[str, ClientHandle] = {}
        self.clients_lock = threading.Lock()
        self._server_sock = None

    def start(self):
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(128)
        print(f"[ChatServer] listening on {self.host}:{self.port}")
        try:
            while True:
                conn, addr = self._server_sock.accept()
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            print("\n[ChatServer] shutting down")
        finally:
            self._server_sock.close()

    def _handle_client(self, conn: socket.socket, addr):
        handle = ClientHandle(conn)
        username = None
        try:
            while True:
                msg = recv_msg(conn)
                if msg is None:
                    break
                mtype = msg.get("type")

                if mtype == "REGISTER":
                    username = msg["username"]
                    self.db.upsert_user(username, msg["public_key"])
                    with self.clients_lock:
                        self.clients[username] = handle
                    handle.send({"type": "REGISTER_OK", "username": username})
                    self._deliver_offline(username, handle)
                    self._broadcast_user_list()

                elif mtype == "LIST_USERS":
                    handle.send({"type": "USER_LIST", "users": self.db.list_users()})

                elif mtype == "GET_PUBLIC_KEY":
                    target = msg["username"]
                    handle.send({
                        "type": "PUBLIC_KEY",
                        "username": target,
                        "public_key": self.db.get_public_key(target),
                    })

                elif mtype == "SEND":
                    self._route_message(msg)

                elif mtype == "PING":
                    handle.send({"type": "PONG", "server_time": time.time()})

        except (ConnectionError, OSError):
            pass
        finally:
            if username:
                with self.clients_lock:
                    if self.clients.get(username) is handle:
                        del self.clients[username]
                self._broadcast_user_list()
            conn.close()

    def _route_message(self, msg: dict):
        sender = msg["from"]
        recipient = msg["to"]
        payload = msg["payload"]  # {ciphertext, nonce, wrapped_key}, all base64 strings

        with self.clients_lock:
            recipient_handle = self.clients.get(recipient)

        delivered_live = False
        if recipient_handle:
            delivered_live = recipient_handle.send({
                "type": "MESSAGE",
                "from": sender,
                "payload": payload,
                "sent_at": time.time(),
            })

        # Persist regardless, so offline recipients get it on next login
        # and history survives a server restart.
        self.db.store_message(
            sender, recipient,
            payload["ciphertext"], payload["nonce"], payload["wrapped_key"],
            delivered=delivered_live,
        )

    def _deliver_offline(self, username: str, handle: ClientHandle):
        for item in self.db.fetch_undelivered(username):
            handle.send({
                "type": "MESSAGE",
                "from": item["sender"],
                "payload": {
                    "ciphertext": item["ciphertext"],
                    "nonce": item["nonce"],
                    "wrapped_key": item["wrapped_key"],
                },
                "sent_at": item["sent_at"],
            })

    def _broadcast_user_list(self):
        users = self.db.list_users()
        with self.clients_lock:
            targets = list(self.clients.values())
        for handle in targets:
            handle.send({"type": "USER_LIST", "users": users})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Real-Time Messaging App backend server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--db", default=None, help="SQLite file path (defaults to fastchat_<port>.db)")
    args = parser.parse_args()

    ChatServer(args.host, args.port, args.db or f"fastchat_{args.port}.db").start()
