# Real-Time Messaging App with E2E Encryption

![Python](https://img.shields.io/badge/python-3.10%2B-blue)

A real-time, end-to-end encrypted chat application built with raw TCP
sockets, multithreading, SQLite-backed persistence, and a custom load
balancer for distributing clients across multiple chat servers.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Setup](#setup)
- [Running it](#running-it)
- [Protocol summary](#protocol-summary)
- [Security notes](#security-notes)
- [Possible extensions](#possible-extensions)

## Features

- **Socket programming** — a hand-rolled length-prefixed JSON framing
  protocol (`common/protocol.py`) over raw TCP sockets, no web
  framework in the hot path.
- **Threaded, concurrent messaging** — the server spawns one thread per
  client connection and maintains a shared, lock-protected registry of
  online users so messages are relayed the instant a recipient is
  online.
- **Database-backed storage** — SQLite stores the user directory and
  every message (as ciphertext), so offline recipients receive queued
  messages the next time they connect.
- **End-to-end encryption** — each user has a persistent RSA-2048
  keypair. Every message is encrypted client-side with a fresh
  AES-256-GCM key, and that key is wrapped with the recipient's RSA
  public key (hybrid/envelope encryption). The server only ever
  stores and forwards ciphertext — it cannot read message content.
- **Load balancing** — `loadbalancer/load_balancer.py` sits in front of
  N chat server instances and routes each new client connection to
  the backend with the lowest combined score of active connections and
  measured health-check latency, then transparently proxies the raw
  TCP stream.

## Architecture

```
                     ┌────────────────────┐
  Client A  ───┐     │   Load Balancer     │     ┌──▶ Chat Server 1 ──▶ fastchat_9001.db
                ├───▶│ (least-conn + ping) │─────┤
  Client B  ───┘     │  load_balancer.py   │     └──▶ Chat Server 2 ──▶ fastchat_9002.db
                     └────────────────────┘
```

- Clients talk to the load balancer, not directly to a chat server.
- The load balancer picks a backend per incoming connection and then
  pipes bytes bidirectionally — it never parses the chat protocol
  itself, keeping proxy overhead minimal.
- Each chat server independently tracks connected users and persists
  messages to its own SQLite database.
- Encryption/decryption happens entirely on the client; servers and
  the load balancer only ever see ciphertext.

## Project layout

```
Real-Time-Messaging-App-with-E2E-Encryption/
├── common/
│   └── protocol.py       # length-prefixed JSON framing over sockets
├── crypto/
│   └── encryption.py     # RSA-2048 + AES-256-GCM hybrid E2E encryption
├── server/
│   ├── chat_server.py    # threaded TCP chat server
│   └── database.py       # SQLite storage layer
├── client/
│   └── chat_client.py    # CLI client
├── loadbalancer/
│   └── load_balancer.py  # least-connections + latency-aware TCP proxy
├── keys/                 # per-user private keys (generated at runtime, gitignored)
├── requirements.txt
└── README.md
```

## Setup

Requires Python 3.10+.

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Running it

1. Start one or more chat servers, each on its own port:

   ```bash
   python -m server.chat_server --port 9001
   python -m server.chat_server --port 9002
   ```

2. Start the load balancer, pointing it at those backends:

   ```bash
   python -m loadbalancer.load_balancer --port 9000 --backends 127.0.0.1:9001,127.0.0.1:9002
   ```

3. Start clients (in separate terminals), connecting to the load
   balancer's port:

   ```bash
   python -m client.chat_client --username alice --host 127.0.0.1 --port 9000
   python -m client.chat_client --username bob   --host 127.0.0.1 --port 9000
   ```

4. In a client prompt:

   ```
   > /users
   > /msg bob hello there!
   > /quit
   ```

   The first time a client sends to a given recipient it fetches that
   recipient's RSA public key from the server (a directory lookup, not
   a trust decision the server can override — it never has the private
   key). Messages sent while the recipient is offline are queued in
   SQLite and delivered automatically the next time they connect.

You can also run a single chat server directly without the load
balancer by pointing clients straight at its `--port`.

## Protocol summary

All messages are JSON objects, framed with a 4-byte big-endian length
prefix. Message `type`s:

| Type            | Direction       | Purpose                                   |
|-----------------|-----------------|--------------------------------------------|
| `REGISTER`      | client → server | announce username + RSA public key         |
| `REGISTER_OK`   | server → client | registration acknowledged                  |
| `LIST_USERS`    | client → server | request the known-user directory           |
| `USER_LIST`     | server → client | directory snapshot (sent on change too)     |
| `GET_PUBLIC_KEY`| client → server | look up a user's RSA public key             |
| `PUBLIC_KEY`    | server → client | response to the above                       |
| `SEND`          | client → server | deliver an encrypted message                |
| `MESSAGE`       | server → client | relay an encrypted message (live or queued) |
| `PING`/`PONG`   | both            | liveness / latency check                    |

## Security notes

- Message confidentiality and integrity rely on AES-256-GCM; key
  distribution relies on RSA-OAEP, so only the holder of the matching
  private key (kept locally in `keys/`, never transmitted) can decrypt.
- The server acts purely as an encrypted-message router and directory —
  it cannot decrypt stored or in-flight messages.
- This is a course project, not a hardened production system: there is
  no authentication beyond a claimed username (anyone can register any
  name), no protection against a malicious server swapping public keys
  (no key-pinning/verification UI), and no forward secrecy (keys are
  long-lived rather than rotated per session).

## Possible extensions

- Password/token-based authentication instead of trust-on-claim usernames.
- Per-session ephemeral keys (e.g. an X3DH/Double-Ratchet-style handshake)
  for forward secrecy.
- Group chat / channels, delivery receipts, typing indicators.
- Swap the length-prefixed proxy in the load balancer for a
  protocol-aware one (e.g. weighted round robin with sticky sessions)
  if server-side session affinity becomes necessary.
- Containerize each component (`Dockerfile` per service + `docker-compose.yml`)
  for easier multi-backend demos.
