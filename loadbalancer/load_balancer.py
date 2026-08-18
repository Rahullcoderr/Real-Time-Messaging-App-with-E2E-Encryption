"""
TCP load balancer for the messaging app's backend servers.

Sits in front of N chat_server.py instances, accepts client TCP
connections, and picks a backend for each new connection based on two
metrics: current active proxied connections (load) and last-measured
health-check latency (responsiveness). It then splices bytes between
client and backend with two forwarding threads, so the rest of the
protocol (framing, encryption, etc.) is completely opaque to it -- it
never parses application data, keeping per-connection overhead low.
"""

import argparse
import socket
import threading
import time


class Backend:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.active_connections = 0
        self.latency_ms = float("inf")
        self.lock = threading.Lock()

    def address(self):
        return (self.host, self.port)

    def __str__(self):
        return f"{self.host}:{self.port}"


class LoadBalancer:
    def __init__(self, listen_host, listen_port, backends, health_interval=5.0):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.backends = backends
        self.health_interval = health_interval

    def start(self):
        threading.Thread(target=self._health_check_loop, daemon=True).start()

        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_sock.bind((self.listen_host, self.listen_port))
        server_sock.listen(256)
        print(f"[LoadBalancer] listening on {self.listen_host}:{self.listen_port}, "
              f"backends={[str(b) for b in self.backends]}")
        try:
            while True:
                client_conn, addr = server_sock.accept()
                threading.Thread(target=self._handle_client, args=(client_conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            print("\n[LoadBalancer] shutting down")
        finally:
            server_sock.close()

    def _pick_backend(self) -> Backend:
        """Least-connections, tie-broken by latency. Prefer backends that
        have answered a health check at least once; fall back to all of
        them if none have (e.g. right at startup)."""
        healthy = [b for b in self.backends if b.latency_ms != float("inf")]
        candidates = healthy or self.backends
        return min(candidates, key=lambda b: (b.active_connections, b.latency_ms))

    def _handle_client(self, client_conn: socket.socket, addr):
        backend = self._pick_backend()
        try:
            backend_conn = socket.create_connection(backend.address(), timeout=5)
        except OSError as exc:
            print(f"[LoadBalancer] backend {backend} unreachable: {exc}")
            client_conn.close()
            return

        with backend.lock:
            backend.active_connections += 1
        print(f"[LoadBalancer] {addr} -> {backend} "
              f"(active={backend.active_connections}, latency={backend.latency_ms:.1f}ms)")

        forward = threading.Thread(target=self._pipe, args=(client_conn, backend_conn))
        backward = threading.Thread(target=self._pipe, args=(backend_conn, client_conn))
        forward.start()
        backward.start()
        forward.join()
        backward.join()

        with backend.lock:
            backend.active_connections = max(0, backend.active_connections - 1)
        client_conn.close()
        backend_conn.close()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket):
        try:
            while True:
                data = src.recv(4096)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _health_check_loop(self):
        while True:
            for backend in self.backends:
                start = time.monotonic()
                try:
                    with socket.create_connection(backend.address(), timeout=2):
                        backend.latency_ms = (time.monotonic() - start) * 1000
                except OSError:
                    backend.latency_ms = float("inf")
            time.sleep(self.health_interval)


def _parse_backends(spec: str):
    backends = []
    for hp in spec.split(","):
        hp = hp.strip()
        if not hp:
            continue
        host, port = hp.rsplit(":", 1)
        backends.append(Backend(host, int(port)))
    if not backends:
        raise ValueError("--backends must list at least one host:port")
    return backends


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Real-Time Messaging App TCP load balancer")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument(
        "--backends", required=True,
        help="Comma-separated host:port list of chat_server instances, "
             "e.g. 127.0.0.1:9001,127.0.0.1:9002",
    )
    parser.add_argument("--health-interval", type=float, default=5.0)
    args = parser.parse_args()

    LoadBalancer(
        args.host, args.port, _parse_backends(args.backends), args.health_interval
    ).start()
