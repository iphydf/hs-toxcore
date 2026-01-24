#!/usr/bin/env python3
"""Security regression checks for tox-gateway, tox-dht-node, and webservice."""
import argparse
import http.client
import os
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import dataclass

BAD_GATEWAY_PATHS = (
    "/0.0.0.0/33445",
    "/::/33445",
    "/fd00::1/33445",
    "/169.254.0.1/33445",
    "/169.254.255.1/33445",
    "/224.0.0.1/33445",
    "/64:ff9b::1/33445",
    "/::ffff:0.0.0.0/33445",
    "/::ffff:0:127.0.0.1/33445",
    "/198.51.100.1/0",
    "/198.51.100.1/-1",
    "/198.51.100.1/0x10",
)


@dataclass(frozen=True)
class Binaries:
    gateway: str
    dht_node: str
    webservice: str


_BINARIES: Binaries | None = None


def binaries() -> Binaries:
    assert _BINARIES is not None, "binaries not configured; run via main()"
    return _BINARIES


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def ws_upgrade(port: int, path: str) -> tuple[socket.socket, str]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    try:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        status = buf.split(b"\r\n", 1)[0].decode("latin1")
        return sock, status
    except BaseException:
        sock.close()
        raise


class GatewayTest(unittest.TestCase):
    port: int
    proc: subprocess.Popen[bytes]

    @classmethod
    def setUpClass(cls) -> None:
        cls.port = free_port()
        env = dict(os.environ, PORT=str(cls.port))
        cls.proc = subprocess.Popen(
            [binaries().gateway],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.addClassCleanup(stop, cls.proc)
        wait_port(cls.port)

    def test_rejects_non_public_hosts_and_bad_ports(self) -> None:
        for path in BAD_GATEWAY_PATHS:
            with self.subTest(path=path):
                sock, status = ws_upgrade(self.port, path)
                sock.close()
                self.assertNotIn(" 101 ", status, f"accepted {path}: {status}")

    def test_closes_idle_websocket_after_handshake_timeout(self) -> None:
        sock, status = ws_upgrade(self.port, "/198.51.100.1/33445")
        with sock:
            self.assertIn(" 101 ", status, f"rejected valid path: {status}")
            # Handshake timeout is 10 s.
            sock.settimeout(13.0)
            try:
                data = sock.recv(1024)
            except TimeoutError:
                self.fail("kept an idle WebSocket open past 13 s")
            # Expect EOF or a WebSocket close frame (opcode 0x8).
            if data:
                self.assertEqual(data[0] & 0x0F, 0x8, f"unexpected frame: {data!r}")


class DhtNodeTest(unittest.TestCase):
    def test_save_file_is_private_under_open_umask(self) -> None:
        dht_node = binaries().dht_node
        id_out = subprocess.check_output(
            [dht_node, "--no-local-discovery", "--no-udp", "--seed", "7", "--print-id"],
            text=True,
        )
        dummy_pk = next(
            line.split()[1] for line in id_out.splitlines() if line.startswith("DHT_ID ")
        )
        with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR")) as work:
            save_path = os.path.join(work, "node.tox")
            old_umask = os.umask(0)
            try:
                node = subprocess.Popen(
                    [
                        dht_node,
                        "--no-local-discovery",
                        "--no-udp",
                        "--seed",
                        "8",
                        "--bootstrap",
                        f"127.0.0.1:1:{dummy_pk}",
                        "--save",
                        save_path,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    deadline = time.monotonic() + 10.0
                    while not os.path.exists(save_path) and time.monotonic() < deadline:
                        time.sleep(0.05)
                finally:
                    stop(node)
            finally:
                os.umask(old_umask)

            self.assertTrue(os.path.exists(save_path), "did not write save file")
            mode = stat.S_IMODE(os.stat(save_path).st_mode)
            self.assertEqual(mode, 0o600, f"save file mode is {oct(mode)}, expected 0o600")

    def test_fails_on_unreadable_save_path(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.environ.get("TEST_TMPDIR")) as work:
            bad_save = os.path.join(work, "a-dir")
            os.makedirs(bad_save)
            result = subprocess.run(
                [binaries().dht_node, "--no-local-discovery", "--no-udp", "--save", bad_save, "--print-id"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0, "ignored an unreadable --save directory")


class WebserviceTest(unittest.TestCase):
    port: int
    proc: subprocess.Popen[bytes]

    @classmethod
    def setUpClass(cls) -> None:
        cls.port = free_port()
        cls.proc = subprocess.Popen(
            [binaries().webservice, str(cls.port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.addClassCleanup(stop, cls.proc)
        wait_port(cls.port)

    def _get_status(self, path: str) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3.0)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    def test_rejects_negative_random_size(self) -> None:
        self.assertEqual(self._get_status("/random?size=-1"), 400)

    def test_rejects_huge_random_size(self) -> None:
        self.assertEqual(self._get_status("/random?size=1000000"), 400)

    def test_rejects_oversized_post_body(self) -> None:
        # Watch for an early status line while streaming, in case the server
        # replies and closes before draining the body.
        body_len = 2 * 1024 * 1024
        hdr = (
            "POST /parse HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            "Content-Type: application/octet-stream\r\n"
            f"Content-Length: {body_len}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        chunk = b"\x00" * 16384
        sent = 0
        resp = b""
        with socket.create_connection(("127.0.0.1", self.port), timeout=5.0) as sock:
            sock.sendall(hdr)
            while sent < body_len and b"\r\n" not in resp:
                rlist, wlist, _ = select.select([sock], [sock], [], 5.0)
                if rlist:
                    data = sock.recv(4096)
                    if not data:
                        break
                    resp += data
                elif wlist:
                    try:
                        sent += sock.send(chunk[: body_len - sent])
                    except OSError:
                        break
                else:
                    self.fail("timed out streaming oversized POST /parse")
            while b"\r\n" not in resp:
                data = sock.recv(4096)
                if not data:
                    break
                resp += data
        status_line = resp.split(b"\r\n", 1)[0].decode("latin1")
        self.assertIn(" 413 ", status_line, f"got {status_line!r}, expected 413")


def main() -> None:
    global _BINARIES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--dht-node", required=True)
    parser.add_argument("--webservice", required=True)
    args, rest = parser.parse_known_args()
    _BINARIES = Binaries(
        gateway=args.gateway,
        dht_node=args.dht_node,
        webservice=args.webservice,
    )
    unittest.main(argv=[sys.argv[0], *rest])


if __name__ == "__main__":
    main()
