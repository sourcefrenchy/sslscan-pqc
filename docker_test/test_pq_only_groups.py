#!/usr/bin/env python3
"""Checks that TLSv1.3 is detected on servers that accept only one key exchange group.

Needs the openssl 3.5+ command line tool; set OPENSSL to choose which one."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

OPENSSL = os.environ.get("OPENSSL", "openssl")
GROUPS = ["X25519", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
          "MLKEM512", "MLKEM768", "MLKEM1024"]


class PostQuantumOnlyGroupsTest(unittest.TestCase):
    def test_single_group_servers(self):
        scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                           cwd=root, check=True, capture_output=True)
            for group in GROUPS:
                with self.subTest(group=group):
                    self.scan(scanner, root, group)

    def scan(self, scanner, root, group):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = subprocess.Popen(
            [OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-key", str(root / "key.pem"),
             "-cert", str(root / "cert.pem"), "-tls1_3", "-groups", group, "-quiet"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    self.fail("Local TLS server exited before the scan")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("Local TLS server did not start")
            report = root / "report.xml"
            result = subprocess.run(
                [str(scanner), "--no-colour", "--no-heartbleed", "--no-compression", "--no-fallback",
                 "--no-renegotiation", f"--xml={report}", f"127.0.0.1:{port}"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            xml = ET.parse(report)
            tls13 = xml.find(".//protocol[@type='tls'][@version='1.3']")
            self.assertEqual(tls13.get("enabled"), "1", result.stdout)
            self.assertIsNotNone(xml.find(".//cipher[@sslversion='TLSv1.3']"), result.stdout)
            self.assertEqual(len(xml.findall(".//group[@sslversion='TLSv1.3']")), 1, result.stdout)
            self.assertIsNotNone(xml.find(".//certificate"), result.stdout)
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    unittest.main()
