#!/usr/bin/env python3
"""Scans local TLS servers with --json and checks the result.

Run with `make check`.  Needs the openssl 3.5+ command line tool; set OPENSSL to choose which one.
"""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

SSLSCAN = str(Path(os.environ.get("SSLSCAN", "./sslscan")).resolve())
OPENSSL = os.environ.get("OPENSSL", "openssl")
NASTY = 'Ev"il\\ ]]> </x> é \x1b[31m'


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def unique_keys(pairs):
    keys = [k for k, _ in pairs]
    assert len(keys) == len(set(keys)), f"duplicate key in {keys}"
    return dict(pairs)


def parse(text):
    return json.loads(text, object_pairs_hook=unique_keys)


class JsonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        (cls.dir / "req.cnf").write_text(
            "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nsubjectAltName=DNS:localhost,DNS:*.example.com,IP:127.0.0.1,IP:::1\n")
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "9",
                        "-config", cls.dir / "req.cnf", "-extensions", "ext", "-utf8", "-set_serial", "0x1234567890abcdef",
                        "-subj", "/O=" + NASTY.replace("\\", "\\\\").replace("/", "\\/") + "/CN=localhost",
                        "-keyout", cls.dir / "key.pem", "-out", cls.dir / "cert.pem"], check=True, capture_output=True)
        cls.port = free_port()
        cls.server = cls.serve(cls.port, "-cert", "cert.pem", "-key", "key.pem", "-verify", "1", "-CAfile", "cert.pem")

    @classmethod
    def serve(cls, port, *args):
        server = subprocess.Popen([OPENSSL, "s_server", "-accept", str(port), "-quiet", *args], cwd=cls.dir,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("localhost", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        return server

    @classmethod
    def tearDownClass(cls):
        cls.server.kill()
        cls.server.wait()
        cls.tmp.cleanup()

    def sslscan(self, *args, code=0):
        p = subprocess.run([SSLSCAN, *map(str, args)], capture_output=True, timeout=120)
        self.assertEqual(p.returncode, code, p.stderr)
        self.assertNotIn(b"runtime error", p.stderr)
        return p.stdout.decode()

    def test_certificate_text_cannot_break_out(self):
        """A certificate's names are the server's choice: "]]>" must not end the XML's CDATA sections, and a control
        character must reach neither the XML nor the terminal."""
        name = "a]]><injected/>b\x1b[2Jc\u009b2Jd\u202ee"
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-utf8",
                        "-subj", "/CN=" + name.replace("/", "\\/"),
                        "-addext", "subjectAltName=DNS:x]]><alt/>.test," + ",".join(f"DNS:h{i:03}.example.test" for i in range(100)),
                        "-keyout", self.dir / "nasty-key.pem", "-out", self.dir / "nasty-cert.pem"], check=True, capture_output=True)
        port = free_port()
        server = self.serve(port, "-cert", "nasty-cert.pem", "-key", "nasty-key.pem")
        try:
            xml = self.dir / "nasty.xml"
            text = self.sslscan("--no-colour", "--show-certificate", f"--xml={xml}", f"127.0.0.1:{port}")
            for bad in ("\x1b", "\u009b", "\u202e"):
                self.assertNotIn(bad, text)
            self.assertIn("Subject:  a]]><injected/>b?[2Jc?2Jd?e", text)
            self.assertIn("DNS:h099.example.test\n", text)  # The whole list, longer than any fixed buffer.
            root = ET.parse(xml).getroot()
            self.assertEqual([e.tag for e in root.iter() if e.tag in ("injected", "alt")], [])
            self.assertIn("a]]><injected/>b?[2Jc?2Jd?e", [e.text for e in root.iter("subject")])
            self.assertTrue(any(e.text.startswith("DNS:x]]><alt/>.test, ") for e in root.iter("altnames")))
        finally:
            server.kill()
            server.wait()

    def test_full_scan_matches_xml(self):
        out, xml = self.dir / "out.json", self.dir / "out.xml"
        text = self.sslscan("--show-sigs", "--show-times", "--show-client-cas", "--show-ciphers", f"--json={out}", f"--xml={xml}", f"localhost:{self.port}")
        self.assertIn("Testing SSL server", text)
        doc = parse(out.read_text("utf-8"))
        self.assertEqual(doc["format"], 1)
        self.assertEqual(doc["errors"], [])
        [r] = doc["results"]
        self.assertEqual((r["host"], r["port"], r["sni"], r["connected"]), ("localhost", self.port, "localhost", True))
        self.assertRegex(r["started"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIs(r["protocols"]["TLSv1.3"], True)
        self.assertIs(r["protocols"]["SSLv2"], False)
        self.assertNotIn("pqc", r)

        # The certificate's text breaks the XML, so read only the part before it.
        head = xml.read_text("utf-8", "replace").split(" <certificates>")[0]
        x = ET.fromstring(head + "</ssltest></document>")
        def rows(tag, *names):
            return [tuple(e.get(n) for n in names) for e in x.iter(tag)]
        self.assertEqual([(c["protocol"], c["name"], c["id"], str(c["bits"]), c["strength"], c["status"]) for c in r["ciphers"]],
                         rows("cipher", "sslversion", "cipher", "id", "bits", "strength", "status"))
        self.assertEqual([(g["protocol"], g["name"], g["id"], str(g["bits"]), g["strength"]) for g in r["groups"]],
                         rows("group", "sslversion", "name", "id", "bits", "strength"))
        self.assertEqual([(s["protocol"], s["name"], s["id"]) for s in r["signature_algorithms"]],
                         rows("connection-signature-algorithm", "sslversion", "name", "id"))
        self.assertEqual([(h["protocol"], str(int(h["vulnerable"]))) for h in r["heartbleed"]], rows("heartbleed", "sslversion", "vulnerable"))
        self.assertEqual([(c["name"], c["provider"]) for c in r["client_ciphers"]], rows("client-cipher", "cipher", "provider"))
        self.assertEqual([(str(int(r["renegotiation"][k]))) for k in ("supported", "secure")], list(rows("renegotiation", "supported", "secure")[0]))
        self.assertEqual([str(int(r["fallback_scsv"]))] if "fallback_scsv" in r else [], [v for v, in rows("fallback", "supported")])
        self.assertTrue(r["ciphers"] and r["groups"] and r["signature_algorithms"])
        self.assertTrue(all(isinstance(c["time_ms"], int) for c in r["ciphers"]))
        self.assertTrue(any(c.get("curve") and c.get("key_exchange_bits") for c in r["ciphers"]))
        self.assertEqual(len(r["client_cas"]), 1)

        [c] = r["certificates"]
        self.assertEqual(c["common_name"], "localhost")
        self.assertIn('Ev\\"il', c["subject"])
        self.assertIn("é", c["subject"])
        self.assertEqual(c["alt_names"], ["DNS:localhost", "DNS:*.example.com", "IP:127.0.0.1", "IP:::1"])
        self.assertEqual(c["serial"], "1234567890abcdef")
        self.assertEqual(c["key"], {"type": "EC", "bits": 256, "curve": "prime256v1"})
        self.assertEqual((c["self_signed"], c["expired"], c["not_yet_valid"]), (True, False, False))
        self.assertRegex(c["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertNotIn("pem", c)

    def test_stdout_has_only_json(self):
        for flag in ("--json", "--json=-"):
            text = self.sslscan("--show-certificate", "--ocsp", "--show-client-cas", "--verbose", "--no-heartbleed", flag, f"localhost:{self.port}")
            [r] = parse(text)["results"]
            [c] = r["certificates"]
            self.assertEqual(r["ocsp"], {"stapled": False, "responses": []})
            self.assertTrue(text.endswith("}\n"))
            self.assertIsNone(re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", text))
            self.assertEqual(c["pem"], (self.dir / "cert.pem").read_text())
            san = [e for e in c["extensions"] if e["name"] == "X509v3 Subject Alternative Name"]
            self.assertIs(san[0]["critical"], False)
            self.assertIn("DNS:localhost", san[0]["value"])

    def test_ocsp(self):
        def openssl(*args):
            subprocess.run([OPENSSL, *args], cwd=self.dir, check=True, capture_output=True)
        # OpenSSL doesn't staple a response for a self-signed certificate, so this needs a CA.
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=leaf", "-keyout", "leaf.key", "-out", "leaf.csr")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "cert.pem", "-CAkey", "key.pem", "-set_serial", "0x1234", "-days", "9", "-out", "leaf.pem")
        for entry, status in (("V\t491231235959Z\t\t", "good"), ("R\t491231235959Z\t260102030405Z\t", "revoked")):
            (self.dir / "index.txt").write_text(entry + "1234\tunknown\t/CN=leaf\n")
            openssl("ocsp", "-index", "index.txt", "-rsigner", "cert.pem", "-rkey", "key.pem", "-CA", "cert.pem", "-issuer", "cert.pem",
                    "-serial", "0x1234", "-ndays", "3", "-respout", "ocsp.der", "-noverify")
            port = free_port()
            server = self.serve(port, "-cert", "leaf.pem", "-key", "leaf.key", "-cert_chain", "cert.pem", "-CAfile", "cert.pem",
                                "-status", "-status_file", "ocsp.der")
            try:
                [r] = parse(self.sslscan("--ocsp", "--no-ciphersuites", "--no-groups", "--no-heartbleed", "--no-fallback", "--no-renegotiation", "--no-compression", "--json", f"localhost:{port}"))["results"]
            finally:
                server.kill()
                server.wait()
            self.assertEqual(r["errors"], [])
            self.assertIs(r["ocsp"]["stapled"], True)
            [o] = r["ocsp"]["responses"]
            self.assertEqual((o["status"], o.get("revoked")), (status, "2026-01-02T03:04:05Z" if status == "revoked" else None))
            self.assertLess(o["this_update"], o["next_update"])

    def test_pqc(self):
        xml = self.dir / "pqc.xml"
        [r] = parse(self.sslscan("--pqc", "--json", f"--xml={xml}", f"localhost:{self.port}"))["results"]
        x = ET.parse(xml).find(".//pqc")
        p = r["pqc"]
        self.assertEqual((p["verdict"], p["browser_group"]), (x.get("verdict"), x.get("browser-group")))
        self.assertTrue(p["summary"])
        self.assertEqual([(f["id"], f["severity"], f["text"], f["action"] or "", f["source"] or "") for f in p["findings"]],
                         [tuple(f.get(n) for n in ("id", "severity", "text", "action", "source")) for f in x.findall("finding")])
        self.assertEqual({k: (v["met"], v["missing"] or "") for k, v in p["profiles"].items()},
                         {f.get("id"): (f.get("met"), f.get("missing")) for f in x.findall("profile")})
        self.assertEqual([(g["id"], g["name"], g["kind"]) for g in p["groups"]],
                         [(g.get("id"), g.get("name"), g.get("kind")) for g in x.findall("pqc-group")])
        self.assertEqual([[c["key"] for c in chain["certificates"]] for chain in p["chains"]],
                         [[c.get("key") for c in chain] for chain in x.findall("pqc-chain")])
        self.assertNotIn("ciphers", r)  # Not tested, so not there, rather than empty.
        self.assertEqual(r["errors"], [])

    def test_several_targets(self):
        closed = free_port()
        targets = self.dir / "targets.txt"
        targets.write_text(f"no-such-host.invalid\n127.0.0.1:{closed}\nlocalhost:{self.port}\n")
        xml = self.dir / "several.xml"
        doc = parse(self.sslscan("--pqc", "--json", f"--xml={xml}", f"--targets={targets}"))
        self.assertEqual([(r["host"], r["port"], r["connected"]) for r in doc["results"]],
                         [("no-such-host.invalid", 443, False), ("127.0.0.1", closed, False), ("localhost", self.port, True)])
        self.assertIn("resolve", doc["results"][0]["errors"][0])
        self.assertIn("connection", doc["results"][1]["errors"][0])
        self.assertIn("pqc", doc["results"][2])
        self.assertEqual(doc["errors"], [])
        # printf_error() used to write these to the XML after an `else` that wasn't taken.
        self.assertNotIn("does not exist", xml.read_text())
        self.assertNotIn("can't be combined", xml.read_text())

    def test_valid_after_an_early_exit(self):
        targets = self.dir / "bad.txt"
        targets.write_text(f"127.0.0.1:{free_port()}\nlocalhost:nonsense\n")
        doc = parse(self.sslscan("--pqc", "--json", f"--targets={targets}", code=1))
        self.assertEqual(len(doc["results"]), 1)
        self.assertEqual(doc["errors"], ["Invalid port specified."])
        doc = parse(self.sslscan("--json", "--targets=/no/such/file"))
        self.assertEqual((doc["results"], len(doc["errors"])), ([], 1))

    def test_options_after_the_host(self):
        host = f"localhost:{self.port}"
        for args in (("--pqc", host, "--json"), (host, "--json", "--pqc")):
            [r] = parse(self.sslscan(*args))["results"]
            self.assertEqual((r["host"], r["port"]), ("localhost", self.port))
            self.assertIn("pqc", r)

    def test_wrong_options(self):
        for args in (("--json",), ("--json", "--no-such-option", "localhost"), ("--json", "localhost", "localhost")):
            self.assertEqual(self.sslscan(*args, code=1), "")
        self.sslscan("--json", "--xml=-", "localhost", code=1)
        self.sslscan("--json=/no/such/directory/out.json", "localhost", code=1)


if __name__ == "__main__":
    unittest.main()
