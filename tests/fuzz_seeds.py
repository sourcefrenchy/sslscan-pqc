#!/usr/bin/env python3
"""Writes one valid message for each parser in tests/fuzz_pqc.c into the given directory, as fuzzing seeds."""
import os
import struct
import sys


def string(b):
    return struct.pack(">I", len(b)) + b


def main(d):
    os.makedirs(d, exist_ok=True)

    def write(name, parser, body):
        with open(os.path.join(d, name), "wb") as f:
            f.write(bytes([parser]) + body)

    # TLS ServerHello record choosing X25519MLKEM768.
    share = struct.pack(">HH", 0x11EC, 1120) + os.urandom(1120)
    ext = struct.pack(">HH", 43, 2) + b"\x03\x04" + struct.pack(">HH", 51, len(share)) + share
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x13\x01\x00" + struct.pack(">H", len(ext)) + ext
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    write("server_hello", 0, b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs)

    # SSH_MSG_KEXINIT payload.
    kexinit = b"\x14" + os.urandom(16)
    for names in (b"mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1", b"ssh-ed25519,ssh-mldsa-65",
                  b"aes256-gcm@openssh.com", b"aes256-gcm@openssh.com", b"hmac-sha2-256", b"hmac-sha2-256", b"none", b"none", b"", b""):
        kexinit += string(names)
    write("ssh_kexinit", 1, kexinit + b"\x00" * 5)

    # SSH_MSG_KEX_ECDH_REPLY.
    write("ssh_reply", 2, b"\x1f" + string(string(b"ssh-ed25519") + string(os.urandom(32))) + string(os.urandom(1120)) +
          string(string(b"ssh-ed25519") + string(os.urandom(64))))

    # IKE_SA_INIT response: AES-GCM-256, PRF 5, Curve25519, ML-KEM-768 as ADDKE1, and INTERMEDIATE_EXCHANGE_SUPPORTED.
    def transform(last, kind, ident, attr=b""):
        return bytes([0 if last else 3, 0]) + struct.pack(">HBBH", 8 + len(attr), kind, 0, ident) + attr
    transforms = transform(0, 1, 20, struct.pack(">HH", 0x800E, 256)) + transform(0, 2, 5) + transform(0, 4, 31) + transform(1, 6, 36)
    proposal = bytes([0, 0]) + struct.pack(">H", 8 + len(transforms)) + bytes([1, 1, 0, 4]) + transforms
    sa = bytes([41, 0]) + struct.pack(">H", 4 + len(proposal)) + proposal
    notify = bytes([0, 0]) + struct.pack(">H", 8) + bytes([0, 0]) + struct.pack(">H", 16438)
    header = os.urandom(16) + bytes([33, 0x20, 34, 0x20]) + struct.pack(">I", 0)  # The harness uses the first 8 bytes as our SPI.
    write("ike_response", 3, header + struct.pack(">I", 28 + len(sa) + len(notify)) + sa + notify)

    # The same response with KE and Nonce payloads, which --ike-prove reads.
    ke = bytes([40, 0]) + struct.pack(">H", 8 + 32) + struct.pack(">HH", 31, 0) + os.urandom(32)
    nonce = bytes([41, 0]) + struct.pack(">H", 4 + 32) + os.urandom(32)
    sa_ke = bytes([34]) + sa[1:]
    write("ike_response_ke", 3, header + struct.pack(">I", 28 + len(sa_ke) + len(ke) + len(nonce) + len(notify)) + sa_ke + ke + nonce + notify)

    # A protected IKE_AUTH response (message 2): its Encrypted payload, then the same bytes as decrypted payloads.
    inner = bytes([0, 0]) + struct.pack(">H", 8) + bytes([0, 0]) + struct.pack(">H", 24)
    sk = bytes([41, 0]) + struct.pack(">H", 4 + 8 + len(inner) + 16) + os.urandom(8) + inner + os.urandom(16)
    write("ike_protected", 5, os.urandom(16) + bytes([46, 0x20, 35, 0x20]) + struct.pack(">II", 2, 28 + len(sk)) + sk)
    write("ike_inner", 6, bytes([34, 41]) + bytes([41, 0]) + struct.pack(">H", 8) + struct.pack(">HH", 36, 0) + inner)

    write("http_response", 4, b"HTTP/1.1 200 OK\r\nServer: nginx/1.27.4\r\nX-Powered-By: PHP/8.3\r\n\r\n")

    # A Merkle Tree Certificate's MTCProof: subtree [0, 8), one hash, one cosignature by trust anchor ID 32473.1.
    cosignature = b"\x04\x81\xfd\x59\x01" + struct.pack(">H", 64) + os.urandom(64)
    write("mtc_proof", 7, struct.pack(">H", 0) + (0).to_bytes(6, "big") + (8).to_bytes(6, "big") + struct.pack(">H", 32) + os.urandom(32)
          + len(cosignature).to_bytes(3, "big") + cosignature)
    # trust_anchors from EncryptedExtensions, and one trust anchor ID.
    write("trust_anchors", 8, struct.pack(">H", 10) + b"\x04\x81\xfd\x59\x01\x04\x81\xfd\x59\x02")
    write("relative_oid", 9, b"\x81\xfd\x59\x01")


if __name__ == "__main__":
    main(sys.argv[1])
