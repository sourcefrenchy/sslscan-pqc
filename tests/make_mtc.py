#!/usr/bin/env python3
"""Writes a test Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs-09, section 6.2) in PEM.

The structure is right: signatureAlgorithm id-alg-mtcProof, an issuer that is a trust anchor ID, a serial number of
(log_number << 48) | index, and an MTCProof as the signature value.  The proof itself is made up, so nothing can verify it.

Usage: make_mtc.py <public key in DER (SubjectPublicKeyInfo)> <host name> <output file>
"""
import base64
import datetime
import sys

MTC_PROOF = "1.3.6.1.5.5.7.6.67"
TRUST_ANCHOR_ID = "1.3.6.1.5.5.7.25.3"
CA_ID = (32473, 1)  # The example trust anchor ID of the drafts.


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        size = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        size = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + size + body


def arcs(values):
    out = b""
    for v in values:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return out


def oid(text):
    parts = [int(p) for p in text.split(".")]
    return tlv(0x06, arcs([parts[0] * 40 + parts[1]] + parts[2:]))


def seq(*items):
    return tlv(0x30, b"".join(items))


def integer(v):
    raw = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return tlv(0x02, raw)


def u16(b):
    return len(b).to_bytes(2, "big") + b


def mtc_proof():
    cosignature = bytes([len(arcs(CA_ID))]) + arcs(CA_ID) + u16(bytes(64))
    return (u16(b"") + (0).to_bytes(6, "big") + (8).to_bytes(6, "big") + u16(bytes(96))
            + len(cosignature).to_bytes(3, "big") + cosignature)


def main():
    spki = open(sys.argv[1], "rb").read()
    host = sys.argv[2].encode()
    algorithm = seq(oid(MTC_PROOF))  # Parameters omitted.
    issuer = seq(tlv(0x31, seq(oid(TRUST_ANCHOR_ID), tlv(0x0D, arcs(CA_ID)))))
    subject = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, host))))
    now = datetime.datetime.now(datetime.timezone.utc)
    validity = seq(*(tlv(0x17, (now + datetime.timedelta(days=d)).strftime("%y%m%d%H%M%SZ").encode()) for d in (-1, 7)))
    extensions = seq(
        seq(oid("2.5.29.17"), tlv(0x04, seq(tlv(0x82, host)))),
        seq(oid("2.5.29.15"), tlv(0x01, b"\xff"), tlv(0x04, tlv(0x03, b"\x07\x80"))),
        seq(oid("2.5.29.37"), tlv(0x04, seq(oid("1.3.6.1.5.5.7.3.1")))))
    tbs = seq(tlv(0xA0, integer(2)), integer((1 << 48) | 7), algorithm, issuer, validity, subject, spki, tlv(0xA3, extensions))
    cert = seq(tbs, algorithm, tlv(0x03, b"\x00" + mtc_proof()))
    pem = base64.encodebytes(cert).decode().replace("\n", "")
    with open(sys.argv[3], "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\n")
        for i in range(0, len(pem), 64):
            f.write(pem[i:i + 64] + "\n")
        f.write("-----END CERTIFICATE-----\n")


if __name__ == "__main__":
    main()
