"""Stdlib-only X.509 notAfter extraction from PEM (no private CPython APIs)."""

from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from pathlib import Path


class CertParseError(ValueError):
    pass


def pem_cert_not_after_epoch(cert_path: Path) -> float:
    """Return notAfter as POSIX UTC seconds; raise CertParseError on failure."""
    try:
        text = cert_path.read_text(encoding="ascii", errors="strict")
    except OSError as exc:
        raise CertParseError(f"unreadable certificate: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise CertParseError("certificate is not valid ASCII PEM") from exc

    match = re.search(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise CertParseError("certificate PEM not found")
    try:
        der = base64.b64decode(re.sub(r"\s+", "", match.group(1)), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise CertParseError("invalid certificate base64") from exc

    try:
        not_after = _not_after_from_der(der)
    except CertParseError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise CertParseError(f"unable to parse certificate DER: {exc}") from exc
    return not_after.timestamp()


def _not_after_from_der(der: bytes) -> datetime:
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    cert_body, _ = _read_tlv(der, 0, expect_tag=0x30)
    # TBSCertificate ::= SEQUENCE { [version], serial, sig, issuer, validity, ... }
    tbs, _ = _read_tlv(cert_body, 0, expect_tag=0x30)
    pos = 0
    # optional version [0] EXPLICIT
    if pos < len(tbs) and tbs[pos] == 0xA0:
        _, pos = _read_tlv(tbs, pos, expect_tag=0xA0)
    # serialNumber
    _, pos = _read_tlv(tbs, pos)
    # signature algorithm
    _, pos = _read_tlv(tbs, pos, expect_tag=0x30)
    # issuer
    _, pos = _read_tlv(tbs, pos, expect_tag=0x30)
    # validity SEQUENCE { notBefore, notAfter }
    validity, pos = _read_tlv(tbs, pos, expect_tag=0x30)
    vpos = 0
    _, vpos = _read_tlv(validity, vpos)  # notBefore
    after_val, after_tag, vpos = _read_tlv_raw(validity, vpos)
    return _parse_asn1_time(after_tag, after_val)


def _read_tlv(buf: bytes, pos: int, expect_tag: int | None = None) -> tuple[bytes, int]:
    value, tag, new_pos = _read_tlv_raw(buf, pos)
    if expect_tag is not None and tag != expect_tag:
        raise CertParseError(f"unexpected ASN.1 tag {tag:#x}, wanted {expect_tag:#x}")
    return value, new_pos


def _read_tlv_raw(buf: bytes, pos: int) -> tuple[bytes, int, int]:
    if pos >= len(buf):
        raise CertParseError("truncated DER")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise CertParseError("truncated DER length")
    length_byte = buf[pos]
    pos += 1
    if length_byte & 0x80:
        nbytes = length_byte & 0x7F
        if nbytes == 0 or pos + nbytes > len(buf):
            raise CertParseError("invalid DER length")
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        pos += nbytes
    else:
        length = length_byte
    end = pos + length
    if end > len(buf):
        raise CertParseError("DER value overruns buffer")
    return buf[pos:end], tag, end


def _parse_asn1_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        if len(text) < 13 or not text.endswith("Z"):
            raise CertParseError("invalid UTCTime")
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime(
            year,
            int(text[2:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            tzinfo=timezone.utc,
        )
    if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        if len(text) < 15 or not text.endswith("Z"):
            raise CertParseError("invalid GeneralizedTime")
        return datetime(
            int(text[0:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            int(text[12:14]),
            tzinfo=timezone.utc,
        )
    raise CertParseError(f"unsupported time tag {tag:#x}")
