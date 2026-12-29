#!/usr/bin/env python3
"""
Generate the canonical TOTP conformance test vectors.

This script is a THIRD, independent implementation of the token format
specified in ../totp-token-format.md, written in pure Python stdlib and
deliberately sharing no code with any implementation under test:

    * Vanaheimr TOTP.NET / Hermod (C#)  TOTP/TOTPGenerator.cs & Hermod/TOTP/TOTP.cs
    * TOTP.ts            (TypeScript)  src/index.ts
    * TOTP.rs            (Rust)        src/generator.rs
    * TOTP.py            (Python)      src/open_charging_cloud_totp/generator.py

Before writing anything, the script re-derives every anchor vector - the
token sets that were hand-cross-validated between Hermod and TOTP.ts
before this annex existed - and refuses to write when even one of them
does not match. The emitted JSON is therefore backed by three independent
implementations agreeing on every anchored value.

The files in ../test-vectors/ are the NORMATIVE ANNEX of the specification.
They are executed cross-implementation by the conformance suite at
https://github.com/Vanaheimr/TOTPConformanceTests, which consumes
this repository as its libs/specification submodule. The implementation
repositories additionally carry VENDORED COPIES, so that their own test
suites run against the very same vectors; the conformance repository
refreshes those copies by naming them as mirrors:

    python libs/specification/TimeBasedOneTimePasswords/tools/generate-test-vectors.py \\
        --mirror libs/TOTP.NET/TOTPTests/TestVectors \\
        --mirror libs/Hermod/HermodTests/TOTP/TestVectors \\
        --mirror libs/TOTP.TS/test/vectors \\
        --mirror libs/TOTP.RS/tests/vectors \\
        --mirror libs/TOTP.PY/tests/vectors

Its VendoredCopiesTests fail when a pinned (CI) or upstream (nightly) copy
has drifted. The server verification vectors are not vendored: only the
conformance harnesses run them (see MIRRORED).

Usage:
    python tools/generate-test-vectors.py            # (re)write ../test-vectors/
    python tools/generate-test-vectors.py --check    # verify it is current

The JSON files are generated - do not edit them by hand.
"""

import argparse
import base64
import hmac
import json
import os
import string
import sys
from pathlib import Path

SPEC_DIR     = Path(__file__).resolve().parent.parent
VECTORS_DIR  = SPEC_DIR / "test-vectors"

SPEC_NAME       = "Open Charging Technology TOTP Token Format 1.0"
SPEC_NAME_HTTP  = "Open Charging Technology TOTP HTTP Authentication 1.0"
GENERATOR       = "TimeBasedOneTimePasswords/tools/generate-test-vectors.py"

MASK64       = 0xFFFF_FFFF_FFFF_FFFF

# Shared defaults, normative in the specification.
DEFAULT_VALIDITY  = 30
DEFAULT_LENGTH    = 12
DEFAULT_ALPHABET  = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
DEFAULT_ALGORITHM = "sha256"

BASE32_ALPHABET   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
BASE64URL_ALPHABET = DEFAULT_ALPHABET + "-_"

SECRET            = "secure!Charging!"

# Whitespace, by code point (spec section 3): what str.strip(), String.Trim()
# and String.prototype.trim() remove differs between the three languages, so
# none of them is asked.
WHITESPACE        = ("\t\n\v\f\r \u00a0\u1680"
                     "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
                     "\u2028\u2029\u202f\u205f\u3000")

# Whitespace to one language and an ordinary character to another: never
# trimmed, rejected wherever they stand (spec section 3).
NEXT_LINE         = "\u0085"
BYTE_ORDER_MARK   = "\ufeff"


# --------------------------------------------------------------------------
# The reference implementation of the token format (spec section 4).
# --------------------------------------------------------------------------

PYTHON_HASH_NAMES = {
    "sha256":   "sha256",
    "sha384":   "sha384",
    "sha512":   "sha512",
    "sha3-256": "sha3_256",
    "sha3-384": "sha3_384",
    "sha3-512": "sha3_512",
}


def calc_slot_token(slot:      int,
                    secret:    bytes,
                    length:    int,
                    alphabet:  str,
                    algorithm: str,
                    material:  bytes | None = None) -> str:
    """One token for one slot number (spec section 4.3 / 6)."""

    digestmod  = PYTHON_HASH_NAMES[algorithm]
    slot_bytes = (slot & MASK64).to_bytes(8, "big")
    digest     = hmac.new(secret, slot_bytes, digestmod).digest()

    # TLS v1.3 channel binding extension: a second HMAC, keyed with the TLS
    # exporter material, over the first digest - same hash algorithm.
    if material:
        digest = hmac.new(material, digest, digestmod).digest()

    offset = digest[-1] & 0x0F

    return "".join(alphabet[digest[(offset + i) % len(digest)] % len(alphabet)]
                   for i in range(length))


def generate_totps(shared_secret: str,
                   unix_ms:       int,
                   validity:      int | None = None,
                   length:        int | None = None,
                   alphabet:      str | None = None,
                   algorithm:     str | None = None,
                   material:      bytes | None = None) -> dict:
    """Previous/current/next token plus remaining time (spec sections 4-5)."""

    validity  = validity  if validity  is not None else DEFAULT_VALIDITY
    length    = length    if length    is not None else DEFAULT_LENGTH
    alphabet  = (alphabet if alphabet  is not None else DEFAULT_ALPHABET).strip(WHITESPACE)
    algorithm = algorithm if algorithm is not None else DEFAULT_ALGORITHM

    secret    = shared_secret.strip(WHITESPACE).encode("utf-8")

    unix_s    = unix_ms // 1000
    slot      = unix_s  // validity
    remaining = validity - (unix_s % validity)
    end       = (slot + 1) * validity          # spec section 4.1: a fixed instant

    # The identity that makes the two fields one fact, not two.
    assert end == unix_s + remaining

    return {
        "previous":              calc_slot_token((slot - 1) & MASK64, secret, length, alphabet, algorithm, material),
        "current":               calc_slot_token(slot,                secret, length, alphabet, algorithm, material),
        "next":                  calc_slot_token((slot + 1) & MASK64, secret, length, alphabet, algorithm, material),
        "remainingTimeSeconds":  remaining,
        "endTimeUnixSeconds":    end
    }


# --------------------------------------------------------------------------
# Anchors: token sets hand-cross-validated between Hermod and TOTP.ts
# (HermodTests/TOTP/TOTPGeneratorTests.cs and TOTP.TS/test/index.test.ts)
# before this annex existed. If one of these fails, this script is
# wrong - never the other way around.
# --------------------------------------------------------------------------

TS1 = 1718611200000   # 2024-06-17T08:00:00Z, an exact slot boundary for 30s
TS2 = 1716423785000   # 2024-05-23T00:23:05Z, mid-slot

ANCHORS = [
    (dict(shared_secret=SECRET, unix_ms=TS1, validity=30, length=12),
     ("QT1cCdKsIb9e", "akF3c7qY2uiu", "1U70OgaBA48M", 30)),
    (dict(shared_secret=SECRET, unix_ms=TS2),
     ("MdPU0jCm5tXz", "CN63y502maVh", "dI54vnA25m2h", 25)),
    (dict(shared_secret=SECRET, unix_ms=TS2, length=23),
     ("MdPU0jCm5tXzkaPrPj61KwI", "CN63y502maVhAsv27Sd7JlE", "dI54vnA25m2hWW3bUcdY13q", 25)),
    (dict(shared_secret=SECRET, unix_ms=TS2, alphabet="0123456789"),
     ("233045043555", "894361286613", "545817627227", 25)),
    (dict(shared_secret=SECRET, unix_ms=TS2, validity=60),
     ("nTdkiuG6yUyg", "XJZr0L1DGKn0", "ft0ONZ62MdMj", 55)),
    (dict(shared_secret=SECRET, unix_ms=TS2, algorithm="sha384"),
     ("0SbZV69lSa4W", "jAzmwLzuPuUb", "mqtkOMRrX1aS", 25)),
    (dict(shared_secret=SECRET, unix_ms=TS2, algorithm="sha512"),
     ("wjmTW4LVTdwv", "yBhTTbXO2ILd", "MHMqTXE1oVf9", 25)),
    (dict(shared_secret=SECRET, unix_ms=0),
     ("SzcwtcR5qcY7", "u5CoKdo5HUS1", "tVGiyLys7Y1V", 30)),
]

def check_anchors() -> None:

    for inputs, (previous, current, next_, remaining) in ANCHORS:
        result = generate_totps(**inputs)
        # The anchors predate endTimeUnixSeconds; it is derived (and
        # self-checked) from the anchored remaining time.
        result.pop("endTimeUnixSeconds")
        expected = {
            "previous":             previous,
            "current":              current,
            "next":                 next_,
            "remainingTimeSeconds": remaining
        }
        if result != expected:
            raise AssertionError(f"Anchor mismatch for {inputs}:\n"
                                 f"  expected {expected}\n"
                                 f"  got      {result}")

    # The 64 character sha256 ring buffer anchor (both test suites).
    ring = generate_totps(SECRET, TS1, validity=30, length=64)
    if ring["current"] != "akF3c7qY2uiuO4rpyU0SC0W8VFE6nvxz" * 2:
        raise AssertionError("Ring buffer anchor mismatch")

    # The options object API anchor of TOTP.ts (length 6, decimal alphabet).
    short = generate_totps(SECRET, TS1, validity=30, length=6, alphabet="0123456789")
    if short["current"] != "441749":
        raise AssertionError("Six digit anchor mismatch")


# --------------------------------------------------------------------------
# The generation vectors.
#
# "input" carries only the parameters that are explicitly set; an absent
# optional parameter means: the harness passes null/undefined, so that the
# implementation's own defaulting is exercised.
# --------------------------------------------------------------------------

def vector(id_:        str,
           description: str,
           *,
           secret:     str = SECRET,
           unix_ms:    int,
           validity:   int | None = None,
           length:     int | None = None,
           alphabet:   str | None = None,
           algorithm:  str | None = None,
           material_hex: str | None = None,
           requires:   list[str] | None = None) -> dict:

    input_: dict = {
        "sharedSecret":         secret,
        "unixTimestampMillis":  unix_ms
    }
    if validity     is not None: input_["validityTimeSeconds"]    = validity
    if length       is not None: input_["totpLength"]             = length
    if alphabet     is not None: input_["alphabet"]               = alphabet
    if algorithm    is not None: input_["hashAlgorithm"]          = algorithm
    if material_hex is not None: input_["tlsExporterMaterialHex"] = material_hex

    if (error := text_error(secret, alphabet)) is not None:
        raise AssertionError(f"The input of {id_} is to be rejected: {error}")

    result = {
        "id":           id_,
        "description":  description,
        "input":        input_,
        "expected":     generate_totps(
                            secret, unix_ms, validity, length, alphabet, algorithm,
                            bytes.fromhex(material_hex) if material_hex else None
                        )
    }
    if requires:
        result["requires"] = requires

    return result


def generation_vectors() -> list[dict]:

    TLS_MATERIAL_32 = bytes(range(0x00, 0x20)).hex()
    TLS_MATERIAL_48 = bytes(range(0x00, 0x30)).hex()
    TLS_MATERIAL_64 = bytes(range(0x00, 0x40)).hex()
    TLS_MATERIAL_8  = "0011223344556677"

    return [

        # -- Anchors (hand-cross-validated between Hermod and TOTP.ts) -----

        vector("defaults-slot-boundary",
               "All defaults, timestamp exactly on a 30s slot boundary: remaining time is the full validity time.",
               unix_ms=TS1, validity=30, length=12),

        vector("defaults-mid-slot",
               "All parameters defaulted (validity 30s, length 12, Base62 alphabet, HMAC-SHA256), mid-slot timestamp.",
               unix_ms=TS2),

        vector("length-23",
               "Explicit token length of 23 characters.",
               unix_ms=TS2, length=23),

        vector("alphabet-decimal",
               "Decimal alphabet (10 characters, modulo bias: 256 = 25*10 + 6).",
               unix_ms=TS2, alphabet="0123456789"),

        vector("validity-60",
               "60 second validity time.",
               unix_ms=TS2, validity=60),

        vector("sha384-defaults",
               "HMAC-SHA384 (48 hash bytes) with default parameters.",
               unix_ms=TS2, algorithm="sha384"),

        vector("sha512-defaults",
               "HMAC-SHA512 (64 hash bytes) with default parameters.",
               unix_ms=TS2, algorithm="sha512"),

        vector("sha3-256-defaults",
               "HMAC-SHA3-256 (32 hash bytes) with default parameters.",
               unix_ms=TS2, algorithm="sha3-256"),

        vector("sha3-384-defaults",
               "HMAC-SHA3-384 (48 hash bytes) with default parameters.",
               unix_ms=TS2, algorithm="sha3-384"),

        vector("sha3-512-defaults",
               "HMAC-SHA3-512 (64 hash bytes) with default parameters.",
               unix_ms=TS2, algorithm="sha3-512"),

        vector("epoch-previous-slot-wraps",
               "Timestamp 0: within the first slot after the Unix epoch the previous slot number wraps to 2^64 - 1 (unchecked 64 bit arithmetic).",
               unix_ms=0, validity=30, length=12),

        vector("length-64-sha256-ring-buffer",
               "A 64 character HMAC-SHA256 token: the hash is read as a ring buffer, so the 32 character token repeats verbatim.",
               unix_ms=TS1, validity=30, length=64),

        vector("length-6-decimal",
               "Six decimal digits - the classic RFC 6238 look, in this token format.",
               unix_ms=TS1, validity=30, length=6, alphabet="0123456789"),

        # -- Token length ---------------------------------------------------

        vector("length-min-4",
               "Minimum allowed token length.",
               unix_ms=TS2, length=4),

        vector("length-max-255",
               "Maximum allowed token length (with SHA-512; positions beyond 64 repeat the ring buffer).",
               unix_ms=TS2, length=255, algorithm="sha512"),

        vector("length-33-sha256",
               "One character beyond the 32 byte SHA-256 hash: position 32 repeats position 0.",
               unix_ms=TS2, length=33),

        vector("length-48-sha384",
               "Token length equal to the 48 byte SHA-384 hash length.",
               unix_ms=TS2, length=48, algorithm="sha384"),

        vector("length-64-sha512",
               "Token length equal to the 64 byte SHA-512 hash length: no repetition.",
               unix_ms=TS2, length=64, algorithm="sha512"),

        vector("length-64-sha3-256-ring-buffer",
               "A 64 character HMAC-SHA3-256 token: the 32 byte hash is read as a ring buffer, so the 32 character token repeats verbatim.",
               unix_ms=TS2, length=64, algorithm="sha3-256"),

        vector("length-48-sha3-384",
               "Token length equal to the 48 byte SHA3-384 hash length.",
               unix_ms=TS2, length=48, algorithm="sha3-384"),

        vector("length-64-sha3-512",
               "Token length equal to the 64 byte SHA3-512 hash length: no repetition.",
               unix_ms=TS2, length=64, algorithm="sha3-512"),

        # -- Alphabets ------------------------------------------------------

        vector("alphabet-min-4",
               "Minimum allowed alphabet size (4 characters).",
               unix_ms=TS2, alphabet="ACGT"),

        vector("alphabet-hex",
               "Hexadecimal alphabet (16 characters, no modulo bias: 16 divides 256).",
               unix_ms=TS2, alphabet="0123456789abcdef"),

        vector("alphabet-base32",
               "RFC 4648 Base32 alphabet (32 characters, no modulo bias).",
               unix_ms=TS2, alphabet=BASE32_ALPHABET),

        vector("alphabet-base64url",
               "Base64url alphabet (64 characters, no modulo bias: 256 = 4*64). RECOMMENDED when bias matters.",
               unix_ms=TS2, alphabet=BASE64URL_ALPHABET),

        # -- Validity times -------------------------------------------------

        vector("validity-1",
               "One second validity time: the slot number equals the Unix time.",
               unix_ms=TS2, validity=1),

        vector("validity-5",
               "Five second validity time.",
               unix_ms=TS2, validity=5),

        vector("validity-7",
               "Seven second validity time - not a divisor of 60, exercises slot arithmetic.",
               unix_ms=TS2, validity=7),

        vector("validity-86400",
               "One day validity time.",
               unix_ms=TS2, validity=86400),

        # -- Timestamps and remaining time ----------------------------------

        vector("remaining-1-second",
               "Last second of a slot: remaining time is 1.",
               unix_ms=1716423779000),

        vector("milliseconds-floor",
               "Milliseconds are floored to whole seconds: x999 ms yields the same tokens as x000 ms.",
               unix_ms=1716423785999),

        vector("milliseconds-floor-slot-edge",
               "999 ms before a slot change: still the old slot, remaining time 1 second.",
               unix_ms=1716423809999),

        vector("timestamp-y2038",
               "Unix time 2^31 - 1 (2038-01-19T03:14:07Z): no 32 bit rollover.",
               unix_ms=2147483647000),

        # 23:59:28, not 23:59:59: the very last slot of the calendar ends at
        # 10000-01-01T00:00:00Z, which Hermod's DateTimeOffset EndTime cannot
        # represent - a documented deviation, see docs/spec-deviations.md.
        vector("timestamp-year-9999",
               "9999-12-31T23:59:28Z, the far end of the calendar.",
               unix_ms=253402300768000),

        # -- Shared secrets -------------------------------------------------

        vector("secret-utf8",
               "Non-ASCII shared secret (NFC): the secret is encoded as UTF-8 before keying the HMAC. No Unicode normalization is applied.",
               secret="s\u00e9c\u00fcr\u00e8!Ch\u00e4rg\u00eeng!", unix_ms=TS2),

        vector("secret-nfd",
               "Same visual secret as secret-utf8 in NFD decomposed form: no Unicode normalization is applied, so it yields distinct tokens.",
               secret="se\u0301cu\u0308re\u0300!Cha\u0308rgi\u0302ng!", unix_ms=TS2),

        vector("secret-non-bmp",
               "Shared secret containing a non-BMP character (14 ASCII + 1 emoji = 16 UTF-16 code units, 15 Unicode scalar values): lengths count UTF-16 code units and keying uses raw UTF-8.",
               secret="12345678901234\U0001f511", unix_ms=TS2),

        vector("secret-64-chars",
               "A long, 64 character shared secret.",
               secret="0ZPatRVe1DTLBHRipD5cyOU9d1TCsdLLYhtLXGajUATuOwaVSVFPnbUAJyTFrPFI", unix_ms=TS2),

        vector("secret-surrounding-whitespace",
               "The shared secret is trimmed before use: surrounding whitespace yields the tokens of the trimmed secret.",
               secret="  " + SECRET + "  ", unix_ms=TS2),

        vector("alphabet-surrounding-whitespace",
               "The alphabet is trimmed before use: surrounding whitespace yields the tokens of the trimmed alphabet.",
               unix_ms=TS2, alphabet=" 0123456789 "),

        vector("secret-surrounding-unicode-whitespace",
               "Every whitespace character of spec section 3 is trimmed from both ends of the shared secret.",
               secret=WHITESPACE + SECRET + WHITESPACE, unix_ms=TS2),

        vector("alphabet-surrounding-unicode-whitespace",
               "Every whitespace character of spec section 3 is trimmed from both ends of the alphabet.",
               unix_ms=TS2, alphabet=WHITESPACE + "0123456789" + WHITESPACE),

        vector("secret-surrounding-non-whitespace",
               "Characters outside the list of spec section 3 are no whitespace and stay part of the shared secret: "
               "U+001C to U+001F, U+180E and U+200B, which some languages trim.",
               secret="\x1c\x1d\x1e\x1f\u180e\u200b" + SECRET + "\u200b\u180e\x1f\x1e\x1d\x1c", unix_ms=TS2),

        # -- OCPP 2.1 profile ----------------------------------------------
        #
        # OCPP 2.1 Ed.2, use case C25 "Ad hoc payment via a QR code" defines
        # "TOTP algorithm, version 1" = this format with HMAC-SHA256 and the
        # Base62 default alphabet. These vectors pin OCPP-representable
        # parameter sets (see docs/ocpp-totp-comparison.md).

        vector("ocpp-v1-length-8",
               "OCPP 2.1 C25 'TOTP algorithm, version 1' with the example token length 8 of WebPaymentsCtrlr.Length.",
               unix_ms=TS2, validity=30, length=8),

        vector("ocpp-v1-min-profile",
               "The weakest OCPP-legal corner: WebPaymentsCtrlr minimum Length 6 with maximum ValidityTime 3600s.",
               unix_ms=TS2, validity=3600, length=6),

        # -- Everything at once --------------------------------------------

        vector("all-parameters-custom",
               "Every parameter away from its default at once.",
               secret="Conformance!Secret#2026", unix_ms=TS2,
               validity=120, length=20, alphabet=BASE32_ALPHABET, algorithm="sha384"),

        # -- TLS v1.3 channel binding (optional extension, spec section 6) --

        vector("tls-binding-sha256",
               "TLS v1.3 channel binding: a second HMAC, keyed with 32 bytes of TLS exporter material, over the first digest.",
               unix_ms=TS2, material_hex=TLS_MATERIAL_32,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-sha384",
               "TLS v1.3 channel binding with HMAC-SHA384: both HMACs use the same hash algorithm.",
               unix_ms=TS2, algorithm="sha384", material_hex=TLS_MATERIAL_48,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-sha512",
               "TLS v1.3 channel binding with HMAC-SHA512: both HMACs use the same hash algorithm.",
               unix_ms=TS2, algorithm="sha512", material_hex=TLS_MATERIAL_64,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-sha3-256",
               "TLS v1.3 channel binding with HMAC-SHA3-256: both HMACs use the same hash algorithm.",
               unix_ms=TS2, algorithm="sha3-256", material_hex=TLS_MATERIAL_32,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-sha3-512",
               "TLS v1.3 channel binding with HMAC-SHA3-512: both HMACs use the same hash algorithm.",
               unix_ms=TS2, algorithm="sha3-512", material_hex=TLS_MATERIAL_64,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-short-material",
               "TLS channel binding with only 8 bytes of exporter material (HMAC accepts any key length).",
               unix_ms=TS2, material_hex=TLS_MATERIAL_8,
               requires=["tlsChannelBinding"]),

        vector("tls-binding-empty-material",
               "Explicit empty TLS exporter material equals no material (raw token, never an HMAC with an empty key).",
               unix_ms=TS2, material_hex="",
               requires=["tlsChannelBinding"]),

    ]


# --------------------------------------------------------------------------
# The invalid input vectors.
#
# Implementations MUST reject these inputs (spec section 5.1). Both existing
# implementations share their error message texts verbatim; harnesses assert
# that the thrown message STARTS WITH "expectedError" (the C# side appends
# the parameter name).
#
# "knownDeviations" lists implementations that are known NOT to perform the
# check yet - see docs/spec-deviations.md. Harnesses for those skip the
# vector and characterize the actual behaviour separately.
#
# "notApplicable" lists implementations whose typed API cannot represent the
# input at all (which is a rejection by construction, not a deviation).
# --------------------------------------------------------------------------

def invalid(id_:         str,
            description: str,
            input_:      dict,
            error:       str,
            *,
            known_deviations: list[str] | None = None,
            not_applicable:   list[str] | None = None) -> dict:

    result = {
        "id":            id_,
        "description":   description,
        "input":         {"unixTimestampMillis": TS2, **input_},
        "expectedError": error
    }
    if error in TEXT_ERRORS:
        derived = text_error(input_["sharedSecret"], input_.get("alphabet"))
        if derived != error:
            raise AssertionError(f"{id_} expects {error!r}, but the rules of spec section 5 say {derived!r}")

    if known_deviations:
        result["knownDeviations"] = known_deviations
    if not_applicable:
        result["notApplicable"] = not_applicable

    return result


ERR_SECRET_EMPTY      = "The given shared secret must not be null or empty!"
ERR_SECRET_WHITESPACE = "The given shared secret must not contain any whitespace characters!"
ERR_SECRET_SHORT      = "The length of the given shared secret must be at least 16 characters!"
ERR_LENGTH            = "The expected length of the TOTP must be between 4 and 255 characters!"
ERR_VALIDITY          = "The validity time must be a positive integer number of seconds!"
ERR_TIMESTAMP         = "The timestamp must be a non-negative Unix timestamp in milliseconds!"
ERR_HASH              = "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"
ERR_ALPHABET_EMPTY    = "The given alphabet must not be null or empty!"
ERR_ALPHABET_SIZE     = "The given alphabet must contain at least 4 characters!"
ERR_ALPHABET_DUP      = "The given alphabet must not contain duplicate characters!"
ERR_ALPHABET_BMP      = "The given alphabet must not contain any characters outside the Basic Multilingual Plane!"
ERR_ALPHABET_WS       = "The given alphabet must not contain any whitespace characters!"

TEXT_ERRORS           = {ERR_SECRET_EMPTY,   ERR_SECRET_WHITESPACE, ERR_SECRET_SHORT,
                         ERR_ALPHABET_EMPTY, ERR_ALPHABET_SIZE,     ERR_ALPHABET_BMP,
                         ERR_ALPHABET_DUP,   ERR_ALPHABET_WS}


def text_error(shared_secret: str, alphabet: str | None) -> str | None:
    """What spec section 5 says about a shared secret and an alphabet, in its order."""

    def units(text: str) -> int:                     # lengths count UTF-16 code units
        return len(text.encode("utf-16-le", "surrogatepass")) // 2

    def has_whitespace(text: str) -> bool:
        return any(c in WHITESPACE + NEXT_LINE + BYTE_ORDER_MARK for c in text)

    secret = shared_secret.strip(WHITESPACE)

    if not secret:                                     return ERR_SECRET_EMPTY
    if has_whitespace(secret):                         return ERR_SECRET_WHITESPACE
    if units(secret) < 16:                             return ERR_SECRET_SHORT

    if alphabet is None:                               return None

    alphabet = alphabet.strip(WHITESPACE)

    if not alphabet:                                   return ERR_ALPHABET_EMPTY
    if units(alphabet) < 4:                            return ERR_ALPHABET_SIZE
    if any(ord(c) > 0xFFFF or 0xD800 <= ord(c) <= 0xDFFF
           for c in alphabet):                         return ERR_ALPHABET_BMP
    if len(set(alphabet)) != len(alphabet):            return ERR_ALPHABET_DUP
    if has_whitespace(alphabet):                       return ERR_ALPHABET_WS

    return None


def invalid_vectors() -> list[dict]:

    return [

        # -- Shared secret --------------------------------------------------

        invalid("secret-empty",
                "An empty shared secret is rejected.",
                {"sharedSecret": ""},
                ERR_SECRET_EMPTY),

        invalid("secret-whitespace-only",
                "A whitespace-only shared secret trims to empty and is rejected.",
                {"sharedSecret": "        "},
                ERR_SECRET_EMPTY),

        invalid("secret-too-short",
                "A 15 character shared secret is rejected (minimum is 16).",
                {"sharedSecret": "secure!Charging"},
                ERR_SECRET_SHORT),

        invalid("secret-inner-whitespace",
                "A shared secret with interior whitespace is rejected (checked before the length).",
                {"sharedSecret": "secure Charging!"},
                ERR_SECRET_WHITESPACE),

        invalid("secret-inner-no-break-space",
                "Whitespace is more than ASCII: a no-break space (U+00A0) inside the shared secret is rejected.",
                {"sharedSecret": "secure!\u00a0Charging!"},
                ERR_SECRET_WHITESPACE),

        # U+FEFF and U+0085: whitespace to one language, an ordinary character
        # to another. Trimmed here and keyed there, one secret would yield two
        # tokens, so they are rejected wherever they stand.

        invalid("secret-leading-byte-order-mark",
                "A byte order mark (U+FEFF) before the shared secret, as a file saved as \"UTF-8 with BOM\" has it, is rejected and not trimmed.",
                {"sharedSecret": BYTE_ORDER_MARK + SECRET},
                ERR_SECRET_WHITESPACE),

        invalid("secret-trailing-byte-order-mark",
                "A U+FEFF after the shared secret is rejected and not trimmed.",
                {"sharedSecret": SECRET + BYTE_ORDER_MARK},
                ERR_SECRET_WHITESPACE),

        invalid("secret-inner-byte-order-mark",
                "A U+FEFF inside the shared secret is rejected.",
                {"sharedSecret": "secure!" + BYTE_ORDER_MARK + "Charging!"},
                ERR_SECRET_WHITESPACE),

        invalid("secret-byte-order-mark-only",
                "A U+FEFF is not trimmed, so a shared secret of nothing else is not empty: it is rejected for the character.",
                {"sharedSecret": BYTE_ORDER_MARK},
                ERR_SECRET_WHITESPACE),

        invalid("secret-leading-next-line",
                "A next line character (U+0085) before the shared secret is rejected and not trimmed.",
                {"sharedSecret": NEXT_LINE + SECRET},
                ERR_SECRET_WHITESPACE),

        invalid("secret-trailing-next-line",
                "A U+0085 after the shared secret is rejected and not trimmed.",
                {"sharedSecret": SECRET + NEXT_LINE},
                ERR_SECRET_WHITESPACE),

        invalid("secret-inner-next-line",
                "A U+0085 inside the shared secret is rejected.",
                {"sharedSecret": "secure!" + NEXT_LINE + "Charging!"},
                ERR_SECRET_WHITESPACE),

        invalid("secret-byte-order-mark-behind-whitespace",
                "Trimming stops at a U+FEFF: whitespace around it does not hide it.",
                {"sharedSecret": " " + BYTE_ORDER_MARK + " " + SECRET},
                ERR_SECRET_WHITESPACE),

        # -- Token length ---------------------------------------------------

        invalid("length-3",
                "A token length below 4 is rejected.",
                {"sharedSecret": SECRET, "totpLength": 3},
                ERR_LENGTH),

        invalid("length-256",
                "A token length above 255 is rejected.",
                {"sharedSecret": SECRET, "totpLength": 256},
                ERR_LENGTH),

        invalid("length-fractional",
                "A non-integer token length is rejected. (Unrepresentable in the C#, Rust and Go APIs: the parameter is an integer.)",
                {"sharedSecret": SECRET, "totpLength": 12.5},
                ERR_LENGTH,
                not_applicable=["hermod", "totp.rs", "totp.go"]),

        # -- Validity time --------------------------------------------------

        invalid("validity-zero",
                "A validity time of zero seconds is rejected.",
                {"sharedSecret": SECRET, "validityTimeSeconds": 0},
                ERR_VALIDITY),

        invalid("validity-negative",
                "A negative validity time is rejected. (Unrepresentable in the Rust API: a Duration has no sign.)",
                {"sharedSecret": SECRET, "validityTimeSeconds": -30},
                ERR_VALIDITY,
                not_applicable=["totp.rs"]),

        invalid("validity-fractional",
                "A non-integer validity time is rejected.",
                {"sharedSecret": SECRET, "validityTimeSeconds": 4.5},
                ERR_VALIDITY),

        # -- Timestamp ------------------------------------------------------

        invalid("timestamp-negative",
                "A timestamp before the Unix epoch is rejected.",
                {"sharedSecret": SECRET, "unixTimestampMillis": -1000},
                ERR_TIMESTAMP),

        # -- Hash algorithm -------------------------------------------------

        invalid("hash-sha1",
                "SHA-1 is not part of the format.",
                {"sharedSecret": SECRET, "hashAlgorithm": "sha1"},
                ERR_HASH),

        invalid("hash-md5",
                "MD5 is not part of the format.",
                {"sharedSecret": SECRET, "hashAlgorithm": "md5"},
                ERR_HASH),

        # -- Alphabet -------------------------------------------------------

        invalid("alphabet-empty",
                "An explicitly empty alphabet is rejected (it does not fall back to the default).",
                {"sharedSecret": SECRET, "alphabet": ""},
                ERR_ALPHABET_EMPTY),

        invalid("alphabet-whitespace-only",
                "A whitespace-only alphabet trims to empty and is rejected.",
                {"sharedSecret": SECRET, "alphabet": "   "},
                ERR_ALPHABET_EMPTY),

        invalid("alphabet-3-chars",
                "An alphabet with fewer than 4 characters is rejected.",
                {"sharedSecret": SECRET, "alphabet": "abc"},
                ERR_ALPHABET_SIZE),

        invalid("alphabet-duplicates",
                "An alphabet with duplicate characters is rejected.",
                {"sharedSecret": SECRET, "alphabet": "abcdeff"},
                ERR_ALPHABET_DUP),

        invalid("alphabet-inner-whitespace",
                "An alphabet with interior whitespace is rejected (duplicates are checked first).",
                {"sharedSecret": SECRET, "alphabet": "ab cdef"},
                ERR_ALPHABET_WS),

        invalid("alphabet-leading-byte-order-mark",
                "A byte order mark (U+FEFF) before the alphabet is rejected and not trimmed.",
                {"sharedSecret": SECRET, "alphabet": BYTE_ORDER_MARK + "0123456789"},
                ERR_ALPHABET_WS),

        invalid("alphabet-trailing-next-line",
                "A next line character (U+0085) after the alphabet is rejected and not trimmed.",
                {"sharedSecret": SECRET, "alphabet": "0123456789" + NEXT_LINE},
                ERR_ALPHABET_WS),

        invalid("alphabet-outside-bmp",
                "An alphabet with a character outside the Basic Multilingual Plane is rejected: a token would be made of halves of it.",
                {"sharedSecret": SECRET, "alphabet": "0123456789\U0001f697"},
                ERR_ALPHABET_BMP),

        invalid("alphabet-outside-bmp-only",
                "Two characters outside the Basic Multilingual Plane are four UTF-16 code units, all different - and rejected all the same.",
                {"sharedSecret": SECRET, "alphabet": "\U0001f600\U0001f900"},
                ERR_ALPHABET_BMP),

        invalid("alphabet-outside-bmp-shared-surrogate",
                "Two characters outside the Basic Multilingual Plane that share their high surrogate are no duplicates: the plane is checked first.",
                {"sharedSecret": SECRET, "alphabet": "\U0001f600\U0001f601"},
                ERR_ALPHABET_BMP),

    ]


# --------------------------------------------------------------------------
# The HTTP authentication vectors (../totp-http-authentication.md,
# "Authorization: TOTP" scheme) - RFC 9110 auth-params:
#
#     TOTP login="<b64>", totp="<b64>"
#
# login/totp are mandatory (Base64 of UTF-8). Whether a token is bound to
# the TLS session is no part of the credentials: the login's configuration
# says so, on both sides - a client cannot talk a binding down. Unknown
# parameters are ignored - "tlscb", the binding flag of earlier drafts,
# among them - and duplicates are rejected. The whole file requires the
# "httpAuthentication" capability -
# implemented by Hermod, TOTP.ts and TOTP.rs; harnesses without it skip the file DECLARATIVELY
# (a visible skip, never silence). The Basic Auth binding of the
# specification gets no vectors here: its encoding is RFC 7617's, not ours.
# --------------------------------------------------------------------------

HTTP_LOGIN      = "chargingstation-0001"
HTTP_RAW_TOTP   = "CN63y502maVh"    # vector "defaults-mid-slot"
HTTP_BOUND_TOTP = "gAzxPfYtmRgd"    # vector "tls-binding-sha256"


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def b64_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64_unused_bits(text: str, bits: int) -> str:
    """The Base64 of a text with some of the bits set that encode nothing."""
    alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
    encoded  = b64(text)
    data     = encoded.rstrip("=")
    padding  = encoded[len(data):]
    assert 0 < bits < 4 ** len(padding), "that many unused bits there are not"
    return data[:-1] + alphabet[alphabet.index(data[-1]) | bits] + padding


def http_header(login: str, totp: str) -> str:
    # The canonical form: login and totp as quoted strings (Base64 padding
    # "=" is not a token character).
    return f'TOTP login="{b64(login)}", totp="{b64(totp)}"'


def http_auth_vector(id_: str, description: str,
                     login: str, totp: str) -> dict:
    return {
        "id":           id_,
        "description":  description,
        "input":        {"login": login, "totp": totp},
        "expected":     {"header": http_header(login, totp)}
    }


def http_auth_vectors() -> list[dict]:

    return [

        http_auth_vector("raw-token",
                         "A raw token.",
                         HTTP_LOGIN, HTTP_RAW_TOTP),

        http_auth_vector("tls-channel-bound",
                         "A token bound to the TLS session travels exactly like a raw one: "
                         "the login's configuration says which it is, not the header.",
                         HTTP_LOGIN, HTTP_BOUND_TOTP),

        http_auth_vector("login-with-colon",
                         "Login and token are Base64-encoded separately, so a colon in the "
                         "login - HTTP Basic Auth's classic ambiguity - is harmless.",
                         "EVSE:DE*GEF*E1234*1", HTTP_RAW_TOTP),

        http_auth_vector("login-utf8",
                         "A non-ASCII login is UTF-8 encoded before Base64.",
                         "Ladesäule-Süd-01", "SLuwWQOYh3g0"),

        http_auth_vector("short-token",
                         "A six character token (the OCPP minimum length).",
                         HTTP_LOGIN, "Ik0dNs"),

    ]


def http_parse_vectors() -> list[dict]:

    login_q = f'login="{b64(HTTP_LOGIN)}"'
    raw_q   = f'totp="{b64(HTTP_RAW_TOTP)}"'
    bound_q = f'totp="{b64(HTTP_BOUND_TOTP)}"'

    def parses(id_: str, description: str, header: str,
               login: str, totp: str) -> dict:
        return {
            "id":           id_,
            "description":  description,
            "header":       header,
            "expected":     {"login": login, "totp": totp}
        }

    return [

        parses("scheme-lowercase",
               "The scheme name is matched case-insensitively.",
               f'totp {login_q}, {raw_q}',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("scheme-mixed-case",
               "The scheme name is matched case-insensitively.",
               f'tOtP {login_q}, {bound_q}',
               HTTP_LOGIN, HTTP_BOUND_TOTP),

        parses("parameter-names-case-insensitive",
               "Parameter names are matched case-insensitively.",
               f'TOTP LOGIN="{b64(HTTP_LOGIN)}", ToTp="{b64(HTTP_RAW_TOTP)}"',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("parameter-order-insensitive",
               "Auth-params are unordered.",
               f'TOTP {raw_q}, {login_q}',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("unknown-parameter-ignored",
               "Unknown auth-params MUST be ignored - the standard extension point.",
               f'TOTP {login_q}, {raw_q}, foo="bar"',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("earlier-draft-tlscb-false-ignored",
               "tlscb, the binding flag of earlier drafts, is an unknown parameter now "
               "and ignored: the login's configuration says whether a token is bound.",
               f'TOTP {login_q}, {raw_q}, tlscb=false',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("earlier-draft-tlscb-true-ignored",
               "The same for tlscb=true: it binds nothing.",
               f'TOTP {login_q}, {bound_q}, tlscb=true',
               HTTP_LOGIN, HTTP_BOUND_TOTP),

        parses("earlier-draft-tlscb-any-value-ignored",
               "An ignored parameter has no values to reject.",
               f'TOTP {login_q}, {raw_q}, tlscb=maybe',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("token-form-value",
               "A Base64 value without padding is a valid token and may come unquoted.",
               f'TOTP {login_q}, totp={b64(HTTP_RAW_TOTP)}',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("token-form-value-one-padding-character-absent",
               "The same for a value that would end in one padding character.",
               f'TOTP login={b64(HTTP_LOGIN).rstrip("=")}, {raw_q}',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("token-form-value-two-padding-characters-absent",
               "The same for a value that would end in two.",
               f'TOTP login={b64(HTTP_LOGIN[:-1]).rstrip("=")}, {raw_q}',
               HTTP_LOGIN[:-1], HTTP_RAW_TOTP),

        parses("whitespace-around-separators",
               'Optional whitespace around "=" and "," is accepted.',
               f'TOTP login = "{b64(HTTP_LOGIN)}" ,totp= "{b64(HTTP_RAW_TOTP)}"',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("login-surrounding-whitespace",
               "Whitespace around the login is not part of it: every character that section 3 "
               "of the token format specification lists.",
               f'TOTP login="{b64(WHITESPACE + HTTP_LOGIN + WHITESPACE)}", {raw_q}',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("surrounding-ows",
               "Leading and trailing HTTP OWS (SP and HTAB) on the header value is accepted.",
               f' \tTOTP {login_q}, {raw_q}\t ',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("quoted-pair-in-quoted-string",
               "Quoted-pair escapes inside quoted-string auth-params are unescaped (RFC 9110 section 5.6.4).",
               f'TOTP login="{b64(HTTP_LOGIN)[:6]}\\{b64(HTTP_LOGIN)[6:]}", {raw_q}, note="a \\"quoted\\", value"',
               HTTP_LOGIN, HTTP_RAW_TOTP),

        parses("login-inner-space",
               "Unlike a shared secret, spaces inside a login are preserved (only surrounding whitespace is trimmed).",
               f'TOTP login="{b64("charging station 0001")}", {raw_q}',
               "charging station 0001", HTTP_RAW_TOTP),

    ]


def http_invalid_headers() -> list[dict]:

    login_q = f'login="{b64(HTTP_LOGIN)}"'
    raw_q   = f'totp="{b64(HTTP_RAW_TOTP)}"'

    def bad(id_: str, description: str, header: str) -> dict:
        return {"id": id_, "description": description, "header": header}

    return [

        bad("missing-login",
            "The login parameter is mandatory.",
            f'TOTP {raw_q}'),

        bad("missing-totp",
            "The totp parameter is mandatory.",
            f'TOTP {login_q}'),

        bad("empty-login",
            "An empty login is rejected.",
            f'TOTP login="", {raw_q}'),

        bad("login-whitespace-only",
            "A login of nothing but whitespace is an empty one.",
            f'TOTP login="{b64(WHITESPACE)}", {raw_q}'),

        bad("login-leading-byte-order-mark",
            "U+FEFF (byte order mark) is whitespace to some languages and a character to "
            "others: it is not trimmed, and a login that contains it is rejected.",
            f'TOTP login="{b64(BYTE_ORDER_MARK + HTTP_LOGIN)}", {raw_q}'),

        bad("login-trailing-byte-order-mark",
            "The same at the end of the login.",
            f'TOTP login="{b64(HTTP_LOGIN + BYTE_ORDER_MARK)}", {raw_q}'),

        bad("login-inner-byte-order-mark",
            "The same within the login.",
            f'TOTP login="{b64(HTTP_LOGIN[:8] + BYTE_ORDER_MARK + HTTP_LOGIN[8:])}", {raw_q}'),

        bad("login-byte-order-mark-only",
            "A byte order mark alone is no login either.",
            f'TOTP login="{b64(BYTE_ORDER_MARK)}", {raw_q}'),

        bad("login-leading-next-line",
            "U+0085 (next line) is the other character languages disagree about.",
            f'TOTP login="{b64(NEXT_LINE + HTTP_LOGIN)}", {raw_q}'),

        bad("login-trailing-next-line",
            "The same at the end of the login.",
            f'TOTP login="{b64(HTTP_LOGIN + NEXT_LINE)}", {raw_q}'),

        bad("login-inner-next-line",
            "The same within the login.",
            f'TOTP login="{b64(HTTP_LOGIN[:8] + NEXT_LINE + HTTP_LOGIN[8:])}", {raw_q}'),

        bad("duplicate-login",
            "Duplicate parameters are ambiguous and rejected.",
            f'TOTP {login_q}, {login_q}, {raw_q}'),

        bad("duplicate-totp",
            "Duplicate parameters are ambiguous and rejected.",
            f'TOTP {login_q}, {raw_q}, {raw_q}'),

        bad("duplicate-tlscb",
            "Duplicate parameters are ambiguous and rejected - an unknown one, like "
            "tlscb of earlier drafts, as well.",
            f'TOTP {login_q}, {raw_q}, tlscb=false, tlscb=true'),

        bad("login-not-base64",
            "The login value must be valid Base64.",
            f'TOTP login="not-base64!", {raw_q}'),

        bad("totp-not-base64",
            "The totp value must be valid Base64.",
            f'TOTP {login_q}, totp="not-base64!"'),

        bad("login-base64-padding-incomplete",
            "Base64 padding is complete or absent: one of two padding characters is neither.",
            f'TOTP login="{b64(HTTP_LOGIN[:-1])[:-1]}", {raw_q}'),

        bad("login-base64-unused-bits-one-padding-character",
            "The last character before one padding character has two bits that "
            "encode nothing: set, they are rejected, not ignored.",
            f'TOTP login="{b64_unused_bits(HTTP_LOGIN, 0b01)}", {raw_q}'),

        bad("login-base64-unused-bits-two-padding-characters",
            "Before two padding characters there are four, here with the highest set.",
            f'TOTP login="{b64_unused_bits(HTTP_LOGIN[:-1], 0b1000)}", {raw_q}'),

        bad("login-base64-unused-bits-unpadded",
            "The same bits without the padding, in the token form.",
            f'TOTP login={b64_unused_bits(HTTP_LOGIN, 0b10).rstrip("=")}, {raw_q}'),

        bad("totp-base64-unused-bits",
            "The same in the token, here one of 11 characters.",
            f'TOTP {login_q}, totp="{b64_unused_bits(HTTP_RAW_TOTP[:-1], 0b01)}"'),

        bad("login-base64-leading-whitespace",
            "Whitespace inside the quotes is no Base64, and not removed.",
            f'TOTP login=" {b64(HTTP_LOGIN)}", {raw_q}'),

        bad("totp-base64-trailing-whitespace",
            "The same behind the token.",
            f'TOTP {login_q}, totp="{b64(HTTP_RAW_TOTP)} "'),

        bad("login-invalid-utf8",
            "A byte that never occurs in UTF-8 (0xFF): rejected, not replaced by U+FFFD.",
            f'TOTP login="{b64_bytes(HTTP_LOGIN.encode() + bytes([0xFF]))}", {raw_q}'),

        bad("login-truncated-utf8",
            "The first byte of a two-byte character at the end (0xC3): rejected, not dropped.",
            f'TOTP login="{b64_bytes(HTTP_LOGIN.encode() + bytes([0xC3]))}", {raw_q}'),

        bad("login-surrogate-utf8",
            "A surrogate code point encoded in three bytes (0xED 0xA0 0x80) is not UTF-8.",
            f'TOTP login="{b64_bytes(HTTP_LOGIN.encode() + bytes([0xED, 0xA0, 0x80]))}", {raw_q}'),

        bad("totp-invalid-utf8",
            "The token must be UTF-8 as well.",
            f'TOTP {login_q}, totp="{b64_bytes(HTTP_RAW_TOTP.encode() + bytes([0xFF]))}"'),

        bad("totp-truncated-utf8",
            "A token with half a character behind it is not that token.",
            f'TOTP {login_q}, totp="{b64_bytes(HTTP_RAW_TOTP.encode() + bytes([0xC3]))}"'),

        bad("unterminated-quote",
            "A quoted-string must be closed.",
            f'TOTP login="{b64(HTTP_LOGIN)}'),

        bad("abandoned-type-digit-form",
            "The whitespace-separated type digit of an earlier draft is not the format.",
            f'TOTP 0 {b64(HTTP_LOGIN)}:{b64(HTTP_RAW_TOTP)}'),

        bad("abandoned-colon-type-form",
            "The colon-separated type of an earlier draft is not the format.",
            f'TOTP 1:{b64(HTTP_LOGIN)}:{b64(HTTP_RAW_TOTP)}'),

        bad("abandoned-two-segment-form",
            "The typeless two-segment form of an earlier draft is not the format.",
            f'TOTP {b64(HTTP_LOGIN)}:{b64(HTTP_RAW_TOTP)}'),

        bad("bare-token68-blob",
            "A single token68-style blob is not auth-params.",
            f'TOTP {b64(HTTP_LOGIN)}'),

        bad("wrong-scheme",
            "A different authentication scheme is not ours to parse.",
            f'Basic {login_q}, {raw_q}'),

        bad("empty",
            "An empty header value is rejected.",
            ""),

        bad("scheme-only",
            "The scheme name alone is not a credential.",
            "TOTP"),

        bad("trailing-comma",
            "A trailing comma after the last auth-param is malformed (section 5.1).",
            f'TOTP {login_q}, {raw_q},'),

        bad("empty-list-element",
            "An empty auth-param list element between commas is malformed (section 5.1).",
            f'TOTP {login_q}, , {raw_q}'),

        bad("non-tchar-parameter-name",
            "Parameter names must be RFC 9110 tokens (1*tchar), even for unknown parameters.",
            f'TOTP {login_q}, {raw_q}, foo@bar=baz'),

        bad("non-tchar-unquoted-value",
            "Unquoted parameter values must be RFC 9110 tokens (1*tchar), even for unknown parameters.",
            f'TOTP {login_q}, {raw_q}, foo=a@b'),

        bad("unquoted-padded-base64",
            "Base64 padding ('=') is not a token character: padded values must be quoted.",
            f'TOTP login={b64(HTTP_LOGIN)}, {raw_q}'),

        bad("leading-non-ows-whitespace",
            "Outer whitespace on the header value is HTTP OWS (SP/HTAB) only, not Unicode whitespace.",
            f'\u3000TOTP {login_q}, {raw_q}'),

        bad("leading-newline",
            "Control characters such as LF are not HTTP OWS and must not be trimmed from the header value.",
            f'\nTOTP {login_q}, {raw_q}'),

    ]


def http_invalid_inputs() -> list[dict]:
    """Sender-side invalid inputs for formatting Authorization: TOTP (section 5.1)."""

    def bad_in(id_: str, description: str, login: str, totp: str) -> dict:
        return {"id": id_, "description": description, "input": {"login": login, "totp": totp}}

    return [
        bad_in("empty-login",
               "An empty login MUST be refused by senders.",
               "", HTTP_RAW_TOTP),
        bad_in("whitespace-only-login",
               "A whitespace-only login trims to empty and MUST be refused by senders.",
               "   \t  ", HTTP_RAW_TOTP),
        bad_in("login-leading-byte-order-mark",
               "A login containing U+FEFF MUST be refused by senders.",
               BYTE_ORDER_MARK + HTTP_LOGIN, HTTP_RAW_TOTP),
        bad_in("login-inner-next-line",
               "A login containing U+0085 MUST be refused by senders.",
               "station" + NEXT_LINE + "01", HTTP_RAW_TOTP),
        bad_in("empty-totp",
               "An empty token MUST be refused by senders (section 5.1).",
               HTTP_LOGIN, ""),
    ]


# --------------------------------------------------------------------------
# The standalone "TOTP" HTTP request header vectors
# (../totp-http-authentication.md, section 6):
#
#     TOTP: <0|1> <token>
# --------------------------------------------------------------------------

def parse_totp_header_ref(header: str) -> dict:
    text = header.strip(" \t")
    if len(text) < 3:
        raise Malformed("header too short")
    if text[0] not in ("0", "1"):
        raise Malformed("invalid type digit")
    if text[1] != " ":
        raise Malformed("missing single space after type digit")
    value = text[2:]
    if not value or any(not (0x21 <= ord(ch) <= 0x7E) for ch in value):
        raise Malformed("value is not 1*VCHAR")
    return {"type": int(text[0]), "value": value}


def totp_header_vectors() -> list[dict]:
    def vec(id_: str, description: str, type_: int, value: str) -> dict:
        return {
            "id":          id_,
            "description": description,
            "input":       {"type": type_, "value": value},
            "expected":    {"header": f"{type_} {value}"},
        }

    return [
        vec("raw-token",
            "A raw token (type 0).",
            0, HTTP_RAW_TOTP),
        vec("tls-channel-bound",
            "A TLS v1.3 channel-bound token (type 1).",
            1, HTTP_BOUND_TOTP),
        vec("short-token",
            "A 6-character OCPP minimum-length token (type 0).",
            0, "Ik0dNs"),
        vec("vchar-punctuation",
            "Visible ASCII punctuation (VCHAR 0x21..0x7E) is allowed in totp-value.",
            0, "!#$%&'*+-.^_`|~"),
    ]


def totp_header_parse_vectors() -> list[dict]:
    def parses(id_: str, description: str, header: str, type_: int, value: str) -> dict:
        return {
            "id":          id_,
            "description": description,
            "header":      header,
            "expected":    {"type": type_, "value": value},
        }

    return [
        parses("surrounding-ows",
               "Leading and trailing HTTP OWS (SP and HTAB) is accepted.",
               f" \t0 {HTTP_RAW_TOTP}\t ",
               0, HTTP_RAW_TOTP),
        parses("leading-spaces",
               "Leading HTTP SP before the type digit is accepted.",
               f"   1 {HTTP_BOUND_TOTP}",
               1, HTTP_BOUND_TOTP),
        parses("trailing-tab",
               "Trailing HTTP HTAB after the value is accepted.",
               f"0 {HTTP_RAW_TOTP}\t",
               0, HTTP_RAW_TOTP),
    ]


def totp_header_invalid_headers() -> list[dict]:
    def bad(id_: str, description: str, header: str) -> dict:
        return {"id": id_, "description": description, "header": header}

    return [
        bad("empty", "Empty header value.", ""),
        bad("ows-only", "OWS-only header value.", " \t "),
        bad("type-only", "Type digit without token.", "0"),
        bad("missing-value", "Type digit and space without token.", "0 "),
        bad("unknown-type-2", "Unknown type digit 2.", f"2 {HTTP_RAW_TOTP}"),
        bad("unknown-type-letter", "Non-digit type.", f"a {HTTP_RAW_TOTP}"),
        bad("tab-separator", "HTAB instead of single SP between type and value.", f"0\t{HTTP_RAW_TOTP}"),
        bad("double-space-separator", "Two spaces between type and value (value starts with SP).", f"0  {HTTP_RAW_TOTP}"),
        bad("no-separator", "Missing space between type digit and token.", f"0{HTTP_RAW_TOTP}"),
        bad("inner-space", "Internal space inside token (not VCHAR).", "0 CN63 y502"),
        bad("non-ascii-value", "Non-ASCII character in token (section 6.1 requires VCHAR).", "0 CN63\u00e4502"),
        bad("control-char-in-value", "DEL (0x7F) is outside VCHAR.", "0 CN63\x7f502"),
        bad("leading-lf", "LF is not HTTP OWS.", f"\n0 {HTTP_RAW_TOTP}"),
        bad("trailing-lf", "Trailing LF is not HTTP OWS.", f"0 {HTTP_RAW_TOTP}\n"),
        bad("leading-unicode-space", "Unicode ideographic space is not HTTP OWS.", f"\u30000 {HTTP_RAW_TOTP}"),
        bad("leading-bom", "U+FEFF (byte order mark) is not HTTP OWS.", f"{BYTE_ORDER_MARK}0 {HTTP_RAW_TOTP}"),
        bad("leading-next-line", "U+0085 (next line) is not HTTP OWS.", f"{NEXT_LINE}0 {HTTP_RAW_TOTP}"),
        bad("trailing-nbsp", "Trailing no-break space (U+00A0) is not HTTP OWS.", f"0 {HTTP_RAW_TOTP}\u00a0"),
        bad("inner-tab", "Internal HTAB inside token is outside VCHAR.", "0 CN63\t502"),
        bad("nul-in-value", "NUL (0x00) inside token is outside VCHAR.", "0 CN63\x00502"),
        bad("multi-digit-type", "Two-digit type '00' is not a valid totp-type.", f"00 {HTTP_RAW_TOTP}"),
        bad("negative-type", "Negative type is not a valid totp-type.", f"-1 {HTTP_RAW_TOTP}"),
        bad("duplicate-comma-joined", "RFC 9110 comma-joined duplicate TOTP headers contain SP and MUST be rejected.", f"0 {HTTP_RAW_TOTP}, 0 {HTTP_RAW_TOTP}"),
    ]


def totp_header_invalid_inputs() -> list[dict]:
    def bad_in(id_: str, description: str, type_: int, value: str) -> dict:
        return {"id": id_, "description": description, "input": {"type": type_, "value": value}}

    return [
        bad_in("empty-value", "An empty token value MUST be refused by senders.", 0, ""),
        bad_in("space-in-value", "A token containing whitespace MUST be refused by senders.", 0, "CN63 y502"),
        bad_in("non-ascii-value", "A non-ASCII token MUST be refused for the TOTP request header (use Authorization: TOTP).", 1, "CN63\u00e4"),
        bad_in("control-char-value", "A token containing a control character MUST be refused.", 0, "CN63\x00"),
        bad_in("del-char-value", "DEL (0x7F) is outside VCHAR and MUST be refused by senders.", 0, "CN63\x7f502"),
        bad_in("tab-in-value", "HTAB inside token is outside VCHAR and MUST be refused by senders.", 0, "CN63\t502"),
        bad_in("leading-space-value", "A token with leading SP MUST be refused by senders, never trimmed.", 0, f" {HTTP_RAW_TOTP}"),
        bad_in("trailing-space-value", "A token with trailing SP MUST be refused by senders, never trimmed.", 0, f"{HTTP_RAW_TOTP} "),
    ]


# --------------------------------------------------------------------------
# The HTTP server verification vectors (../totp-http-authentication.md,
# sections 5.3, 6.2 and 8) - what a verifier answers, not what a header
# looks like.
#
# A verifier with a login -> configuration mapping and a clock receives
# one Authorization header (or none) and either ACCEPTS it, naming the
# login, REJECTS it (401 - never telling an unknown login from a wrong
# token), or finds it MALFORMED (400, or 401: a server MAY treat
# malformed as failed). The outcome comes from the verifier below - a
# third implementation of section 5.3, sharing no code with Hermod's - and
# each vector also states the outcome it was written to show: this script
# refuses to write when the two disagree. Its auth-param parser must
# first agree with every HTTP authentication vector above.
#
# The verifier is modelled WITHOUT TLS exporter material, as a harness
# talking plain TCP to a live server has none: for a login whose
# configuration asks for channel binding it rejects every token, never
# verifying one as raw (sections 5.3 and 6.2). None of the presented tokens
# is bound to any session, so a verifier WITH exporter material reaches the
# very same outcomes.
#
# The verifier clock lies at least VERIFY_SLACK_S seconds before the end
# of its slot for every configured login: a harness that sets a live
# server's clock to that instant and then talks to it may lag that much
# without crossing a slot boundary.
#
# The whole file requires the "httpVerification" capability.
# --------------------------------------------------------------------------

VERIFY_CLOCK    = TS2               # the instant of vector "defaults-mid-slot"
VERIFY_SLACK_S  = 10

HTTP_LOGIN_2     = "chargingstation-0002"
HTTP_LOGIN_EVSE  = "EVSE:DE*GEF*E1234*1"
HTTP_LOGIN_BOUND = "chargingstation-0003"

# Absent optional parameters mean what they mean in "input" of the
# generation vectors: the verifier's own defaulting is exercised. An absent
# "tlsChannelBinding" means false: the login's tokens are raw ones.
VERIFY_LOGINS = {
    HTTP_LOGIN:        {"sharedSecret": SECRET},
    HTTP_LOGIN_2:      {"sharedSecret": "another!Station!"},
    HTTP_LOGIN_EVSE:   {"sharedSecret":         "Ladesäule-Süd-01",
                        "validityTimeSeconds":  60,
                        "totpLength":           16,
                        "alphabet":             BASE32_ALPHABET,
                        "hashAlgorithm":        "sha512"},
    HTTP_LOGIN_BOUND:  {"sharedSecret":         "bound!Station!03",
                        "tlsChannelBinding":    True},
}

TCHARS = frozenset("!#$%&'*+-.^_`|~0123456789"
                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


class Malformed(ValueError):
    pass


def parse_totp_authorization(header: str) -> dict:
    """The credentials of section 5.1 - login and totp - or Malformed."""

    header = header.strip(" \t")
    pos = 0
    end = len(header)

    def ows() -> None:
        nonlocal pos
        while pos < end and header[pos] in " \t":
            pos += 1

    def token() -> str:
        nonlocal pos
        start = pos
        while pos < end and header[pos] in TCHARS:
            pos += 1
        if pos == start:
            raise Malformed(f"a token expected at {start}")
        return header[start:pos]

    def quoted_string() -> str:
        nonlocal pos
        pos += 1
        chars = []
        while pos < end and header[pos] != '"':
            if header[pos] == "\\":
                pos += 1
                if pos == end:
                    break
            chars.append(header[pos])
            pos += 1
        if pos == end:
            raise Malformed("an unterminated quoted-string")
        pos += 1
        return "".join(chars)

    if token().lower() != "totp":
        raise Malformed("not the TOTP scheme")
    if pos == end or header[pos] not in " \t":
        raise Malformed("no auth-params")

    params: dict[str, str] = {}
    ows()
    while True:
        name = token().lower()
        ows()
        if pos == end or header[pos] != "=":
            raise Malformed(f"'=' expected after {name}")
        pos += 1
        ows()
        value = quoted_string() if pos < end and header[pos] == '"' else token()
        if name in params:
            raise Malformed(f"duplicate parameter {name}")
        params[name] = value
        ows()
        if pos == end:
            break
        if header[pos] != ",":
            raise Malformed(f"',' expected at {pos}")
        pos += 1
        ows()

    def base64_utf8(name: str) -> str:
        if name not in params:
            raise Malformed(f"{name} is missing")
        value = params[name]
        # The padding is complete, or absent as in the token form (section 5.1).
        if value.endswith("=") and len(value) % 4 != 0:
            raise Malformed(f"the Base64 padding of {name} is incomplete")
        try:
            data = base64.b64decode(value + "=" * (-len(value) % 4),
                                    validate=True)
            text = data.decode("utf-8")
        except ValueError as e:
            raise Malformed(f"{name} is not Base64 of UTF-8") from e
        # Python ignores the bits of the last character that encode nothing.
        if b64_bytes(data).rstrip("=") != value.rstrip("="):
            raise Malformed(f"unused bits of the Base64 of {name} are not zero")
        if not text:
            raise Malformed(f"{name} is empty")
        return text

    login = base64_utf8("login").strip(WHITESPACE)
    totp  = base64_utf8("totp")

    if not login:
        raise Malformed("login is nothing but whitespace")
    if NEXT_LINE in login or BYTE_ORDER_MARK in login:
        raise Malformed("login contains U+0085 or U+FEFF")

    # Every other parameter - tlscb of earlier drafts included - is ignored.
    return {"login": login, "totp": totp}


def verify(authorization: str | None,
           material:      bytes | None = None) -> dict:
    """Section 5.3 for VERIFY_LOGINS at VERIFY_CLOCK, with optional exporter material."""

    if authorization is None:
        return {"outcome": "rejected"}

    try:
        credentials = parse_totp_authorization(authorization)
    except Malformed:
        return {"outcome": "malformed"}

    config = VERIFY_LOGINS.get(credentials["login"])

    # An unknown login is rejected exactly like a wrong token.
    if config is None:
        return {"outcome": "rejected"}

    requires_binding = config.get("tlsChannelBinding", False)

    # A login whose configuration asks for channel binding takes bound tokens
    # only, and without exporter material none can be verified: rejected, never
    # verified as raw (sections 5.3 and 6.2). Conversely, a login configured
    # for raw tokens is verified raw even on a TLS 1.3 connection.
    if requires_binding and not material:
        return {"outcome": "rejected"}

    effective_material = material if requires_binding else None

    window = generate_totps(config["sharedSecret"],
                            VERIFY_CLOCK,
                            config.get("validityTimeSeconds"),
                            config.get("totpLength"),
                            config.get("alphabet"),
                            config.get("hashAlgorithm"),
                            effective_material)

    presented = credentials["totp"].encode("utf-8")
    if any(hmac.compare_digest(presented, window[slot].encode("utf-8"))
           for slot in ("previous", "current", "next")):
        return {"outcome": "accepted", "login": credentials["login"]}

    return {"outcome": "rejected"}


def check_http_parser() -> None:
    """The verifier's parser must agree with every HTTP authentication vector."""

    for v in http_auth_vectors():
        if parse_totp_authorization(v["expected"]["header"]) != v["input"]:
            raise AssertionError(f"HTTP parser mismatch on vector {v['id']}")

    for v in http_parse_vectors():
        if parse_totp_authorization(v["header"]) != v["expected"]:
            raise AssertionError(f"HTTP parser mismatch on parse vector {v['id']}")

    for v in http_invalid_headers():
        try:
            parse_totp_authorization(v["header"])
        except Malformed:
            continue
        raise AssertionError(f"HTTP parser accepts invalid header {v['id']}")

    for v in totp_header_vectors():
        if parse_totp_header_ref(v["expected"]["header"]) != v["input"]:
            raise AssertionError(f"TOTP header parser mismatch on vector {v['id']}")

    for v in totp_header_parse_vectors():
        if parse_totp_header_ref(v["header"]) != v["expected"]:
            raise AssertionError(f"TOTP header parser mismatch on parse vector {v['id']}")

    for v in totp_header_invalid_headers():
        try:
            parse_totp_header_ref(v["header"])
        except Malformed:
            continue
        raise AssertionError(f"TOTP header parser accepts invalid header {v['id']}")

    for v in totp_header_invalid_inputs():
        inp = v["input"]
        val = inp["value"]
        if inp["type"] in (0, 1) and bool(val) and all(0x21 <= ord(ch) <= 0x7E for ch in val):
            raise AssertionError(f"TOTP header invalidInput {v['id']} looks valid")

    for login, config in VERIFY_LOGINS.items():
        validity  = config.get("validityTimeSeconds", DEFAULT_VALIDITY)
        remaining = validity - (VERIFY_CLOCK // 1000) % validity
        if remaining < VERIFY_SLACK_S:
            raise AssertionError(f"The verifier clock is {remaining}s before the end "
                                 f"of the slot of {login}, less than the slack")

    if login_token(HTTP_LOGIN) != HTTP_RAW_TOTP:
        raise AssertionError("The verifier clock is not the instant of defaults-mid-slot")


def login_token(login:     str,
                slots:     int = 0,
                *,
                secret:    str | None = None,
                length:    int | None = None,
                algorithm: str | None = None,
                material:  bytes | None = None) -> str:
    """The token a login's configuration yields `slots` slots from the verifier clock."""

    config   = VERIFY_LOGINS[login]
    validity = config.get("validityTimeSeconds", DEFAULT_VALIDITY)
    slot     = (VERIFY_CLOCK // 1000) // validity + slots

    return calc_slot_token(slot & MASK64,
                           (secret or config["sharedSecret"]).strip(WHITESPACE).encode("utf-8"),
                           length    or config.get("totpLength",    DEFAULT_LENGTH),
                           config.get("alphabet", DEFAULT_ALPHABET),
                           algorithm or config.get("hashAlgorithm", DEFAULT_ALGORITHM),
                           material)


def verification_vectors() -> list[dict]:

    def case(id_: str, description: str, authorization: str | None,
             outcome: str, login: str | None = None,
             *,
             material_hex: str | None = None) -> dict:
        expected = {"outcome": outcome}
        if login is not None:
            expected["login"] = login
        material = bytes.fromhex(material_hex) if material_hex else None
        actual = verify(authorization, material)
        if actual != expected:
            raise AssertionError(f"Verification vector {id_}: the reference verifier "
                                 f"says {actual}, the vector claims {expected}")
        entry: dict = {"id": id_, "description": description,
                       "authorization": authorization, "expected": expected}
        if material_hex is not None:
            entry["tlsExporterMaterialHex"] = material_hex
        return entry

    current = login_token(HTTP_LOGIN)
    flipped = current[0].swapcase() + current[1:]
    assert flipped != current

    verify_material_a = bytes(range(0x00, 0x20))
    verify_material_b = bytes(range(0x20, 0x40))

    def raw(login: str, totp: str) -> str:
        return http_header(login, totp)

    return [

        # -- The acceptance window: previous, current, next - nothing else --

        case("accept-current",
             "The current token of the login's configuration.",
             raw(HTTP_LOGIN, current), "accepted", HTTP_LOGIN),

        case("accept-previous",
             "The previous slot's token: one slot of clock skew or transmission delay.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, -1)), "accepted", HTTP_LOGIN),

        case("accept-next",
             "The next slot's token: a client clock one slot ahead.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, +1)), "accepted", HTTP_LOGIN),

        case("reject-two-slots-old",
             "A token two slots old is outside the window - which is never widened.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, -2)), "rejected"),

        case("reject-two-slots-ahead",
             "A token two slots ahead is outside the window.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, +2)), "rejected"),

        case("accept-non-default-configuration",
             "The previous slot under a login's own configuration (60s, 16 characters, "
             "Base32, HMAC-SHA512, a non-ASCII secret); the login contains a colon.",
             raw(HTTP_LOGIN_EVSE, login_token(HTTP_LOGIN_EVSE, -1)), "accepted", HTTP_LOGIN_EVSE),

        case("reject-non-default-configuration-two-slots-old",
             "Two slots of 60 seconds old: the window is counted in the login's slots.",
             raw(HTTP_LOGIN_EVSE, login_token(HTTP_LOGIN_EVSE, -2)), "rejected"),

        # -- Whose token: the login's configuration decides --------------

        case("accept-second-login",
             "Another login, verified against its own configuration.",
             raw(HTTP_LOGIN_2, login_token(HTTP_LOGIN_2)), "accepted", HTTP_LOGIN_2),

        case("reject-token-of-another-login",
             "Another login's current token is no token of this login.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN_2)), "rejected"),

        case("reject-unknown-login",
             "An unknown login is rejected exactly like a wrong token - with a token "
             "that is valid for a known login.",
             raw("chargingstation-9999", current), "rejected"),

        case("reject-other-hash-algorithm",
             "The current token under HMAC-SHA512 is no token of a login configured for HMAC-SHA256.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, algorithm="sha512")), "rejected"),

        # -- Exactly the token: no prefix, no case folding, no trimming --

        case("reject-token-prefix",
             "The first 11 characters of the current token.",
             raw(HTTP_LOGIN, current[:-1]), "rejected"),

        case("reject-token-extended",
             "The current token of length 13 - which starts with the length 12 token, "
             "as every longer token of the slot does.",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, length=13)), "rejected"),

        case("reject-token-case-altered",
             "The current token with the case of its first character changed: tokens "
             "are compared exactly.",
             raw(HTTP_LOGIN, flipped), "rejected"),

        case("reject-token-with-whitespace",
             "The current token with a leading space inside the Base64: compared exactly, never trimmed.",
             raw(HTTP_LOGIN, " " + current), "rejected"),

        # -- Channel binding: the login's configuration decides ----------

        case("reject-raw-token-of-bound-login",
             "The current raw token of a login whose configuration asks for channel "
             "binding: such a login takes no raw token - and a verifier without "
             "exporter material verifies no bound one.",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND)), "rejected"),

        case("reject-bound-login-with-earlier-draft-tlscb-false",
             "The same with tlscb=false of earlier drafts: an unknown parameter, "
             "ignored - a client cannot talk the binding down.",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND)) + ", tlscb=false", "rejected"),

        case("accept-earlier-draft-tlscb-true-ignored",
             "The current raw token with tlscb=true of earlier drafts: an unknown "
             "parameter, ignored - the login's configuration says raw.",
             raw(HTTP_LOGIN, current) + ", tlscb=true", "accepted", HTTP_LOGIN),

        case("accept-bound-current",
             "A TLS v1.3 channel-bound login with exporter material and its bound current token.",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND, material=verify_material_a)),
             "accepted", HTTP_LOGIN_BOUND,
             material_hex=verify_material_a.hex()),

        case("accept-bound-previous",
             "A TLS v1.3 channel-bound login accepts the bound previous slot's token on the same session.",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND, -1, material=verify_material_a)),
             "accepted", HTTP_LOGIN_BOUND,
             material_hex=verify_material_a.hex()),

        case("reject-bound-wrong-session",
             "A bound token derived for session A is rejected on session B (different TLS exporter material).",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND, material=verify_material_a)),
             "rejected",
             material_hex=verify_material_b.hex()),

        case("reject-bound-login-raw-token-on-tls-session",
             "A raw token for a channel-bound login is rejected even when the connection provides TLS exporter material.",
             raw(HTTP_LOGIN_BOUND, login_token(HTTP_LOGIN_BOUND)),
             "rejected",
             material_hex=verify_material_a.hex()),

        case("accept-raw-login-on-tls-session",
             "A login configured without channel binding still verifies raw tokens even when the TLS connection exports material (section 5.3).",
             raw(HTTP_LOGIN, current),
             "accepted", HTTP_LOGIN,
             material_hex=verify_material_a.hex()),

        case("reject-raw-login-bound-token-on-tls-session",
             "A bound token presented for a login configured without channel binding is rejected: the login's configuration decides (section 5.3).",
             raw(HTTP_LOGIN, login_token(HTTP_LOGIN, material=verify_material_a)),
             "rejected",
             material_hex=verify_material_a.hex()),

        # -- The wire form is the parser's, the outcome the verifier's ---

        case("accept-lenient-casing",
             "Scheme and parameter names are matched case-insensitively.",
             f'totp LOGIN="{b64(HTTP_LOGIN)}", TOTP="{b64(current)}"',
             "accepted", HTTP_LOGIN),

        case("accept-unknown-parameter",
             "An unknown parameter is ignored.",
             raw(HTTP_LOGIN, current) + ', realm="ocpp"', "accepted", HTTP_LOGIN),

        case("reject-no-authorization",
             "No Authorization header at all.",
             None, "rejected"),

        case("malformed-missing-totp",
             "The totp parameter is mandatory.",
             f'TOTP login="{b64(HTTP_LOGIN)}"', "malformed"),

        case("malformed-empty-totp",
             "An empty token.",
             f'TOTP login="{b64(HTTP_LOGIN)}", totp=""', "malformed"),

        case("malformed-totp-truncated-utf8",
             "The current token with the first byte of a two-byte character behind it: "
             "a decoder that drops what it cannot decode would accept it.",
             f'TOTP login="{b64(HTTP_LOGIN)}", '
             f'totp="{b64_bytes(current.encode() + bytes([0xC3]))}"', "malformed"),

        case("malformed-login-truncated-utf8",
             "The same behind the login: not the login of the token.",
             f'TOTP login="{b64_bytes(HTTP_LOGIN.encode() + bytes([0xC3]))}", '
             f'totp="{b64(current)}"', "malformed"),

        case("malformed-login-base64-unused-bits",
             "The current token, and a login whose Base64 has a bit set that encodes "
             "nothing: a decoder that ignores it would accept both.",
             f'TOTP login="{b64_unused_bits(HTTP_LOGIN, 0b01)}", '
             f'totp="{b64(current)}"', "malformed"),

        case("malformed-duplicate-totp-valid-first",
             "A valid token followed by a second totp parameter: ambiguous, so "
             "malformed - never the first one wins.",
             f'TOTP login="{b64(HTTP_LOGIN)}", totp="{b64(current)}", '
             f'totp="{b64(flipped)}"', "malformed"),

        case("malformed-duplicate-totp-valid-last",
             "The same with the valid token last - never the last one wins.",
             f'TOTP login="{b64(HTTP_LOGIN)}", totp="{b64(flipped)}", '
             f'totp="{b64(current)}"', "malformed"),

    ]


# --------------------------------------------------------------------------
# File emission.
# --------------------------------------------------------------------------

# The files the implementation repositories vendor: what their own test
# suites run. Server verification is run by the conformance harnesses only.
MIRRORED = {"totp-test-vectors.json",
            "totp-invalid-inputs.json",
            "totp-http-auth-vectors.json",
            "totp-http-header-vectors.json",
            "totp-config-vectors.json",
            "totp-url-template-vectors.json",
            "totp-ocpp-v1-vectors.json"}


def render(payload: dict) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=True) + "\n"


def build_files(mirror_dirs: list[Path]) -> dict[Path, str]:

    header = {
        "$comment":       f"GENERATED by {GENERATOR} "
                          f"(OpenChargingTechnology/Whitepapers) - do not edit by "
                          f"hand. Regenerate by rerunning the generator.",
        "specification":  SPEC_NAME,
    }

    canonical = {
        VECTORS_DIR / "totp-test-vectors.json": render({
            **header,
            "description": "Canonical TOTP generation vectors. Absent optional input "
                           "parameters mean: pass null/undefined, so that the "
                           "implementation's own defaulting is exercised. Vectors with "
                           "a 'requires' list only apply to implementations providing "
                           "all listed capabilities.",
            "vectors": generation_vectors()
        }),
        VECTORS_DIR / "totp-invalid-inputs.json": render({
            **header,
            "description": "Inputs that implementations MUST reject, with the shared "
                           "error message text. Harnesses assert that the thrown "
                           "message starts with 'expectedError'. See the file's "
                           "'knownDeviations'/'notApplicable' semantics in "
                           "test-vectors/README.md.",
            "vectors": invalid_vectors()
        }),
        VECTORS_DIR / "totp-http-auth-vectors.json": render({
            "$comment":       header["$comment"],
            "specification":  SPEC_NAME_HTTP,
            "description":    "The 'Authorization: TOTP' scheme as RFC 9110 auth-params: "
                              "TOTP login=\"<b64>\", totp=\"<b64>\". login/totp are "
                              "mandatory Base64 of UTF-8; whether a token is bound to the "
                              "TLS session is the login's configuration, not part of the "
                              "header. Unknown parameters are ignored - tlscb of earlier "
                              "drafts among them - duplicates rejected. 'vectors' round-trip (build "
                              "the canonical header AND parse it back), 'parseVectors' "
                              "are parse-only leniency cases, 'invalidHeaders' MUST be "
                              "rejected by parsers. The whole file requires the listed "
                              "capabilities; harnesses without them skip it declaratively.",
            "requires":       ["httpAuthentication"],
            "vectors":        http_auth_vectors(),
            "parseVectors":   http_parse_vectors(),
            "invalidHeaders": http_invalid_headers(),
            "invalidInputs":  http_invalid_inputs()
        }),
        VECTORS_DIR / "totp-http-header-vectors.json": render({
            "$comment":       header["$comment"],
            "specification":  SPEC_NAME_HTTP,
            "description":    "The standalone 'TOTP' HTTP request header (section 6.1): "
                              "TOTP: <0|1> <token>. 'vectors' round-trip (build and parse), "
                              "'parseVectors' pin surrounding OWS leniency, 'invalidHeaders' "
                              "MUST be rejected by parsers, and 'invalidInputs' MUST be "
                              "refused by senders.",
            "requires":       ["httpTotpHeader"],
            "vectors":        totp_header_vectors(),
            "parseVectors":   totp_header_parse_vectors(),
            "invalidHeaders": totp_header_invalid_headers(),
            "invalidInputs":  totp_header_invalid_inputs()
        }),
        VECTORS_DIR / "totp-http-verification-vectors.json": render({
            "$comment":       header["$comment"],
            "specification":  SPEC_NAME_HTTP,
            "description":    "Server-side verification of the 'Authorization: TOTP' scheme "
                              "(sections 5.3, 6.2 and 8): a verifier holding 'verifier.logins' "
                              "(login -> TOTP configuration; absent optional parameters mean "
                              "the verifier's own defaults, an absent 'tlsChannelBinding' "
                              "raw tokens) at the clock "
                              "'verifier.unixTimestampMillis' receives 'authorization' (null: "
                              "no header) and answers 'accepted' (the request is "
                              "authenticated as 'login'), 'rejected' (401; an unknown login "
                              "is indistinguishable from a wrong token) or 'malformed' (400, "
                              "or 401: a server MAY treat malformed as failed). The optional "
                              "tlsExporterMaterialHex supplies session material for bound "
                              "verification. Without material a binding-required login "
                              "is rejected. The clock lies at least "
                              f"{VERIFY_SLACK_S}s before the end of its slot for every login, "
                              "so a harness setting a live server's clock may lag that much. "
                              "The whole file requires the listed capabilities; harnesses "
                              "without them skip it declaratively.",
            "requires":       ["httpVerification"],
            "verifier":       {"unixTimestampMillis": VERIFY_CLOCK,
                               "logins":              VERIFY_LOGINS},
            "vectors":        verification_vectors()
        }),
    }

    # Exchange fixtures are consumed by the conformance adapters.
    import sys
    sys.dont_write_bytecode = True
    from exchange_vectors import profiles
    for name, vectors in profiles(generate_totps).items():
        canonical[VECTORS_DIR / f"totp-{name}-vectors.json"] = render({
            **header, "profile": name, "version": 1, "vectors": vectors
        })

    files = dict(canonical)
    for mirror_dir in mirror_dirs:
        for path, content in canonical.items():
            if path.name in MIRRORED:
                files[mirror_dir / path.name] = content

    return files


def main() -> int:

    parser = argparse.ArgumentParser(
        description="Generate or verify the TOTP test vector annex.")
    parser.add_argument("--check",  action="store_true",
                        help="verify the files instead of writing them (drift guard)")
    parser.add_argument("--mirror", action="append", type=Path, default=[],
                        metavar="DIR",
                        help="also write/verify a copy of each file in DIR "
                             "(repeatable); used by the conformance repository "
                             "for the vendored copies inside its implementation "
                             "submodules")
    args = parser.parse_args()

    for mirror_dir in args.mirror:
        if not mirror_dir.is_dir():
            print(f"--mirror {mirror_dir}: not a directory (submodule not checked out?)")
            return 2

    check_anchors()
    check_http_parser()

    files = build_files(args.mirror)

    stale = []
    for path, content in files.items():
        # The vendored copies live in repositories without an eol=lf
        # .gitattributes rule, so autocrlf checkouts materialize them with
        # CRLF - that is not drift. (The canonical files are LF-pinned by
        # this repository's .gitattributes.)
        current = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else None
        if current != content:
            stale.append(path)
            if not args.check:
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)

    if args.check:
        if stale:
            for path in stale:
                print(f"STALE: {os.path.relpath(path)}")
            mirrors = "".join(f" --mirror {d}" for d in args.mirror)
            print(f"Regenerate with: python {sys.argv[0]}{mirrors}")
            return 1
        print(f"All anchors hold and {len(files)} vector files are current.")
        return 0

    for path in files:
        marker = "updated" if path in stale else "unchanged"
        print(f"{marker}: {os.path.relpath(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
