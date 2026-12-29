# Conformance test vectors

**Status:** normative annex of
[totp-token-format.md](../totp-token-format.md), the specification of the
Open Charging Technology TOTP token format, and of
[totp-http-authentication.md](../totp-http-authentication.md), its HTTP
authentication binding.

These files are the single source of truth: every implementation (TOTP.NET / Hermod,
TOTP.ts, TOTP.rs, TOTP.py, TOTP.go and any future port) tests against the very same JSON, so a
divergence fails in a test run instead of in the field. The annex is
executed cross-implementation by the conformance suite at
[Vanaheimr/TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
which consumes this repository as its `libs/specification` submodule.

**The JSON files are generated — do not edit them by hand.** They come from
[`../tools/generate-test-vectors.py`](../tools/generate-test-vectors.py), an
independent third implementation of the specification (pure Python stdlib,
sharing no code with any implementation under test). Before writing
anything, the generator re-derives the historical anchor values that were
hand-cross-validated between Hermod and TOTP.ts, and refuses to write when
one of them does not match:

```
python tools/generate-test-vectors.py           # regenerate (run in TimeBasedOneTimePasswords/)
python tools/generate-test-vectors.py --check   # drift guard
```

## totp-test-vectors.json — generation vectors

Each vector: `input` → expected `previous`/`current`/`next` token,
`remainingTimeSeconds` and `endTimeUnixSeconds`.

 * An **absent** optional field in `input` means: the harness passes
   null/undefined, so that the implementation's **own defaulting** is
   exercised. An explicitly present field is passed as given (including
   untrimmed values — trimming is the implementation's job).
 * `unixTimestampMillis` is the timestamp in Unix **milliseconds**;
   implementations floor it to whole seconds.
 * `tlsExporterMaterialHex` is the TLS exporter material as lowercase hex.
 * `endTimeUnixSeconds` is the fixed end of the current window, `(S + 1) · V`
   (spec section 4.1) — always `⌊unixTimestampMillis / 1000⌋ +
   remainingTimeSeconds`. Harnesses check it against whatever end time or
   duration their implementation reports: an implementation returning the
   exact duration from the unfloored timestamp passes when that duration's
   ceiling is `remainingTimeSeconds` and it ends at `endTimeUnixSeconds`.
 * `requires` lists capabilities a vector needs. A harness runs the vector
   iff its implementation provides **all** of them, and MUST fail (not skip)
   on capability names it does not know. Capabilities so far:
   * `tlsChannelBinding` — TLS v1.3 channel binding (spec section 6),
     implemented by TOTP.NET / Hermod, TOTP.ts, TOTP.rs and TOTP.py.
   * `httpAuthentication` — building and parsing the `Authorization: TOTP`
     scheme, implemented by TOTP.NET / Hermod, TOTP.ts, TOTP.rs and TOTP.py.
   * `httpTotpHeader` — building and parsing the standalone `TOTP` request
     header (HTTP binding section 6), implemented by TOTP.NET / Hermod,
     TOTP.ts, TOTP.rs and TOTP.py.
   * `httpVerification` — verifying it on the server, implemented by
     Hermod (its WebSocket and plain HTTP servers), TOTP.ts, TOTP.rs and
     TOTP.py (parsing the header and verifying the token; the harness looks
     up the login).

## totp-http-auth-vectors.json — the "Authorization: TOTP" scheme

Vectors for the HTTP authentication binding
([totp-http-authentication.md](../totp-http-authentication.md)) as
RFC 9110 auth-params:
`TOTP login="<b64>", totp="<b64>"` — `login`/`totp` mandatory (Base64 of
UTF-8). Whether a token is bound to the TLS session is the login's
configuration, not part of the header; `tlscb`, the binding flag of earlier
drafts, is withdrawn and ignored like any unknown parameter.

 * `vectors` — credential building (login and token → the exact canonical
   header value); harnesses also parse the header back (round-trip).
 * `parseVectors` — parse-only leniency cases: scheme and parameter name
   casing, parameter order, the unknown-parameter must-ignore rule (the
   withdrawn `tlscb` included, whatever its value), token-form values,
   whitespace around the login.
 * `invalidHeaders` — header values parsers MUST reject (duplicates,
   missing mandatory parameters, logins that contain U+0085 or U+FEFF, values
   that are not Base64 of UTF-8, the wire forms of earlier drafts).
 * `invalidInputs` — sender-side invalid credential inputs (`login`, `totp`)
   that builders MUST refuse to format.

The **whole file** carries a top-level `requires` list (`httpAuthentication` —
TOTP.NET / Hermod, TOTP.ts, TOTP.rs and TOTP.py). A harness whose implementation
lacks a listed capability skips the file **declaratively** — one visible skip
entry, never silence — and still fails on capability names it does not know.

## totp-http-header-vectors.json — the standalone `TOTP` request header

Vectors for the standalone `TOTP` request header
([totp-http-authentication.md](../totp-http-authentication.md), section 6):
`TOTP: <0|1> <token>` (`0` = raw, `1` = TLS v1.3 channel-bound; `1*VCHAR`).

 * `vectors` — canonical header formatting and round-trip parsing.
 * `parseVectors` — surrounding HTTP OWS (`SP` / `HTAB`) leniency.
 * `invalidHeaders` — malformed header values parsers MUST reject.
 * `invalidInputs` — invalid `(type, value)` pairs senders MUST refuse.

The whole file requires `httpTotpHeader`.

## totp-http-verification-vectors.json — server-side verification

What a verifier **answers** (HTTP binding sections 5.3, 6.2 and 8), not
what a header looks like. `verifier` names one verifier: `logins` maps each
login to its TOTP configuration (absent optional fields mean the verifier's
own defaults, as in `input` of the generation vectors; an absent
`tlsChannelBinding` means raw tokens), and
`unixTimestampMillis` is its clock. Each vector carries one `authorization`
header value (`null`: no header) and the `expected` answer:

 * `accepted` — the request is authenticated as `expected.login`
   (a WebSocket upgrade: `101`);
 * `rejected` — `401 Unauthorized`; an unknown login is indistinguishable
   from a wrong token;
 * `malformed` — `400 Bad Request`, or `401`: a server MAY treat malformed
   as failed.

Vectors without `tlsExporterMaterialHex` model a verifier with **no TLS
exporter material** (e.g. plain TCP / HTTP/1.1 / HTTP/2 without TLS
exporter): it lets in no token of a login whose configuration asks for
channel binding (`tlsChannelBinding: true`), never verifying one as raw.
Vectors carrying `tlsExporterMaterialHex` supply the connection's TLS v1.3
exporter material and verify bound logins positively (and reject wrong-session
or raw tokens, while raw-configured logins stay raw per section 5.3). The clock lies at least 10 seconds before the end of its
slot for every login: a harness may set a live server's clock to it and
lag that much. The generator decides each outcome with a verifier of its
own and refuses to write when it disagrees with the outcome a vector was
written to show; its parser must first agree with every vector of
`totp-http-auth-vectors.json`.

The whole file requires `httpVerification`; harnesses without it skip
every vector by name.

## totp-invalid-inputs.json — inputs that MUST be rejected

Each vector: `input` → `expectedError`, the shared error message of spec
section 5. Harnesses assert that the thrown message **starts with**
`expectedError` (the C# side appends the parameter name).

 * `knownDeviations` lists implementations that do not perform the check yet.
   Their harnesses skip the vector and pin the actual behaviour in a
   characterization test instead — see
   [`docs/spec-deviations.md`](https://github.com/Vanaheimr/TOTPConformanceTests/blob/master/docs/spec-deviations.md)
   of the conformance repository.
 * `notApplicable` lists implementations whose typed API cannot represent the
   input at all (rejection by construction, not a deviation).

Implementation names used in these two fields: `hermod`, `totp.ts`, `totp.rs`, `totp.py`, `totp.go`.

## Consuming the vectors from the implementation repositories

The implementation repositories carry **vendored copies** of these files
and run their own test suites against them, so that each repository stays
self-contained (no submodule init required to run its tests):

 * TOTP.NET: `TOTPTests/TestVectors/`, run by `TOTPVectorTests.cs`
 * Hermod: `HermodTests/TOTP/TestVectors/`, run by `TOTPVectorTests.cs`
 * TOTP.ts: `test/vectors/`, run by `test/vectors.test.ts`
 * TOTP.rs: `tests/vectors/`, run by `tests/vectors.rs`
 * TOTP.py: `tests/vectors/`, run by `tests/test_vectors.py`
 * TOTP.go: `tests/vectors/`, run by `vectors_test.go`

The copies cannot drift: the conformance repository refreshes them by
running the generator with its implementation submodules as mirrors —

```
python libs/specification/TimeBasedOneTimePasswords/tools/generate-test-vectors.py \
    --mirror libs/TOTP.NET/TOTPTests/TestVectors \
    --mirror libs/Hermod/HermodTests/TOTP/TestVectors \
    --mirror libs/TOTP.TS/test/vectors \
    --mirror libs/TOTP.RS/tests/vectors \
    --mirror libs/TOTP.PY/tests/vectors
```

— and its `VendoredCopiesTests` compare the copies against this annex on
every CI run (pinned submodules) and every nightly run (upstream HEADs).
`totp-http-verification-vectors.json` is not vendored: it takes a
server, or the login lookup of one, and the conformance suite brings both.
Vector ids are stable; new vectors only ever get new ids.

## Exchange profiles

The config, url-template and ocpp-v1 vector files extend the original five
files with exchange profile v1. A config case supplies raw JSON text so that
30.0 reaches the receiving parser unchanged. A null expected result means
the parser must reject that case. The URL cases supply the producer's config,
Unix milliseconds and pre-encoded parameters. Consumers compare the complete
expanded string. The exchange adapters run these cases from the canonical
annex. Seven files are mirrored. The server-only verification family stays in the annex.
