# Open Charging Technology TOTP — HTTP Authentication

**Version 1.0**, 2026-12-28
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · conformance suite: [Vanaheimr/TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests)

This document specifies how the tokens of the
[Open Charging Technology TOTP Token Format](totp-token-format.md) are
carried in HTTP for **machine-to-machine authentication** — as a drop-in replacement for
HTTP Basic Authentication and for long-lived static bearer tokens (e.g.
OCPI-style `Authorization: Token …`). Three bindings are defined:

 * **TOTP over HTTP Basic Authentication** (section 4) — the token in
   Basic's password field: zero new wire code, the migration path;
 * the **`Authorization: TOTP` scheme** (section 5) — login and token as
   RFC 9110 auth-params, whether the token is bound to the TLS session
   being part of the login's configuration: the native Basic replacement;
 * the **`TOTP` request header** (section 6) — a typed token only, for
   deployments where the peer's login is already established.

The native bindings are implemented by [Vanaheimr
Hermod](https://github.com/Vanaheimr/Hermod), the `Authorization: TOTP`
scheme also by [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS),
[TOTP.rs](https://github.com/Vanaheimr/TOTP.RS) and
[TOTP.py](https://github.com/Vanaheimr/TOTP.PY);
Appendix A records the implementation status. Both wire formats and the
verification procedure are finalized at version 1.0 and held to the
normative test vectors of section 11 across all four implementations.


## 1. Introduction

HTTP Basic Authentication ships a static password with every request: one
captured request, one log line, one misconfigured proxy, and the credential
is compromised until somebody rotates it. Replacing the password with a TOTP
bounds that damage to the token's validity time (30 seconds by default), and
adding TLS channel binding (section 6.2) removes even that window: a bound
token is useless outside the TLS session it was derived for.

The tokens themselves — derivation, parameters, validation rules, the
previous/current/next acceptance window — are defined in the [token format
specification](totp-token-format.md) and are **not** redefined here. This
document only defines how they travel in HTTP requests and how HTTP servers
verify them.

Typical deployments: OCPP charging station WebSocket connections (the HTTP
Upgrade handshake, section 7, today mostly protected by Basic Auth), OCPI
peer connections, and internal service-to-service APIs.


## 2. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "MAY", and "OPTIONAL" are to be interpreted as described in
[RFC 2119] and [RFC 8174] when, and only when, they appear in all capitals.

*Token format spec* refers to [totp-token-format.md](totp-token-format.md).
The **login** is the name under which the verifier looks up a peer's TOTP
configuration (shared secret, validity time, length, alphabet, hash
algorithm, and whether its tokens are bound to the TLS session — the
`TOTPConfig` of token format spec Appendix B). It is
deliberately not called a "user": a login names a **role** — a charging
station, a backend service, a tenant — and nothing about it implies a
natural person. *Base64* is the Base64 encoding of [RFC 4648] section 4,
with padding.


## 3. Prerequisites

Client and verifier share a TOTP configuration per login, provisioned out of
band. The verifier maintains a mapping *login → TOTP configuration*; the
client knows its own login and configuration. Both sides agree in it on
whether the login's tokens are **raw** or **bound** to the TLS session
(section 6.2): the native `Authorization: TOTP` scheme carries no signal for
it, so a client cannot talk a binding down, and a verifier never has to
guess. How the mapping is provisioned is out of scope (token format spec
section 8 states the requirements on the secret itself). During secret
rotation, a verifier SHOULD accept tokens derived under both the previous
and the new shared secret for at least one validity interval (plus clock-skew
margin), so in-flight requests do not fail across the changeover.


## 4. TOTP over HTTP Basic Authentication

The simplest deployment needs no new wire format at all: the client puts the
**current token into Basic's password field**, exactly as defined by
[RFC 7617]:

```abnf
credentials  = "Basic" SP base64( login ":" totp )
```

Example — login `chargingstation-0001`, token `CN63y502maVh` (the
`defaults-mid-slot` vector of the canonical test vectors):

```http
GET /ocpp HTTP/1.1
Host: csms.example.com
Authorization: Basic Y2hhcmdpbmdzdGF0aW9uLTAwMDE6Q042M3k1MDJtYVZo
```

The verifier decodes the credentials per RFC 7617 and verifies the password
as a presented token — the procedure of section 5.3, steps 2–3, unchanged.

**What this buys.** The "password" now rotates itself every validity
interval: an observed or logged credential dies within the acceptance window
instead of living until somebody remembers to rotate it. On the client this
is often a **zero-code change** — every HTTP stack, proxy, load balancer and
CLI on earth already speaks Basic, and many devices can be pointed at a
rotating password without touching their firmware. Only the server's
password comparison changes.

**What it cannot do** — Basic is traditional, and it shows:

 * The login **MUST NOT contain a `":"`** — RFC 7617 encodes
   `login ":" password` as one Base64 blob, so a colon in the login is
   unrepresentable (the classic Basic ambiguity).
 * There is **no channel binding**: every Basic-carried token is a raw
   token (section 6.2 does not apply), and a login whose configuration
   asks for binding is not let in this way (section 5.3).
 * Non-ASCII logins and tokens inherit RFC 7617's charset vagueness
   (the `charset` auth-param covers only UTF-8, and support varies).
 * From the outside it stays *Basic*: intermediaries, security scanners and
   log-redaction tooling treat the credential as a static password, with all
   the caching and prompting behaviour that entails.

Deployments that control both ends SHOULD therefore use the native scheme of
section 5; the Basic binding is the zero-friction migration path, and a
verifier MAY accept both during a transition.


## 5. The `Authorization: TOTP` scheme

### 5.1. Syntax

The credentials are a list of **auth-params** ([RFC 9110] section 11.3),
exactly as that specification recommends for new schemes:

```abnf
credentials  = "TOTP" 1*SP #auth-param

; defined parameters:
;   login = <Base64 of the UTF-8 encoded login>          (MANDATORY)
;   totp  = <Base64 of the UTF-8 encoded TOTP>           (MANDATORY)
```

 * The scheme name and all parameter names are matched case-insensitively;
   parameters are unordered.
 * Leading and trailing optional whitespace on the header value, and
   whitespace around `=` and `,`, is HTTP `OWS` (`SP` / `HTAB`, [RFC 9110]
   section 5.6.3) only — never control characters such as `CR`/`LF` and
   never non-ASCII Unicode whitespace.
 * Auth-params follow [RFC 9110] sections 5.6.2, 5.6.4 and 11.2 strictly:
   parameter names and unquoted values MUST be valid `token`s (`1*tchar`);
   quoted-string values support `quoted-pair` unescaping (`\` followed by
   the escaped character). Empty list elements (such as `, ,`) and trailing
   commas (`TOTP login="...", totp="...",`) are rejected as malformed.
 * `login` and `totp` are MANDATORY. Senders MUST use the quoted-string
   form for them — Base64 padding (`=`) is not a `token` character;
   recipients MUST also accept the token form where it is syntactically
   valid (unpadded Base64). Senders MUST refuse to send an empty `totp`,
   and recipients reject an empty `totp` as malformed (section 8).
 * Whether the token is raw or bound to this TLS session (section 6.2) is
   **not** part of the credentials: the login's configuration says it, on
   both sides (section 3). A client cannot claim a weaker mode than its
   login is configured for, and a verifier holds every token of a login to
   that login's mode.
 * Whitespace **around** the login is not part of it: senders and
   recipients remove it. Whitespace is what section 3 of the token format
   specification lists, not what a programming language takes for it.
   U+0085 (next line) and U+FEFF (byte order mark) are not on that list,
   since languages disagree about them: they are not removed, and a login
   that contains one **anywhere**, its ends included, is not a login.
   Senders MUST refuse to send it, recipients reject it as malformed, and
   so with a login that is empty or nothing but whitespace.
 * Recipients MUST ignore unknown parameters — the standard auth-param
   extension point. Duplicate parameters, missing mandatory parameters and
   invalid Base64 are rejected as malformed (section 8).
 * Recipients decode `login` and `totp` strictly and repair nothing: the
   Base64 padding is complete or absent altogether, no whitespace or other
   character outside the Base64 alphabet stands in the value, the bits of
   the last character that encode nothing are zero ([RFC 4648] section 3.5
   leaves that check to the decoder; here it is mandatory, so that a value
   has one encoding, padding aside), and the decoded bytes are valid UTF-8
   ([RFC 3629]). Anything else is malformed.
   A decoder that replaces or drops invalid bytes, as the default ones of
   some languages do, would take a token with a byte appended for the token.
 * Earlier drafts of this document defined a parameter `tlscb` (`true` /
   `false`) that signaled the binding in-band. It is withdrawn: senders
   MUST NOT send it, and recipients ignore it like any unknown parameter,
   whatever its value — it neither binds a token nor unbinds one.

Example — login `chargingstation-0001`, raw token `CN63y502maVh` (the
`defaults-mid-slot` vector of the canonical test vectors):

```http
GET /ocpp HTTP/1.1
Host: csms.example.com
Authorization: TOTP login="Y2hhcmdpbmdzdGF0aW9uLTAwMDE=", totp="Q042M3k1MDJtYVZo"
```

The same login, configured for channel binding, with a TLS-channel-bound
token (`gAzxPfYtmRgd`, the `tls-binding-sha256` vector) — the header has
the very same form:

```http
Authorization: TOTP login="Y2hhcmdpbmdzdGF0aW9uLTAwMDE=", totp="Z0F6eFBmWXRtUmdk"
```

Unlike Basic Authentication — which Base64-encodes `login:password` as one
string and therefore cannot represent a `":"` inside the login ([RFC 7617]
section 2) — login and token are encoded **separately** here, so a `":"` is
harmless in either, and so is any other Unicode character but the two that
section 5.1 keeps out of a login.

### 5.2. Client behaviour

For every request the client computes the **current** token for its
configuration (token format spec section 4) — bound to the TLS session of
the connection the request travels on where the configuration asks for
channel binding (section 6.2) — and sends it as above. A client that cannot
derive exporter material for that connection sends no token for a login
configured for binding, rather than a raw one. A token
MAY be reused for consecutive requests within its remaining validity time;
clients MUST NOT send a cached token beyond that.

### 5.3. Server verification

On receiving the header, the verifier:

1. Parses the auth-params: unknown parameters are ignored; duplicate
   parameters, a missing `login` or `totp` and values that are not Base64
   of UTF-8 are rejected as malformed (section 8). `login` and `totp` are Base64-decoded and
   UTF-8-decoded, and the login is held to section 5.1: whitespace around
   it is removed, and it is rejected as malformed when nothing remains or
   when it contains U+0085 or U+FEFF. The token is taken as it is.
2. Looks up the TOTP configuration for the login. An unknown login is
   rejected exactly like a wrong token (section 8).
3. Computes `previous`, `current` and `next` for its own clock and the
   login's configuration — where the configuration asks for channel
   binding, with the exporter material of the receiving TLS session,
   under the rules of section 6.2; otherwise raw — and accepts
   iff the presented token equals one of the three: the acceptance window
   of token format spec section 7, including its guidance: constant-time
   comparison, no widening of the window, single-use enforcement and rate
   limiting where replay matters.

A login whose configuration asks for channel binding takes **bound tokens
only**: a verifier MUST NOT accept a raw token for it — not in this scheme,
not as the password of the Basic binding (section 4), not as type `0` of
the `TOTP` request header (section 6). Where the receiving connection
exports no keying material, such a login is therefore not let in at all.
When a request carries both an `Authorization` header field and a `TOTP`
request header field, `Authorization` takes precedence (section 6.3).

Requests without an `Authorization` header, and requests that fail
verification, are answered with `401 Unauthorized`; the response SHOULD
carry a challenge:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: TOTP realm="ocpp"
```

The `realm` parameter is OPTIONAL and follows [RFC 9110] section 11.


## 6. The `TOTP` request header

### 6.1. Syntax

For deployments where the peer's login is already established — a mutual
TLS connection, a per-client URL path, an already-authenticated session —
the token travels in a dedicated request header, prefixed with a one-digit
**type**. This binding descends from the proprietary `Token`-style
authentication that GitHub's REST API originally defined
(`Authorization: token <token>`) and that e-mobility protocols such as OCPI
later adopted (`Authorization: Token <static-token>`): the same lightweight
shape, except that the token now exchanges itself every validity interval
instead of being a static, long-lived secret.

```abnf
TOTP-header  = "TOTP:" OWS totp-type SP totp-value OWS
totp-type    = "0" / "1"
totp-value   = 1*VCHAR   ; a token of the token format spec
```

`OWS` is HTTP `SP` (`0x20`) or `HTAB` (`0x09`) only, never Unicode
whitespace. Exactly one `SP` (`0x20`) separates `totp-type` and
`totp-value`. `totp-value` MUST consist solely of visible ASCII characters
(`VCHAR`, `0x21`–`0x7E`, no internal whitespace or control characters);
tokens using non-ASCII alphabets MUST use the `Authorization: TOTP` scheme
of section 5 instead (which Base64-encodes UTF-8).

| Type | Meaning |
|------|---------|
| `0`  | A raw token (token format spec section 4). |
| `1`  | A token bound to this TLS session (token format spec section 6). |

Examples — the `defaults-mid-slot` and `tls-binding-sha256` vectors:

```http
TOTP: 0 CN63y502maVh
```

```http
TOTP: 1 gAzxPfYtmRgd
```

Verifiers MUST reject unknown type digits.

### 6.2. TLS v1.3 channel binding

A bound token is derived with TLS exporter material per token format spec
section 6 (label `EXPORTER-Time-Based-One-Time-Password-v1`, empty context,
32 bytes RECOMMENDED). The verifier derives the **same** material from its
own side of the TLS connection the request arrived on, and verifies against
tokens computed with it. A captured bound token is useless on any other
connection, which makes replay impractical even if the token leaks into a
log.

Channel binding MUST only be used on TLS v1.3 (or newer) connections —
earlier TLS versions have no exporter interface with these properties. A
verifier that cannot derive exporter material for the receiving connection
MUST reject a bound token; it MUST NOT fall back to verifying it as raw.

These rules apply to channel binding in **either** native binding: the
`TOTP` request header signals it with type digit `1`; in the
`Authorization: TOTP` scheme the login's configuration says it (section
5.1), and a bound token arriving on a connection without exporter material
is rejected there as well. A login configured for binding takes no type `0`
token in the `TOTP` request header (section 5.3); a login configured for raw
tokens MAY take a type `1` token where the verifier can derive the material
— that is more than it asked for.

### 6.3. Verification

As in section 5.3, steps 2–3, with the login taken from the connection
context instead of the header, and — for type `1` — the exporter material of
the receiving TLS session applied to the token derivation on the verifier's
side as well.

**Precedence.** If a request carries both an `Authorization` header field
(regardless of scheme or whether its credentials parse cleanly) and a
`TOTP` request header field, `Authorization` takes precedence: the verifier
MUST evaluate `Authorization` alone and MUST NOT fall back to the `TOTP`
request header when `Authorization` is rejected, malformed, or uses another
scheme.

### 6.4. Caching

Generic HTTP caches do not know that the `TOTP` header carries a
credential: the request looks unauthenticated to them, so a shared cache
could store a response to an authenticated request and serve it to an
unauthenticated client. Servers authenticating standard HTTP responses via
the `TOTP` request header MUST therefore mark such responses
`Cache-Control: private` (or `no-store`). (WebSocket handshake responses —
`101 Switching Protocols` and `200` to an extended `CONNECT` — are already
non-cacheable under [RFC 9111].) `Vary: TOTP` is NOT a substitute — with
tokens changing every validity interval it merely fragments the cache
without expressing that the header is a credential. (The Authorization-based
bindings of sections 4 and 5 do not need this rule: [RFC 9111] section 3.5
already restricts caching of responses to requests with an `Authorization`
header field.)


## 7. WebSocket handshakes

All three bindings apply unchanged to the HTTP Upgrade request of a
WebSocket handshake ([RFC 6455]) — the primary use in OCPP, where a charging
station's WebSocket connection is today typically protected by HTTP Basic
Auth. They apply in the same way to the extended CONNECT request that opens
a WebSocket over HTTP/2 ([RFC 8441]) or HTTP/3 ([RFC 9220]): the credentials
travel as header fields of that request, and it is that request the server
verifies before it answers `200`. A bound token (section 6.2) is bound to
the TLS session of the connection the request travels on — over HTTP/3, the
TLS session of the QUIC connection — so every WebSocket opened on one
connection shows a token bound to the same session. Verification happens
once, during the handshake; an accepted connection stays authenticated for
its lifetime. Deployments needing
periodic re-authentication of long-lived connections re-establish the
connection or use an application-level mechanism; in OCPP the TOTP then also
plays its other role, in dynamic QR codes (token format spec section 1.2).


## 8. Error handling

 * Syntactically malformed credentials (bad Base64 or UTF-8, a missing
   mandatory parameter, duplicate parameters, an unknown type digit, an empty
   token): `400 Bad Request` — or `401` as below; a
   server MAY treat malformed as failed.
 * Failed verification and unknown logins: `401 Unauthorized`. The
   response MUST NOT distinguish "unknown login" from "wrong token"
   (login enumeration).
 * Servers SHOULD NOT write presented tokens to logs. A leaked raw token
   dies with its slot, but log lines outlive validity windows and reveal
   token length and alphabet; a leaked bound token is harmless, which is
   one more reason to prefer channel binding.


## 9. Protocol considerations (RFC 9110 §16.4.2)

[RFC 9110] section 16.4.2 lists considerations for new authentication
schemes. This scheme is private-use (see the third point), but answers them
anyway:

 * **Statelessness.** Every request carries everything the verifier needs:
   login and token; whether the token is bound is part of the provisioned
   configuration, not of the request. Verification requires only the
   verifier's clock and the provisioned login → configuration mapping
   (section 3) — no per-client session state. Two deliberate exceptions:
   the OPTIONAL single-use enforcement of section 5.3 (anti-replay) is
   server state bounded to one validity slot per accepted token, and a
   bound token binds to the **TLS session** it was derived for (section
   6.2) — transport state, by design, never application session state.

 * **The `realm` parameter** keeps exactly its [RFC 9110] section 11.5
   protection-space semantics; this document does not reinterpret it. The
   login → configuration mapping is scoped per protection space, and a
   client MAY send credentials preemptively for further requests within a
   protection space it has already authenticated against.

 * **token68 / auth-param.** Both directions are conformant: the challenge
   uses auth-params (`realm`), and the credentials use the auth-param
   syntax exactly as section 16.4.2 recommends for new schemes — an IANA
   registration would need no syntactic migration. The scheme name `TOTP`
   is nevertheless **not** registered in the IANA HTTP Authentication
   Scheme Registry yet; until it is, this stays a private-use scheme
   between consenting implementations.

 * **Unknown parameters.** In *credentials*: recipients MUST ignore
   parameters they do not recognize — the standard auth-param extension
   point, and the route future extensions of this scheme will take.
   Ambiguity still fails closed: duplicate parameters and missing
   mandatory parameters are rejected. (The `TOTP` request header of
   section 6 has no parameters; its extension point is the type digit.)
   In *challenges*: clients MUST ignore unknown auth-params, as
   [RFC 9110] already requires.

 * **Origin-server and proxy authentication.** The scheme is designed for
   origin-server authentication (`401` / `WWW-Authenticate` /
   `Authorization`). It MAY be used for proxy authentication (`407` /
   `Proxy-Authenticate` / `Proxy-Authorization`) for logins configured for
   raw tokens, where the proxy holds the login's configuration.
   Channel binding is only meaningful when the verifier is the TLS
   endpoint of the connection carrying the request — with classic CONNECT
   tunneling a proxy is not, so bound tokens MUST NOT be used for proxy
   authentication there.

 * **Caching.** For the Basic binding and the `Authorization: TOTP` scheme
   the credentials travel in the `Authorization` header field, which HTTP
   caches already treat specially ([RFC 9111] section 3.5: shared caches do
   not store such responses unless response directives explicitly allow
   it). The `TOTP` request header is invisible to generic caches — the
   normative rule of section 6.4 exists for exactly that reason.


## 10. Security considerations

 * **TLS is REQUIRED** for the Basic binding, and for raw tokens (a login
   configured without channel binding / type `0`) in the native bindings:
   a raw token is
   replayable within its acceptance window by anyone who observes it.
   (This is still a categorical improvement over classic Basic Auth, where
   observation compromises the credential *permanently*.) A bound token is
   self-protecting against replay, but the login and everything else in
   the request still deserve TLS.
 * **The verifier's clock is a security boundary.** Every guarantee in
   this document is time-boxed: a token "dies with its slot" only if the
   verifier's clock actually moves on. An attacker who can shift that
   clock — classic unauthenticated NTP is trivially spoofable on-path —
   can resurrect expired tokens, pre-date captured ones, or push the clock
   forward to deny service. Verifiers (and generators) SHOULD therefore
   obtain time from an **authenticated source**; we strongly RECOMMEND
   Network Time Security ([RFC 8915]) for NTP ([RFC 5905]) deployments.
 * The full guidance of token format spec sections 7 and 8 applies:
   constant-time comparison, single-use enforcement per (login, slot,
   token) where replay matters, rate limiting of failed attempts, and
   randomly generated secrets of at least 128 bits.
 * **Single-use enforcement is not required**, and for a reason: a request
   that was sent and whose answer was lost, by a network error or a
   connection that broke, is sent again with the same token. A verifier
   that takes a token once would refuse it, and leave its sender waiting
   for the next slot. Where that costs more than a replay within the
   acceptance window can, as for somebody standing in front of a charging
   station, a verifier does better without it.
 * Registration status, credentials grammar and caching interplay are
   protocol properties, not vulnerabilities — see section 9.


## 11. Test vectors (normative for the native scheme)

The `Authorization: TOTP` scheme is covered by canonical vectors in the
normative annex:
[`test-vectors/totp-http-auth-vectors.json`](test-vectors/totp-http-auth-vectors.json),
gated as a whole file by the capability **`httpAuthentication`**:

 * `vectors` — credential building: login and token in, the exact
   canonical header value out; harnesses also parse the header back and
   compare (round-trip).
 * `parseVectors` — parse-only leniency cases: scheme and parameter name
   casing, parameter order, the unknown-parameter must-ignore rule — the
   withdrawn `tlscb` of earlier drafts included, whatever its value —
   token-form values, whitespace around the login.
 * `invalidHeaders` — header values parsers MUST reject, including
   duplicates, missing mandatory parameters, logins with U+0085 or U+FEFF,
   values that are not Base64 of UTF-8, and the wire forms of earlier drafts of this document.

Harnesses of implementations without the capability skip the file
**declaratively** (a visible skip, never silence). The token values inside
come from the canonical token vectors (`defaults-mid-slot`,
`tls-binding-sha256`, …).

**Server-side verification** (section 5.3, with sections 6.2 and 8) has
vectors of its own:
[`test-vectors/totp-http-verification-vectors.json`](test-vectors/totp-http-verification-vectors.json),
gated by the capability **`httpVerification`**. The file names one
verifier — a login → configuration mapping and a clock — and each vector
one `Authorization` header (or none) together with the verifier's answer:
`accepted` (naming the authenticated login), `rejected` (`401`) or
`malformed` (`400`, or `401`). They cover the acceptance window (previous,
current and next — never two slots), per-login configurations, unknown
logins, exact token comparison (no prefix, no case folding, no trimming),
a login configured for channel binding on a verifier without exporter
material (no token of it is let in, a withdrawn `tlscb=false` changing
nothing), TLS v1.3 exporter-material verification vectors
(`tlsExporterMaterialHex`, verifying bound logins positively and rejecting
wrong-session or raw tokens), and duplicate parameters, of which neither
value may win. Its clock lies at least 10 seconds before
the end of its slot for every login, so a harness may drive a live
server's clock to it.

The standalone **`TOTP` request header** (`TOTP: <0|1> <token>`, section 6)
has its own canonical vectors in
[`test-vectors/totp-http-header-vectors.json`](test-vectors/totp-http-header-vectors.json),
gated as a whole file by the capability **`httpTotpHeader`**:

 * `vectors` — canonical header formatting (`<0|1> <token>`) and round-trip parsing.
 * `parseVectors` — surrounding HTTP OWS (`SP` / `HTAB`) leniency.
 * `invalidHeaders` — header values parsers MUST reject (wrong type digits,
   missing/tab/double separator, non-VCHAR/non-ASCII/control characters,
   non-OWS whitespace such as LF, NBSP, U+0085, or U+FEFF, and RFC 9110
   comma-joined duplicate header values).
 * `invalidInputs` — invalid `(type, value)` pairs senders MUST refuse to
   format (empty, whitespace, non-ASCII, control characters).

The Basic binding (section 4) gets no vectors of its own: its encoding is
[RFC 7617]'s, not ours, and the tokens are the token format's (Hermod's
WebSocket and plain HTTP servers verify it; see Appendix A).


## 12. References

 * [Token format specification](totp-token-format.md) — the tokens carried here
 * [RFC 2119] / [RFC 8174] — Key words for use in RFCs
 * [RFC 3629] — UTF-8, a transformation format of ISO 10646
 * [RFC 4648] — The Base16, Base32, and Base64 Data Encodings
 * [RFC 5905] — Network Time Protocol Version 4
 * [RFC 6455] — The WebSocket Protocol
 * [RFC 7617] — The 'Basic' HTTP Authentication Scheme
 * [RFC 8441] — Bootstrapping WebSockets with HTTP/2
 * [RFC 8446] — The Transport Layer Security (TLS) Protocol Version 1.3
 * [RFC 8915] — Network Time Security for the Network Time Protocol
 * [RFC 9110] — HTTP Semantics
 * [RFC 9111] — HTTP Caching
 * [RFC 9220] — Bootstrapping WebSockets with HTTP/3

[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 3629]: https://www.rfc-editor.org/rfc/rfc3629
[RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648
[RFC 5905]: https://www.rfc-editor.org/rfc/rfc5905
[RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455
[RFC 7617]: https://www.rfc-editor.org/rfc/rfc7617
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 8441]: https://www.rfc-editor.org/rfc/rfc8441
[RFC 8446]: https://www.rfc-editor.org/rfc/rfc8446
[RFC 8915]: https://www.rfc-editor.org/rfc/rfc8915
[RFC 9110]: https://www.rfc-editor.org/rfc/rfc9110
[RFC 9111]: https://www.rfc-editor.org/rfc/rfc9111
[RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220


## Appendix A — Implementation status (informative)

| Piece | Hermod | TOTP.ts | TOTP.rs | TOTP.py | TOTP.go |
|-------|--------|---------|---------|---------|---------|
| Token derivation | yes | yes | yes | yes | yes |
| TOTP over Basic Authentication (section 4) — existing RFC 7617 machinery; only the server-side password check changes | wire: yes. Verification: yes, in both the WebSocket server (`BasicCredentialsAreKnown`) and the plain HTTP server (`HTTPExtAPI.TryGetAnyHTTPUser` / `CheckHTTPBasicAuth`): the password of a Basic login is its static password, or the previous, the current or the next one-time password of its TOTP configuration - a raw one, so a login whose configuration asks for the binding (`TLSChannelBinding`) is not let in this way. A login may have both during a transition. TOTP-verified Basic logins are never cached in `RememberBasicAuth` | wire: needs no helper (`generateTOTPs()` as the password), verification: the password is a raw token for `verifyTOTP()` | as TOTP.ts | as TOTP.ts (`generate_totps()` / `verify_totp()`) | as TOTP.ts (`GenerateTOTPs()` / `VerifyTOTP()`) |
| `Authorization: TOTP` — build & parse as auth-params: `login`, `totp`; unknown parameters, the withdrawn `tlscb` among them, ignored (Hermod: `HTTPTOTPAuthentication`; TOTP.ts: `formatTOTPAuthorization` / `parseTOTPAuthorization`; vector-driven tests in all implementations) | yes; sent by the WebSocket client under its `TOTPLogin`, with a token of the moment for every attempt, a reconnect included — raw over every version of HTTP, bound, where its `TOTPConfig` asks for it (`TLSChannelBinding`), by a client told to open its WebSocket over HTTP/3 and nothing else | yes | yes (`format_totp_authorization` / `parse_totp_authorization`) | yes (`format_totp_authorization` / `parse_totp_authorization`) | yes (`FormatAuthorization` / `ParseAuthorization`) |
| `TOTP` request header — build & parse (`TOTPHTTPHeader`), auto-attached by the HTTP client from its `TOTPConfig` | wire: yes — raw, and bound (type `1`) by a WebSocket client without a login that opens its WebSocket over HTTP/3. Verification (section 6.3): yes, in the WebSocket server (`TOTPLoginOfAConnection`), the plain HTTP/1.1 server (`HTTPExtAPI.CheckHTTPTOTPHeader` / `HTTPAuthPipeline` via `TOTPUserOfARequest`), and the transport-independent `HTTPAuthenticator` (`TOTPHeaderAuthenticator`) — all unset/fail-closed by default, and never falling back from a present `Authorization` header. For standard HTTP responses (other than `101 Switching Protocols`), `HTTPServer` and `HTTPAuthentication.RequireAuthentication` enforce `Cache-Control: private` or `no-store` (section 6.4) via `HTTPAuthenticator.EnsurePrivateCacheControl` | wire: yes (`formatTOTPHeader` / `parseTOTPHeader`) | wire: yes (`format_totp_header` / `parse_totp_header`) | wire: yes (`format_totp_header` / `parse_totp_header`) | wire: yes (`FormatHeader` / `ParseHeader`) |
| TLS exporter material (channel binding derivation) | derivation: yes; on a connection: over HTTP/3 only. `SslStream`, the TLS of the clients and servers over HTTP/1.1 and HTTP/2, exposes no exporter; Hermod's own QUIC, their TLS over HTTP/3, does, and both sides of a WebSocket opened over HTTP/3 take it from there. A client whose `TOTPConfig` asks for binding and that is not told HTTP/3 and nothing else — one left the choice of the version included, since it may come to an `SslStream` — sends nothing and says why, rather than a token weaker than configured | yes (`tlsExporterMaterialOf`, TLS v1.3 only) | yes, for rustls connections (`tls_exporter_material_of`, TLS v1.3 only) | yes, structural `TlsExporter` protocol matching pyOpenSSL (`tls_exporter_material_of`, TLS v1.3 only) | yes, standard `crypto/tls` (`TLSExporterMaterialOf`, TLS v1.3 only) |
| Server-side verification of `Authorization: TOTP` (section 5.3) against the login → config mapping — the verification vectors (`httpVerification`) | yes, in the WebSocket server (`AWebSocketEndpoint.AuthenticateAsync` against `ClientTOTPConfig`, `TOTPIsTheOneOf`), the plain HTTP/1.1 server (`HTTPExtAPI.CheckHTTPTOTPAuth` / `HTTPAuthPipeline` against `UserTOTPConfigs`), and the RFC 9110 `TOTPAuthenticationScheme` (`HTTPAuthenticator` / HTTP/2 `RequireAuthentication`). For WebSockets over HTTP/1.1, HTTP/2 ([RFC 8441]) and HTTP/3 ([RFC 9220]) alike, the login's `TOTPConfig` says raw or bound (`TLSChannelBinding`): raw tokens over all three; bound tokens over HTTP/3, verified with the exporter material of the QUIC connection the request arrived on. Over HTTP/1.1 and HTTP/2 (where `SslStream` exports no material) a login configured for binding is not let in, as section 6.2 requires of a verifier without exporter material. A login whose configuration asks for binding takes no raw token, in no binding; in the `TOTP` request header, one that does not takes a bound token (type `1`) all the same where it can verify it | token: yes (`verifyTOTP`, which with `tlsChannelBinding` accepts nothing without exporter material); the login lookup and the answer are the server's (a worked example in its README) | as TOTP.ts (`verify_totp`, with `tls_channel_binding`) | as TOTP.ts (`verify_totp`, with `tls_channel_binding`) | as TOTP.ts (`VerifyTOTP` / `VerifyTOTPAt`, with `TLSChannelBinding`) |
| The challenge `WWW-Authenticate: TOTP` (section 5.3, SHOULD) | yes, in both the WebSocket server (its `401` names `TOTP` where it has one-time passwords and `Basic` where it has passwords or takes a raw one-time password as one, both in one field value where it has both, `realm` included) and `TOTPAuthenticationScheme` / `HTTPAuthenticator` (`WWW-Authenticate: TOTP realm="..."`). A client of the reference implementation does not act on the challenge: it sends its credentials preemptively | — | — | — | — |
| Single-use enforcement (section 5.3, OPTIONAL) | no, on purpose: a request lost on its way would leave its sender waiting for the next slot (section 10) | — | — | — | — |
| Rate limiting of failed attempts (section 5.3) | Basic Auth in `HTTPExtAPI` shares the login IP/account rate limiter; WebSocket and `HTTPAuthenticator` leave rate limiting to the operator of the server, with whatever else limits its requests | — | — | — | — |

What the reference implementation lacks is a state of that implementation,
and no condition this document waits for:

 * **Bound tokens over HTTP/1.1 and HTTP/2** are neither sent nor verified,
   since the `SslStream` of .NET hands out no exporter material. This is a
   limit of that library and not of the binding: section 6.2 holds for
   every TLS v1.3 connection, and TOTP.ts, TOTP.rs, TOTP.py and TOTP.go derive the
   material for any of them.

The Hermod column is as of Hermod `2c8a5d72` (2026-11-19), which took the
binding out of the `Authorization: TOTP` header and into the login's
configuration. That a WebSocket
opened over HTTP/2 or HTTP/3 is authenticated as one opened over HTTP/1.1,
and that a bound token is sent and verified over HTTP/3, is held by tests of
the stack built on it as well (WWCP_Core `bb22ff9a`, WWCP_OCPP `9afd4153`,
ChargingStation `8a41c97`): a station is let in with its login and token,
and refused with another secret, another login or an unknown one, over each
of the three; over HTTP/3 it is let in with a token bound to its connection,
by a CSMS that asks for the binding and by one that does not; and a CSMS
that asks for the binding takes no raw token over any of them. For the
`TOTP` request header, the login a connection is known as is there the
networking node its path names (WWCP_Core `b7a1bb61`), and its `401` carries
the challenge as well (WWCP_Core `5574d041`). A networking node is let in
with a one-time password as its Basic password too, and is who its path and
its login say (WWCP_Core `036e2696`).
