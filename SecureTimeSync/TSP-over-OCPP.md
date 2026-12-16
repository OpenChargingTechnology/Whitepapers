# Time-Stamp Protocol over OCPP

**Version 0.1, Concept paper, draft for discussion**, 2026-12-16
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · intended reference implementations: [Vanaheimr/Urdr](https://github.com/Vanaheimr/Urdr) (RFC 3161 client and Time Stamp Authority), [OpenChargingCloud/NTSServer](https://github.com/OpenChargingCloud/NTSServer) (co-located TSA on a disciplined clock), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (the message), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (configuration, relay, rights), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation), [OpenChargingCloud/LocalController](https://github.com/OpenChargingCloud/LocalController), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS)

Authenticated time synchronization ([Secure Time Synchronization for OCPP](README.md)) tells a
charging station what time it is. Even with signed NTS responses (its section 2.3), it proves only
what time the time server reported at some instant. It does **not** bind a specific artifact of the
charging station - a signed start meter reading, a dynamic tariff commitment, a stop reading, or a
metrological log checkpoint - to that instant so that an independent third party can later verify
that the record was not backdated.

The **Time-Stamp Protocol (TSP)** of [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161)
solves exactly that problem: a client sends the cryptographic hash (`MessageImprint`) of its data
to a Time Stamp Authority (TSA), which returns a CMS-signed `TimeStampToken` binding that hash to
a trusted UTC time (`genTime`). Yet charging stations rarely have a direct way to talk to a TSA:

- **One way out.** Behind a private APN, a car park firewall, or a Local Controller, the OCPP
  connection is often the only outbound channel a station has - the same constraint that motivated
  [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md).
- **Accounts and billing at qualified TSAs.** An eIDAS Qualified Time Stamp Authority (QTSP)
  typically requires an operator contract, client certificates or API credentials, IP allowlists,
  and per-token billing. A Charge Point Operator (CPO) holds one contract with its QTSP; ten
  thousand charging stations cannot each carry individual QTSP credentials and open HTTPS paths to
  the public Internet.
- **Internal vs. qualified stamping.** A CPO or Local Controller may operate its own internal TSA
  (such as [Vanaheimr/Urdr](https://github.com/Vanaheimr/Urdr) co-located with an
  [NTSServer](https://github.com/OpenChargingCloud/NTSServer) disciplined by a legal NTS quorum)
  for frequent log checkpoints and intermediate readings, while reserving a paid external QTSP for
  legally binding transaction boundaries.

This concept paper specifies how a charging station obtains RFC 3161 time stamps **over its OCPP
connection** - without trusting the Local Controller or the CSMS to forge or inspect the stamped
data:

- **One message, `RequestTimeStamp`**, from the node that dialled to the node it dialled: a station
  asks its Local Controller or CSMS, a Local Controller asks its CSMS. It carries unchanged DER-encoded
  RFC 3161 `TimeStampReq` and `TimeStampResp` messages, several per OCPP round trip.
- **End-to-end cryptographic verification.** The station computes the hash, picks a random `nonce`,
  builds the `TimeStampReq`, and verifies the returned `TimeStampToken` against its own configured
  TSA trust anchors and its own NTS-disciplined clock. Neither the Local Controller nor the CSMS
  sees the underlying plaintext data, and neither can forge or backdate a token from an external
  TSA.
- **Named authorities and policy confinement.** Requests select a logical TSA profile (such as
  `default`, `qualified`, or `internal`), which the OCPP server maps to a local Urdr TSA, an
  external RFC 3161 endpoint, or an upstream OCPP relay - under per-identity permissions, algorithm
  filters, and rate/token quotas.
- **Concrete payload guidance.** What a charging station actually hashes at transaction start,
  tariff transitions, transaction stop, and metrological log checkpoints - and how chaining tokens
  proves both "existed before" and "not before".

*Status*: concept paper for discussion. Steps 1 (`Vanaheimr/Urdr`) and 2 (`OpenChargingCloud/NTSServer` /
`NTSServerCLI` co-located RFC 3161 TSA endpoint) of chapter 11 are built; the OCPP message
`RequestTimeStamp` and relay in `WWCP_OCPP` and `WWCP_Node` are not implemented yet.


## Contents

1. [Motivation](#1-motivation)
2. [What a time stamp proves - and what the station hashes](#2-what-a-time-stamp-proves---and-what-the-station-hashes)
3. [Design](#3-design)
4. [The message `RequestTimeStamp`](#4-the-message-requesttimestamp)
5. [Identity, trust, and verification](#5-identity-trust-and-verification)
6. [The relay and co-located TSA on the OCPP server](#6-the-relay-and-co-located-tsa-on-the-ocpp-server)
7. [Sharing the OCPP connection](#7-sharing-the-ocpp-connection)
8. [Configuration and the OCPP Device Model](#8-configuration-and-the-ocpp-device-model)
9. [Security considerations](#9-security-considerations)
10. [Alternatives](#10-alternatives)
11. [Implementation outline](#11-implementation-outline)
12. [Questions for discussion](#12-questions-for-discussion)
13. [Relation to other white papers](#13-relation-to-other-white-papers)


## 1. Motivation

### 1.1 Why NTS alone is not enough

[Secure Time Synchronization for OCPP](README.md) and
[Critical Legal Time Services](CriticalLegalTimeServices.md) establish how a charging station keeps
a trustworthy clock and proves that it checked its clock against legal time sources. That solves
**clock discipline** and **clock auditability**, not **artifact time-stamping**:

| Property | NTS (RFC 8915) | NTS Signed Response | RFC 3161 Time-Stamp Token |
|---|---|---|---|
| Disciplines the local clock | yes (ms precision) | yes (via first response) | no (coarse latency, ~100 ms–1 s) |
| Third-party verifiable proof of time | no (symmetric AEAD) | yes (proves server said T) | yes (CMS signature + cert chain) |
| Binds a specific meter reading / log to T | no | no | **yes** (via `MessageImprint`) |
| Prevents backdating of a signed record | only indirectly | only indirectly | **yes** (proves existence <= `genTime`) |
| Independent of the CPO's own keys | when querying PTB etc. | when querying PTB etc. | **yes** (with external / eIDAS QTSP) |
| Recognized under eIDAS / legal metrology | national time source | extension (non-standard) | **yes** (qualified electronic time stamp, eIDAS Art. 42) |

Consider dynamic tariffs or a billing dispute. Even if a meter signs its energy reading and local
clock, a skeptic (driver, EMSP, metrology authority, or court) can still ask: *did the station
really generate that start reading before the tariff jumped at 17:00, or was the record created
later with a manipulated clock?* An RFC 3161 `TimeStampToken` from an independent TSA over the
signed start reading answers that question cryptographically: the exact bytes of that reading
existed **no later than** `genTime`.

### 1.2 Why relay through OCPP

| Network / Deployment | Direct HTTPS to external TSA | TSP over SSH | TSP over OCPP |
|---|---|---|---|
| Private APN of the CPO (only CSMS reachable) | no | only if TSA speaks SSH inside APN | **yes**, through the CSMS |
| Behind a Local Controller (`wss://`) | only with outbound NAT + firewall hole | only if LC has SSH TSA subsystem | **yes**, through the LC (local Urdr or relayed to CSMS) |
| Behind a Local Controller (`ssh://`) | as above | yes, as a channel on the shared SSH connection | yes, though TSP over SSH avoids HOL blocking (section 7.2) |
| Paid eIDAS QTSP (single CPO account/mTLS) | impractical (credentials on every station) | impractical | **yes** (CSMS holds QTSP credentials and enforces per-station quotas) |
| Public Internet, free public TSA | yes | if supported | yes, but optional |

Relaying RFC 3161 over OCPP gives the operator central credential management, firewall simplicity,
cost control, and local fallback - **without** giving the relay the ability to forge timestamps or
read the hashed payloads.

### 1.3 Non-goals

- **No change to RFC 3161.** Every request is a DER-encoded `TimeStampReq` and every token-bearing
  reply is a DER-encoded `TimeStampResp` (RFC 3161 §2.4.1 and §2.4.2). Any standard verifier
  (`openssl ts -verify`, transparency software, eIDAS validators, Urdr) can verify the resulting
  token without knowing OCPP existed.
- **Not a clock synchronization protocol.** A charging station SHALL NOT discipline its system clock
  from RFC 3161 `genTime` values. Clock synchronization remains the job of NTS / NTP-over-TLS.
- **No CSMS-to-station direction.** `RequestTimeStamp` goes strictly upwards, from the node that
  dialled to the node it dialled.
- **No server-side hashing of plaintext.** The OCPP server never receives the business object to
  hash it on the station's behalf. The station hashes locally and sends only the `TimeStampReq`.


## 2. What a time stamp proves - and what the station hashes

### 2.1 What RFC 3161 proves (and what it does not)

An RFC 3161 `TimeStampToken` over `H(D)` proves one cryptographic fact:

> **Existed-Before (Not-After):** The data `D` existed **no later than** `genTime` (± `accuracy`).

It does **not**, by itself, prove **Not-Before**: someone could have created `D` an hour earlier
and waited until `genTime` to timestamp it. In EV charging, two techniques close that gap:

1. **Token chaining across a transaction.** When the stop (or intermediate tariff-boundary) record
   embeds the cryptographic hash of the start `TimeStampToken` (`H(TST_start)`), and is then itself
   timestamped at `T_stop`, any verifier can conclude:
   - the start record existed **no later than** `T_start`,
   - the stop record was created **no earlier than** `T_start` (because `TST_start` contains the
     TSA's unpredictable serial number, signature, and `genTime`, so it could not be predicted
     before `T_start`), and
   - the stop record existed **no later than** `T_stop`.
   The transaction is cryptographically bracketed in `[T_start, T_stop]`.
2. **Pre-start freshness anchor (optional).** If a start record also needs a "not before" bound
   (for instance, proving a start reading was not pre-computed hours earlier), the station includes
   a recent unpredictable value in the hashed start context - such as the hash of its latest
   signed NTS response, a recent CSMS `Authorize` / `RequestStartTransaction` signature or nonce,
   or the previous metrological log checkpoint's `TimeStampToken`.

### 2.2 What the charging station sends to the TSA

Under RFC 3161, the charging station **never sends plaintext transaction or personal data** to the
TSA (nor to the CSMS inside `RequestTimeStamp`). It sends only a `TimeStampReq` containing:

- `version`: `1`
- `messageImprint`: `(hashAlgorithm, hashedMessage)` - a 32-, 48-, or 64-byte digest (SHA-256,
  SHA-384, or SHA-512)
- `reqPolicy`: optional OID identifying the TSA policy requested
- `nonce`: a fresh cryptographic random integer (at least 64 bits, recommended 128 bits) to bind
  the response to this exact request and prevent replay
- `certReq`: `true` (recommended, so the returned `TimeStampToken` is self-contained for offline
  verification)

### 2.3 Recommended artifacts to hash at a charging station

What goes *into* `H(D)` determines what the timestamp actually proves. Simply hashing a bare
timestamp or a transaction ID proves very little. The hash SHOULD cover the complete,
already-signed (or canonically serialized) evidential artifact:

| Event | What to hash (`D`) | What the resulting `TimeStampToken` proves |
|---|---|---|
| **Transaction start** | The complete meter-signed start reading (e.g. OCMF signed payload, [Metrological CBOR](../MetrologicalCBOR/README.md) Tag 44252 start record, or `SignedMeterValue` + canonical transaction context binding `evseId`, `transactionId`, pseudonymized `idToken` / [Charging Ticket](../ChargingTickets/README.md) hash, and the active **tariff commitment hash**, e.g. a `WWCP_POI` price publication digest). | That this exact meter reading, session binding, and agreed dynamic tariff existed no later than `T_start`. Prevents retroactive shifting of energy into another tariff window. |
| **Tariff change / intermediate reading** | The meter-signed intermediate reading **plus** `H(TST_prev)` (hash of the start or previous intermediate `TimeStampToken`). | Proves both the energy split at the tariff boundary and strict chronological ordering after `T_start`. |
| **Transaction stop** | The meter-signed stop reading (or the complete Charge Transparency Record, including vehicle confirmation per [Chargy in the Vehicle](../ChargyInTheVehicle/README.md) when available) **plus** `H(TST_prev)`. | Brackets the entire energy transfer in `[T_start, T_stop]` and prevents post-hoc tampering or backdating of the final billable record. |
| **Metrological log checkpoint** | The head hash of the station's hash-chained secure metrological log (covering NTS rounds, clock offsets, `legal` group config changes, and certificate changes), periodically (e.g. hourly or daily) or immediately after a security-critical event. | Proves the entire log history up to that entry existed no later than `genTime`, preventing silent log rewriting after an incident. |
| **Firmware / key lifecycle event** | Canonical event record (firmware manifest digest, key enrollment CSR hash, or configuration change record). | Auditable non-repudiation timeline for EU CRA / NIS2 incident forensics. |

### 2.4 Canonicalization, domain separation, and privacy

- **Already-serialized signed records** (OCMF UTF-8 JSON + signature envelope, deterministic mCBOR
  byte string, COSE_Sign1) are hashed directly over their exact wire/storage bytes, so any third
  party verifying the stored record reproduces the exact same `MessageImprint` without custom
  reconstruction rules.
- **Composite context objects** (when binding a meter reading together with a tariff digest and
  `H(TST_prev)` outside an existing container) MUST use deterministic encoding - preferably
  deterministic CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) §4.2 / mCBOR) or RFC 8785
  JCS - and start with an explicit domain-separation label (e.g. `"ocpp.tsp.tx-start.v1"`) so that
  a digest from one context can never be replayed as a valid digest in another.
- **Preimage privacy.** Although a TSA only sees `H(D)`, hashing a low-entropy payload (such as a
  bare RFID UID) would allow dictionary guessing. Because transaction records naturally carry a
  high-entropy `transactionId`, meter signature, or explicit 128-bit salt, `H(D)` reveals no
  personally identifiable information (GDPR).
- **Storage.** The station stores the DER-encoded `TimeStampToken` (or full `TimeStampResp`)
  alongside the signed meter reading / CTR / metrological log entry, and MAY forward it to the CSMS
  inside `TransactionEvent.meterValue` (`signedMeterValue` / CTR extension) or as part of the
  transparency record handed to the driver / EMSP.


## 3. Design

### 3.1 Layers

```
+-------------------------------------------------------+
| RFC 3161 TimeStampReq / TimeStampResp (ASN.1 DER)     |
+-------------------------------------------------------+
| RequestTimeStamp request / response                   |  this paper
+-------------------------------------------------------+
| OCPP-J or OCPP-CBOR: CALL / CALLRESULT                |
+-------------------------------------------------------+
| WebSocket over TLS (HTTP/1.1, /2, /3)                 |
| or the subsystem ocpp@ of OCPP over SSH               |
+-------------------------------------------------------+
```

### 3.2 Decisions and rejected alternatives

| Alternative | Decision | Why |
|---|---|---|
| **Unchanged RFC 3161 DER wire format** inside the message | **chosen** | Full compatibility with `Urdr`, OpenSSL, eIDAS QTSPs, and third-party transparency software. CMS signatures, `signingCertificateV2`, extensions, and certificate chains pass through untouched, and the relay cannot alter the token without breaking the signature. |
| JSON representation of hash + policy (server builds `TimeStampReq`) | rejected | Breaks end-to-end nonce control if the relay picks or strips the nonce, forces the relay to understand every RFC 3161 extension, and invites implementations to pass plaintext data instead of digests. |
| **A list of requests per OCPP CALL** (`requests[1..16]`) | **chosen** | OCPP-J permits only one outstanding CALL per sender and connection. Multi-EVSE stations or a station stamping both a transaction reading and a log checkpoint finish in a single round trip. |
| One request per OCPP CALL | rejected | Serializes concurrent EVSE transaction starts behind one another on a busy hub charger. |
| **Native OCPP action `RequestTimeStamp` across all OCPP versions (1.6, 2.0.1, 2.1)** | **chosen** | One wire format across every OCPP version, matching [SyncNetworkTime](SyncNetworkTime.md) and [EnrollCertificate](../CertificateEnrollment/README.md): granted, rate-limited, and audited directly by action name in RBAC profiles without `DataTransfer` wrapping or version-specific double-encoding. |
| `DataTransfer` / `BinaryDataTransfer` | rejected | Vendor escape hatches that obscure the action name, double-encode JSON strings in OCPP 1.6, and bypass clean per-action RBAC and auditing. |
| **Logical `authority` names** (e.g. `default`, `qualified`, `internal`) instead of raw TSA URLs | **chosen** | Prevents SSRF (a compromised station cannot turn the CSMS into an arbitrary HTTP POST proxy), decouples stations from QTSP vendor switches, and separates free internal stamping from billed external QTSPs. |
| Station supplies arbitrary `tsaUrl` | rejected | Classic SSRF vector against the CSMS internal network and leaks backend topology into station configs. |
| `TransactionEvent` piggybacking (CSMS auto-stamps every meter reading) | complementary, not a replacement | Useful if a CSMS wants its own backend receipt, but does not allow the station to choose what to hash, include its own nonce, stamp metrological log heads, or receive and verify the token before completing the local transparency record. |


## 4. The message `RequestTimeStamp`

### 4.1 Direction and version binding

**From the node that dialled to the node it dialled**: a charging station to its Local Controller
or CSMS; a Local Controller to its CSMS. A node receiving `RequestTimeStamp` over a connection it
dialled itself SHALL answer with the CALLERROR `SecurityError`.

`RequestTimeStamp` is a **native OCPP action in all supported OCPP versions** — OCPP 1.6, OCPP
2.0.1, and OCPP 2.1 (JSON and CBOR) — using the same action name and payload structure, just like
`SyncNetworkTime` ([Synchronization and Time Server Tests on Demand](SyncNetworkTime.md)) and
`EnrollCertificate` ([Certificate Enrollment over OCPP](../CertificateEnrollment/README.md)). It
does **not** wrap payloads inside `DataTransfer`.

A node that does not know the action answers with the standard CALLERROR `NotImplemented`. In OCPP
1.6, `statusInfo` is carried on `TimeStampReplyItemType` in the same shape as in OCPP 2.x so that
failure reasons stay structured.

### 4.2 Request

*RequestTimeStampRequest*

| Field | Type | Card. | Description |
|---|---|---|---|
| `requests` | `TimeStampQueryItemType[1..16]` | 1..1 | One or more RFC 3161 time-stamp queries to relay or answer. |
| `timeout` | integer, `1..30` | 0..1 | Maximum seconds the sender waits for the response. Default: `10`. The receiver answers within this time with whatever items completed (section 4.4). |
| `via` | `identifierString[0..48][0..4]` | 0..1 | Identities of forwarding nodes (Local Controllers / gateways), first hop first (section 6.3). Absent when the sender asks for itself. |
| `customData` | `CustomDataType` | 0..1 | As in every OCPP 2.x message. |

*TimeStampQueryItemType*

| Field | Type | Card. | Description |
|---|---|---|---|
| `query` | base64 string (OCPP-J) / byte string (OCPP-CBOR) | 1..1 | Complete DER-encoded RFC 3161 `TimeStampReq`. Maximum decoded size: **4096 octets** (typically 70–150 octets). |
| `authority` | `string[50]` | 0..1 | Logical name of the target TSA profile configured on the receiver (e.g. `"default"`, `"qualified"`, `"internal"`). If omitted, the receiver's default authority for this login applies. |
| `customData` | `CustomDataType` | 0..1 | Optional custom data. |

Sender rules:
- Each `query` SHALL be a valid DER-encoded RFC 3161 `TimeStampReq` (`version = 1`).
- The sender SHOULD include a fresh cryptographic `nonce` (at least 64 bits, recommended 128 bits)
  and SHOULD set `certReq = true` unless it explicitly caches and pins the TSA's certificate chain.
- The sender SHALL use a collision-resistant hash algorithm (SHA-256, SHA-384, or SHA-512). Weak
  algorithms (MD5, SHA-1) MUST NOT be used.

### 4.3 Response

*RequestTimeStampResponse*

| Field | Type | Card. | Description |
|---|---|---|---|
| `responses` | `TimeStampReplyItemType[1..16]` | 1..1 | One reply for each item in `requests`, in the exact same order. |
| `customData` | `CustomDataType` | 0..1 | As in every OCPP 2.x message. |

*TimeStampReplyItemType*

| Field | Type | Card. | Description |
|---|---|---|---|
| `status` | `TimeStampRelayStatusEnumType` | 1..1 | Outcome of relaying or processing this item (see table below). |
| `reply` | base64 string (OCPP-J) / byte string (OCPP-CBOR) | 0..1 | Complete DER-encoded RFC 3161 `TimeStampResp`. Present whenever `status` is `Accepted` (and MAY be present on `Rejected` when the TSA itself returned an RFC 3161 `TimeStampResp` with `PKIStatus = rejection`). Maximum decoded size: **32768 octets**. |
| `authority` | `string[50]` | 0..1 | Logical name of the TSA authority profile that served the item (useful when the request omitted `authority` or asked for `"default"`). |
| `statusInfo` | `StatusInfoType` | 0..1 | Additional diagnostic details on failure (`reasonCode`, `additionalInfo`). |
| `customData` | `CustomDataType` | 0..1 | Optional custom data. |

*TimeStampRelayStatusEnumType*

| Value | Meaning |
|---|---|
| `Accepted` | The TSA answered with an RFC 3161 `TimeStampResp` carrying `PKIStatus = granted` or `grantedWithMods`; `reply` contains the raw DER response. |
| `Rejected` | The TSA itself rejected the `TimeStampReq` (e.g. `badAlg`, `unacceptedPolicy`, `unacceptedExtension`, `timeNotAvailable`); `reply` carries the TSA's raw `TimeStampResp` when available. |
| `UnknownAuthority` | The requested `authority` name does not exist on the receiver. |
| `PolicyDenied` | The sender's rights profile forbids this `authority`, hash algorithm, `reqPolicy`, or extension. |
| `QuotaExceeded` | The sender exceeded its per-identity rate limit or token quota for this `authority`. |
| `MalformedRequest` | The `query` is not valid DER, exceeds the size limit, or is not a valid `TimeStampReq`. |
| `UpstreamError` | The upstream TSA (or next OCPP hop) failed at the transport or HTTP level (connection refused, TLS failure, HTTP 5xx, invalid `Content-Type`). |
| `TimedOut` | No answer arrived within the remaining `timeout`. |
| `Unavailable` | A local TSA (e.g. co-located Urdr on `NTSServer`) refused to issue a token because its own clock is not synchronized or its holdover expired (fail closed). |

A CALLERROR is reserved for message-level errors, never single-item failures: `NotImplemented`,
`FormationViolation` (empty `requests`, > 16 items, invalid base64), `SecurityError` (wrong
direction, relay disabled, or login has no right to `RequestTimeStamp` at all), and `InternalError`.

### 4.4 Timing and partial completion

The sender waits up to `timeout` seconds. If a batch contains items targeting different authorities
(e.g. one `"internal"` and one `"qualified"`), the receiver processes them in parallel and answers
within `timeout` with every reply received in time, marking unfinished items `TimedOut` so that a
slow external QTSP does not hold up a local Urdr stamp. A forwarding Local Controller subtracts at
least 1 second from `timeout` before forwarding upwards.

### 4.5 Example

A charging station starts a transaction and requests a qualified timestamp over the SHA-256 digest
of its signed start meter reading (identical in OCPP-J 1.6, 2.0.1, and 2.1):

```json
[2, "8f41c002", "RequestTimeStamp", {
  "requests": [
    {
      "authority": "qualified",
      "query": "ME4CAQEwMTANBglghkgBZQMEAgEFAAQg7f4...BASE64_DER_TIMESTAMPREQ...AgkA...AQH/"
    }
  ],
  "timeout": 10
}]
```

The CSMS validates the station's rights and quota for `"qualified"`, forwards the raw DER bytes to
its configured eIDAS QTSP via `POST` (`Content-Type: application/timestamp-query`), and returns the
raw DER `TimeStampResp`:

```json
[3, "8f41c002", {
  "responses": [
    {
      "status": "Accepted",
      "authority": "qualified",
      "reply": "MIIF2zADAgEAMIIF0gYJKoZIhvcNAQcCoIIFwzCCBb8CAQMxDTALBglghkgBZQMEAgE...BASE64_DER_TIMESTAMPRESP..."
    }
  ]
}]
```


## 5. Identity, trust, and verification

### 5.1 Two distinct trust boundaries

Unlike DNS without DNSSEC, RFC 3161 separates **transport trust** from **token trust**:

1. **Transport / relay authentication** comes from the OCPP connection (`wss://` certificate/pins
   or `ssh://` host key). It assures the CSMS *which* station is consuming its TSA quota, and
   protects the request/reply from passive observation or active tampering in transit.
   - Over unauthenticated `ws://` (security profile 1), `EncryptedOnly` excludes the OCPP relay.
   - While an OCPP connection is on **probation** (a key learned on first use and not yet confirmed),
     a station SHALL NOT send `RequestTimeStamp` over it.
2. **Token authenticity is end-to-end.** The station does **not** trust the CSMS or Local
   Controller to vouch for `genTime`. Trust rests solely on the cryptographic signature inside
   `TimeStampToken` and the TSA trust anchors installed on the station.

### 5.2 Mandatory station-side verification

Before a charging station accepts a returned `reply` and attaches it to a transaction or
metrological log, it **MUST** verify the response completely (for example via `Urdr`):

1. **ASN.1 DER decode & status:** `TimeStampResp.status.status` is `granted` (0) or
   `grantedWithMods` (1), and `TimeStampToken` is present.
2. **CMS SignedData structure (RFC 5652 / RFC 3161 §2.4.2):**
   - `encapContentInfo.eContentType` is `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`).
   - Exactly one `SignerInfo` is present.
   - `signingCertificate` or `signingCertificateV2` (RFC 5816) signed attribute is present and
     matches the signer certificate's digest (and `IssuerSerial` if present).
   - Cryptographic signature over `SignedAttributes` verifies against the signer certificate's
     public key, and `messageDigest` matches the hash of `eContent` (`DER(TSTInfo)`).
3. **TSA certificate & chain validation:**
   - The signer certificate chains to a configured trust anchor for this `authority` (a Root CA in
     the station's certificate store, or an explicitly pinned TSA certificate).
   - The signer certificate contains an Extended Key Usage extension marked **critical** containing
     `id-kp-timeStamping` (`1.3.6.1.5.5.7.3.8`) - per RFC 3161 §2.3.
   - `TSTInfo.genTime` falls within the signer certificate's `[NotBefore, NotAfter]` validity
     window.
   - Where revocation status is available (cached CRL or OCSP stapled / fetched), the TSA
     certificate was not revoked at `genTime`.
4. **Request binding:**
   - `TSTInfo.messageImprint` matches the request's `hashAlgorithm` and `hashedMessage`
     byte-for-byte.
   - `TSTInfo.nonce` matches the request's `nonce` (mandatory when the station sent one).
   - If `reqPolicy` was sent, `TSTInfo.policy` matches it (or an accepted policy list for the
     authority).
5. **Clock plausibility check:**
   - Compare `TSTInfo.genTime` against the station's own NTS-synchronized clock. If
     `|genTime - localClock| > MaxClockSkew` (e.g. 30 s, accounting for `Accuracy` and network
     timeout), log a security / metrological warning (or reject the token under strict policy).
     This detects either a severe local clock fault or a relay delaying/substituting an old
     request.

### 5.3 Failure handling: fail-closed vs. deferred stamping

What a station does when `RequestTimeStamp` fails (offline, `TimedOut`, `Unavailable`, verification
error) depends on the regulatory profile configured by the operator:

- **Strict (fail-closed) mode** (e.g. dynamic tariff start where legal proof is mandatory before
  applying a time-dependent rate): the station retries briefly (or tries a fallback authority if
  permitted) and refuses to start the dynamic-tariff session if no valid token is obtained, logging
  the failure in the metrological log.
- **Deferred (store-and-stamp) mode** (e.g. offline resilience or log anchoring): the station
  proceeds using its signed meter reading and local legal clock, queues the digest, and obtains the
  timestamp as soon as connectivity returns. The verifier later sees `genTime` > meter timestamp -
  which still proves the record existed before `genTime` - while the metrological log transparently
  records the offline gap.


## 6. The relay and co-located TSA on the OCPP server

### 6.1 Three backend modes for an authority

A node answering `RequestTimeStamp` (a Local Controller, gateway, or CSMS) configures named
authorities, each backed by one of three sources:

1. **Co-located Urdr TSA (local signing).** The node itself - or an internal `NTSServerCLI` on the
   CPO's / site's network - signs tokens with [Vanaheimr/Urdr](https://github.com/Vanaheimr/Urdr).
   - **Clock discipline & fail-closed:** When hosted on `NTSServerCLI`, `TimeStampAuthority` MUST
     draw `genTime` from `NTSServer`'s disciplined `ServedClock` (`TimeProvider`), never directly
     from an unchecked OS `DateTime.UtcNow`. While `NTSServer` is unsynchronized or past its
     upstream holdover window, the TSA MUST refuse to sign (`Unavailable` / RFC 3161
     `timeNotAvailable`).
   - **Honest `Accuracy`:** `TSTInfo.accuracy` SHOULD reflect the actual uncertainty (upstream root
     delay/dispersion plus holdover drift bound), not a hardcoded constant.
   - **Ordering:** Enabling `ordering = true` guarantees strictly monotonic `genTime` across tokens
     issued by that TSA instance.
2. **External RFC 3161 TSA over HTTP/HTTPS.** The CSMS forwards the raw DER `TimeStampReq` as an
   HTTP `POST` with `Content-Type: application/timestamp-query` using `Urdr.TSAClient` (over
   Hermod's HTTP client with the node's secure DNS client, pinned TLS roots, and the CPO's
   configured HTTP Basic, Bearer, or mTLS client certificate). It verifies HTTP 200 and
   `Content-Type: application/timestamp-reply`, checks response size (<= 32 KB), and returns the
   raw DER bytes untouched.
   - Multiple upstream URLs may be configured per authority for failover (primary QTSP + backup
     QTSP).
3. **Upstream OCPP relay.** A Local Controller without direct Internet access (or without QTSP
   credentials) forwards requests for `"qualified"` to its CSMS via `RequestTimeStamp` on its own
   OCPP connection, while answering `"internal"` locally from its site `NTSServerCLI`/Urdr.

### 6.2 Access control, inspection, and cost protection

`RequestTimeStamp` follows the exact RBAC model of [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md):

- **Off by default.** A node answers `RequestTimeStamp` only when `tsp.ocppRelay.enabled` is `true`
  and the login's OCPP rights profile grants `RequestTimeStamp`. Otherwise it returns
  `SecurityError`.
- **Pre-relay DER validation.** Before forwarding to any external TSA, the relay decodes the
  `TimeStampReq` (with `Urdr.TimeStampRequest.Decode`) and enforces:
  - valid DER syntax and size <= 4096 octets (`MalformedRequest`),
  - allowed `authority` for this login (`PolicyDenied` / `UnknownAuthority`),
  - allowed hash algorithms (e.g. SHA-256, SHA-384, SHA-512 only; reject SHA-1/MD5 -> `PolicyDenied`),
  - allowed `reqPolicy` OIDs (if constrained by the profile),
  - disallowed extensions (unless explicitly whitelisted -> `PolicyDenied`).
- **Quotas and rate limits per identity.** Because qualified TSAs often charge per token, the
  rights profile specifies both short-term rate limits (e.g. requests/minute + burst) and longer-term
  quotas (e.g. tokens/day per station per authority). Exceeding either returns `QuotaExceeded`
  without ever touching the external QTSP.

### 6.3 Forwarding upwards (`via`)

When a Local Controller forwards a request to its CSMS:

- **Under its own identity.** The CSMS applies the Local Controller's rights profile and aggregate
  quota. The originating station's identity travels in `via` for audit logging and incident
  attribution, not for authorization.
- **Loop prevention.** A node finding its own identity in `via`, or seeing `via` already at 4
  entries, refuses to forward (`UpstreamError` / `LoopDetected`).
- **Never back.** A node never forwards over the connection the request arrived on.

### 6.4 What the server logs

The relay logs per station identity (and `via` chain): timestamp, `authority`, `status`, hash
algorithm OID, requested policy OID, latency, and any `PolicyDenied` or `QuotaExceeded` event.
It SHOULD NOT write full base64 DER tokens into general verbose OCPP message logs (whose retention
and visibility differ from audit logs).


## 7. Sharing the OCPP connection

### 7.1 One outstanding CALL in OCPP-J

In OCPP-J over WebSocket (HTTP/1.1), a sender has at most one CALL outstanding at a time:

- **Batching.** A station collects concurrent timestamp needs (e.g. two EVSEs starting together, or
  a meter reading + log checkpoint) into a single `RequestTimeStamp` batch.
- **Short timeouts.** Default 10 seconds, maximum 30 seconds; external QTSPs typically answer in
  100–500 ms.
- **Priority.** A transaction-boundary timestamp is part of the transaction flow; periodic
  background log checkpoints SHOULD wait while transaction-critical OCPP messages are queued.

### 7.2 Transports with independent channels

- **OCPP over SSH (`ssh://`):** Just as [DNS over SSH](../SecureDNS/DNS-over-SSH.md) complements
  DNS over OCPP, a dedicated SSH subsystem **`tsp@open.charging.cloud`** on the shared SSH
  connection can carry length-prefixed RFC 3161 requests/replies (or framed `RequestTimeStamp`
  messages) with independent flow control and zero head-of-line blocking behind OCPP CALLs.
- **EVQI Transport (HTTP/2 or HTTP/3):** `RequestTimeStamp` rides on a non-control stream so it
  never blocks `TransactionEvent` or `StatusNotification`.


## 8. Configuration and the OCPP Device Model

### 8.1 OCPP 2.x Device Model (sketch)

Mirroring `NTPController` / `NTPClientGroupController` / `NTPClientController` and
`DNSClientController` / `DNSServerController`:

| Component | Instance | Purpose |
|---|---|---|
| `TSPController` | none | Global client settings: `Enabled`, `Authorities` (comma-separated ids), `RequiredForTransactions` (`None`, `StartStop`, `AllTariffBoundaries`), `FailurePolicy` (`FailClosed`, `Defer`), `MaxClockSkew` (seconds, default 30), `LogCheckpointInterval` (seconds). |
| `TSAClientController` | authority id (e.g. `qualified`, `internal`) | One configured TSA endpoint/profile: `Enabled`, `Priority`, `Transport` (`HTTPS`, `HTTP`, `SSH`, `OCPP`), `ServerURL` or OCPP `Connection` slot, `RemoteAuthority` (the `authority` name sent in `RequestTimeStamp`), `HashAlgorithm` (`SHA256`, `SHA384`, `SHA512`), `PolicyOID`, `RootCAs`, `CertificatePins`, `Timeout`, `LastStatus`, `LastGenTime`. |

In OCPP 1.6, the same settings map to flat configuration keys under `tsp.*` (e.g. `tsp.enabled`,
`tsp.authorities`, `tsp.qualified.transport`, `tsp.qualified.remoteAuthority`,
`tsp.maxClockSkew`).

### 8.2 Node configuration file (`WWCP_Node`)

Client side (e.g. on `ChargingStationCLI`):

```json
"tsp": {
  "enabled": true,
  "maxClockSkewSeconds": 30,
  "failurePolicy": "defer",
  "authorities": {
    "qualified": {
      "transport": "OCPP",
      "ocpp": { "connection": "csms1", "authority": "qualified", "timeoutSeconds": 10 },
      "hashAlgorithm": "SHA256",
      "policyOid": "0.4.0.2023.1.1",
      "rootGroup": "eidas-qtsp"
    },
    "internal": {
      "transport": "OCPP",
      "ocpp": { "connection": "lc1", "authority": "internal", "timeoutSeconds": 5 },
      "hashAlgorithm": "SHA256",
      "rootGroup": "cpo-tsa"
    }
  }
}
```

Server/relay side (e.g. on `CSMSCLI` or `LocalControllerCLI`):

```json
"tsp": {
  "ocppRelay": {
    "enabled": true,
    "defaultAuthority": "internal",
    "authorities": {
      "internal": {
        "mode": "http",
        "url": "https://nts1.cpo.internal:4464/tsa",
        "rootGroup": "cpo-tsa"
      },
      "qualified": {
        "mode": "http",
        "urls": [
          "https://tsa1.qtsp.example/tsp",
          "https://tsa2.qtsp.example/tsp"
        ],
        "clientIdentity": "cpo-qtsp-mtls",
        "rootGroup": "eidas-qtsp"
      }
    }
  }
}
```

And in the OCPP rights profile of station logins:

```json
"stations": {
  "protocol": "OCPP",
  "inbound": [ "BootNotification", "Heartbeat", "TransactionEvent", "...", "RequestTimeStamp" ],
  "requestTimeStamp": {
    "authorities": [ "internal", "qualified" ],
    "hashAlgorithms": [ "SHA256", "SHA384", "SHA512" ],
    "maxRequestsPerCall": 8,
    "quotas": {
      "internal":  { "perMinute": 30, "burst": 10 },
      "qualified": { "perMinute": 6,  "burst": 4, "perDay": 200 }
    }
  }
}
```


## 9. Security considerations

- **Compromised CSMS or Local Controller.** A malicious relay cannot forge a `TimeStampToken` from
  an external TSA (because it lacks the TSA's private key) and cannot substitute a different
  document or replay an old token (because the station checks `MessageImprint` and `nonce`). It
  can only delay or deny tokens. The station's clock-skew check bounds unnoticed delay, and the
  metrological log records every refusal or timeout.
- **Compromised internal TSA.** When a station uses an operator-run `Urdr` TSA (`"internal"`), the
  CPO holds the signing key. Such tokens protect against *station-side* tampering and provide
  consistent operational ordering, but do **not** provide independence from the CPO in a legal
  dispute between driver and CPO. Legally independent non-repudiation requires an external third-party
  TSA (e.g. eIDAS QTSP) or a public witness log.
- **Cost exhaustion / billing DoS.** Without quotas, a compromised station could send thousands of
  `RequestTimeStamp` calls targeting `"qualified"`, driving up QTSP fees. Strict per-identity
  quotas, small request size caps (4 KB), and pre-relay DER validation contain the blast radius.
- **ASN.1 parser hardening.** Both relay and station parse untrusted DER from the network. Strict
  DER validation (no indefinite lengths, no trailing garbage, bounded nesting, strict size caps) is
  mandatory - an area where Urdr's hand-written strict DER parser is well suited.
- **Hash agility.** MD5 and SHA-1 MUST be rejected by both client and relay. SHA-256 is the
  baseline; SHA-384 and SHA-512 MUST be supported.
- **Long-Term Validation (LTV).** TSA signing certificates expire (typically after 3–10 years),
  while billing and metrological retention periods can span 6–10 years. Storing the full TSA
  certificate chain and revocation evidence (OCSP/CRL) alongside the `TimeStampToken` - or
  periodically re-timestamping archived batches (Evidence Record Syntax,
  [RFC 4998](https://datatracker.ietf.org/doc/html/rfc4998)) - preserves verifiability beyond TSA
  certificate expiry.
- **Co-located TSA clock integrity.** An `Urdr` TSA running on `NTSServerCLI` MUST fail closed if
  its upstream legal NTS quorum is lost beyond holdover. Issuing signed timestamps from an
  unsynchronized clock is worse than issuing no timestamp at all
  ([Critical Legal Time Services](CriticalLegalTimeServices.md), section 1.4).


## 10. Alternatives

| Approach | Works behind APN / LC without new ports | End-to-end verifiable without trusting CSMS | Binds specific meter / log artifact | Central CPO QTSP credentials & quotas | Interoperable with RFC 3161 tools today |
|---|---|---|---|---|---|
| Direct HTTPS RFC 3161 from station | no | yes | yes | no | yes |
| NTS Signed Responses ([STS §2.3](README.md)) | only with NTS-over-OCPP | yes (against time server) | **no** | n/a | no (Norn extension) |
| Backend-only stamping (CSMS stamps `TransactionEvent`) | yes | **no** (station cannot verify or bind pre-commit) | only after arrival at CSMS | yes | yes (at CSMS) |
| TSP over SSH (`tsp@open.charging.cloud`) | on `ssh://` OCPP connections | yes | yes | yes | with SSH wrapper |
| **TSP over OCPP (`RequestTimeStamp`)** (this paper) | **yes** (any OCPP transport) | **yes** | **yes** | **yes** | **yes** (payload is raw RFC 3161 DER) |
| Public Witness / Transparency Log (e.g. Sigsum, C2SP) | via OCPP relay | yes (publicly auditable) | yes | yes | emerging (complementary to RFC 3161) |


## 11. Implementation outline

[Vanaheimr/Urdr](https://github.com/Vanaheimr/Urdr) is already a submodule of `WWCP_Node` and
`NTSServerCLI`, providing hand-written DER ASN.1 encoding/decoding for RFC 3161 `TimeStampReq`,
`TimeStampResp`, `TSTInfo`, CMS `SignedData` (RSA and ECDSA P-256/384/521 with SHA-256/384/512),
and a Hermod-based `TSAClient`. Turning this into a working end-to-end flow requires four focused
steps:

1. **`Vanaheimr/Urdr` (core library improvements) — *built*:**
   - Injectable `TimeProvider`, fail-closed `isTimeAvailable` callback (`PKI_FailureInfo.TimeNotAvailable`),
     and dynamic `accuracyProvider` in `TimeStampAuthority`.
   - Multi-hash support (`acceptedHashAlgorithmOids`: SHA-256, SHA-384, SHA-512 simultaneously,
     independent of the TSA's CMS signing digest).
   - Certificate chain embedding in `CmsSignedDataBuilder` (DER-sorted `CertificateSet`) and
     chain-based verification against trusted Root CAs (`X509ChainTrustMode.CustomRootTrust`,
     critical `id-kp-timeStamping` EKU, validity at `genTime`, and `signingCertificateV2` check) in
     `TimeStampResponse.Verify` and `TSAClient`.
   - Raw-DER relay (`TSAClient.SendRaw`) and reusable Hermod-based `TSAHTTPServer` (standalone and
     `TSAHTTPServer.Attach`, replacing Kestrel in `TSAServer`).
2. **`OpenChargingCloud/NTSServer` and `NTSServerCLI` — *built*:**
   - Optional co-located RFC 3161 TSA endpoint (`ntsServer.tsa`, `--tsa-port`, `--tsa-path`,
     `--tsa-tls`, `--tsa-ordering`, `--tsa-policy`) backed by `Urdr.TimeStampAuthority` wired to
     `ServedClock`, persistent `ntsServer/tsa-signing.pfx` (critical `id-kp-timeStamping` EKU),
     fail-closed sync gating, automatic `Accuracy` from clock dispersion, `ntsServer.access`
     enforcement, JSON API, metrics, and Web UI cards on `/ntsServer`, `/ntsServer/settings`, and
     `/configuration`.
3. **`OpenChargingCloud/WWCP_OCPP`:**
   - Native `RequestTimeStampRequest` / `RequestTimeStampResponse` for OCPP 1.6, 2.0.1, and 2.1
     (JSON and CBOR).
   - Device Model bridge for `TSPController` and `TSAClientController` (and OCPP 1.6 `tsp.*` keys).
4. **`OpenChargingCloud/WWCP_Node`, `ChargingStation`, `LocalController`, `CSMS`:**
   - Client side: `tsp` configuration section, OCPP transport alongside direct HTTP/HTTPS, full
     station-side verification, clock-skew check, metrological log anchoring, and transaction
     start/tariff-change/stop stamping hooks.
   - Server side: `tsp.ocppRelay`, local/HTTP/upstream-OCPP authority backends, `via` forwarding,
     and RBAC `requestTimeStamp` quotas and policy filters.


## 12. Questions for discussion

1. **Relay status wrapper vs. pure RFC 3161 `TimeStampResp`?**
   In [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md), `ResolveDNSResponse` has no `status` field
   because every relay error maps cleanly to a DNS RCODE (`SERVFAIL`, `REFUSED`, `FORMERR`). RFC
   3161 `PKIStatusInfo` is unsigned on rejection and lacks codes for `UnknownAuthority`,
   `QuotaExceeded`, or `PolicyDenied` (the closest are `systemFailure` and `badRequest`). This
   draft therefore wraps each reply in `{ status, reply?, authority?, statusInfo? }`. Should we
   keep this explicit envelope, or synthesize RFC 3161 `TimeStampResp` rejections everywhere?
2. **Action name:** `RequestTimeStamp` vs. `GetTimeStamp` vs. `TimeStamp`?
   `RequestTimeStamp` avoids confusion with `GetTime` (clock queries) and parallels `ResolveDNS`
   and `EnrollCertificate`.
3. **Can a Local Controller batch or aggregate (RFC 4998 / Merkle tree) on behalf of stations?**
   Out of scope for v0.1 because it changes the returned proof format from a standard RFC 3161
   `TimeStampToken` to a Merkle inclusion proof + `TimeStampToken`. Worth a future v0.2 extension
   for high-volume sites wanting to amortize paid QTSP fees across many stations?
4. **Mandatory nonce?**
   Should the relay reject `TimeStampReq`s without a `nonce`, or merely recommend it on the client?
   Requiring a nonce prevents replay by a compromised relay; leaving it optional preserves
   compatibility with legacy RFC 3161 tools that pass `-no_nonce`.
5. **TSP over SSH subsystem (`tsp@open.charging.cloud`):**
   Should the SSH subsystem carry raw length-prefixed RFC 3161 DER (like `dns@open.charging.cloud`
   carries raw DNS), or a small header carrying `authority` + DER? Without an authority field, each
   authority would need either a separate subsystem name or a server-side default.
6. **Embedding tokens in OCPP `TransactionEvent`:**
   Should transaction-boundary `TimeStampToken`s be carried inside `SignedMeterValue` (e.g. as an
   mCBOR / CTR extension) or in a dedicated `TransactionEvent` extension field so the CSMS and
   EMSP receive the complete proof chain automatically?


## 13. Relation to other white papers

- [Secure Time Synchronization for OCPP](README.md): provides the NTS-disciplined clock that a
  charging station uses for plausibility checks and that a co-located `NTSServerCLI` TSA relies on.
- [Critical Legal Time Services](CriticalLegalTimeServices.md): motivates fail-closed behavior and
  retroactively verifiable time evidence under EU MID and NIS2.
- [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md): the architectural blueprint for carrying an
  existing IETF wire-format protocol inside OCPP with batching, `via` forwarding, and RBAC rights
  profiles.
- [Metrological CBOR (Tag 44252)](../MetrologicalCBOR/README.md): provides canonical, deterministic
  binary encoding for signed meter readings and transaction contexts hashed into `MessageImprint`.
- [Chargy in the Vehicle](../ChargyInTheVehicle/README.md) and
  [CTR-EV-Extensions](../ChargyInTheVehicle/CTR-EV-Extensions.md): Charge Transparency Records
  where RFC 3161 tokens anchor start, intermediate, and stop proofs for drivers and authorities.
- [Signed OCPP Messages](../SignedMessages/README.md) and
  [Charging Tickets](../ChargingTickets/README.md): signed authorizations and privacy-preserving
  charging tickets whose digests can be bound into transaction-start timestamps.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
