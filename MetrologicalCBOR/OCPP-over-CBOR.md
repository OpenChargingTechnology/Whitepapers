# OCPP over CBOR and Metrological CBOR (mCBOR)

**Version 0.4**, 2026-12-26
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · companion specifications: [Metrological CBOR (Tag 44252)](README.md), [Metrological Text Format](metrological-text.md), [Signed OCPP Messages and Signer Roles](../SignedMessages/README.md), [OCPP over SSH](../SecureConnections/SSH-Transport.md) · reference implementations: [Vanaheimr/MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) (CBOR, Tag 44252), [Vanaheimr/COSE.NET](https://github.com/Vanaheimr/COSE.NET) (COSE), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 1.6 and 2.1 over CBOR), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (connection encoding and negotiation), [OpenChargingCloud/EVChargingTestEnvironment](https://github.com/OpenChargingCloud/EVChargingTestEnvironment) (end-to-end tests over WebSocket and SSH)

OCPP-J encodes every message as JSON over UTF-8 text frames. JSON was a pragmatic choice when OCPP moved away from SOAP/XML, and it remains the universal interoperability baseline. Yet electric vehicle charging infrastructure is a cyber-physical, legally regulated metering and power-control domain — and JSON is poorly suited to three things that matter most in it: **physical measurements**, **binary cryptographic artifacts**, and **deterministic end-to-end signatures**.

This white paper makes the case for **Concise Binary Object Representation (CBOR, [RFC 8949])** combined with **[Metrological CBOR (mCBOR, IANA CBOR Tag 44252)](README.md)** as a first-class wire encoding for OCPP, and specifies the complete **OCPP-over-CBOR** binding as implemented in the reference stack:

- **Why CBOR and mCBOR beat JSON for OCPP** — metrological exactness, unit-safe types, exact timestamps, native binary data, deterministic signing with COSE, and 16–33 % smaller wire payloads without abandoning human-readable schema keys (chapter 1).
- **Mixed operation and negotiation**: JSON in text frames and CBOR in binary frames on one connection, over WebSocket and over SSH; how each side announces what it can read; per-connection `JSON` / `CBOR` / `Auto` modes with fail-closed semantics; and the subprotocol as the default namespace of the actions (chapter 2).
- **The wire binding** — the OCPP message array in binary frames, schema-aligned payload maps, Tag 44252 folding of `SampledValue` and physical quantities, Tag 1 + Tag 4 float-free timestamps, and native byte strings (chapter 3).
- **COSE signatures and mixed-encoding multi-hop paths** — how a `COSE_Sign1` over deterministic mCBOR survives translation across JSON and CBOR hops (`CS --CBOR--> LC --JSON--> CSMS`) without breaking verification (chapter 4).
- **Configuration and the OCPP Device Model** — the **`MessageEncodingController`** component announcing what a node supports and configuring each connection slot independently, `SetNetworkProfile` integration, OCPP 1.6 configuration keys, and a proposal for future OCPP editions (chapter 5).
- **Implementation status and open design decisions** — including the subprotocol names, `customData` composition with SSH, and binary meter-data encodings (chapters 6–7).

*Status*: version 0.4. The wire format, Tag 44252 encoding, COSE signing, and mixed-hop forwarding are implemented and exercised by end-to-end tests in the reference implementations named above. Chapter 2 was decided anew on 2026-12-26 and is not built yet: the implementations still give each connection one encoding, chosen by the subprotocols `ocpp2.1cbor` and `ocpp1.6cbor`, and know no namespaces and versions in the names of actions (chapter 7).

---

## Contents

1. [Motivation: Why CBOR and Metrological CBOR for OCPP](#1-motivation-why-cbor-and-metrological-cbor-for-ocpp)
2. [Transport Binding and Negotiation](#2-transport-binding-and-negotiation)
3. [The OCPP-over-CBOR Wire Format](#3-the-ocpp-over-cbor-wire-format)
4. [End-to-End Signatures (COSE) and Mixed-Encoding Paths](#4-end-to-end-signatures-cose-and-mixed-encoding-paths)
5. [Configuration and the OCPP Device Model](#5-configuration-and-the-ocpp-device-model)
6. [Security Considerations](#6-security-considerations)
7. [Implementation Status](#7-implementation-status)
8. [Design Decisions and Open Questions](#8-design-decisions-and-open-questions)
9. [Relation to Other White Papers](#9-relation-to-other-white-papers)
- [References](#references)

---

## 1. Motivation: Why CBOR and Metrological CBOR for OCPP

JSON ([RFC 8259]) was designed for lightweight web APIs, not for calibrated energy meters, real-time grid setpoints, or cryptographic evidence chains. Using it as OCPP's sole wire format forces implementations to live with six structural weaknesses.

### 1.1 Physical measurements lose precision, resolution, and units in JSON

In OCPP 2.1, a meter reading is carried as a `SampledValue`:

```json
{
  "value": 1234.560,
  "context": "Sample.Periodic",
  "measurand": "Energy.Active.Import.Register",
  "unitOfMeasure": {
    "unit": "kWh"
  }
}
```

Four things go wrong here before the message even leaves the parser:

1. **Binary floating-point corruption.** Almost every JSON parser decodes `1234.560` into an IEEE 754 binary64 `double`. Neither `0.1` nor `0.01` has an exact binary floating-point representation. Accumulating, diffing, or re-serializing readings introduces silent rounding drift — unacceptable under European legal metrology (EU MID / German *Mess- und Eichgesetz*).
2. **Loss of decimal resolution (significant trailing zeros).** To a calibrated instrument, `1234.560 kWh` and `1234.56 kWh` are *not* identical statements: the trailing zero states that the meter resolved milliwatt-hours (`1 Wh`), not tens of watt-hours (`10 Wh`). JSON's data model does not distinguish `1234.560` from `1234.56`; any JSON roundtrip strips the scale. (OCPP 1.6 worked around this by encoding `SampledValue.value` as a string, sacrificing numeric typing altogether.)
3. **Value, unit, and prefix are scattered across three fields.** In OCPP 2.1, the physical quantity lives in `value`, `unitOfMeasure.unit`, and `unitOfMeasure.multiplier` — with an implicit default of `"Wh"` when `unitOfMeasure` is omitted. A bug that drops or misreads `unitOfMeasure` turns `12.5 kWh` into `12.5 Wh`, a factor-of-1,000 billing error. Elsewhere in OCPP (e.g. `ChargingSchedulePeriod.limit`), the unit lives in a *parent* object (`chargingRateUnit: "W" | "A"`), so a period object is meaningless out of context, and durations like `startPeriod` carry no unit at all on the wire.
4. **No place for measurement uncertainty.** Under metrology standards ([JCGM 100 / GUM]), a measurement result without an uncertainty statement is incomplete. OCPP-J has no standard representation for uncertainty alongside a reading.

**What mCBOR (Tag 44252) fixes.** [CBOR Tag 44252](README.md) binds the exact decimal value (using standard CBOR Tag 4 `decfrac`, never a binary float), the registered unit identifier (1 byte for the 23 dominant EV-charging units: `Wh` = `2`, `W` = `3`, `A` = `4`, `V` = `5`, `%` = `6`, `°C` = `7`, `s` = `8`, `Hz` = `9`, …), the optional SI power-of-ten prefix, and optional GUM uncertainty into **one atomic, self-describing CBOR item**.

The reading `1234.560 kWh` becomes:

```
44252([4([-3, 1234560]), 2, 3])
```

Fourteen bytes (`D9ACDC 83 C482221A0012D680 02 03`). The trailing zero (`-3`, `1234560`), the unit (`2` = `Wh`), and the prefix (`3` = `kilo`) cannot be separated, cannot silently turn into binary floats, and cannot be misread as `1234560 Wh` or `1234.56 kW`. A decoder expecting watts (`TryParseWatt`) rejects `16 A` at the wire boundary instead of silently commanding 16 W (or 16,000 A).

### 1.2 Timestamps are ambiguous strings in JSON

OCPP-J sends every timestamp as an RFC 3339 string such as `"2026-11-15T12:00:00.314Z"` (26 bytes). Multiple syntactically different strings denote the same instant (`Z` vs. `+00:00`, `.314` vs. `.314000`, local offsets), which breaks naive byte comparisons and causes recurring canonicalization bugs in signed records. Some JSON parsers silently convert timestamp-looking strings inside `customData` into native date objects and re-serialize them in a different format, invalidating signatures.

In OCPP-over-CBOR, a timestamp is **CBOR Tag 1** (epoch-based date/time):
- An integer for whole seconds: `1(1794744000)` — **6 bytes** (`C11A6AF99EC0`), 77 % smaller than JSON.
- A Tag 4 decimal fraction for sub-second precision: `1(4([-3, 1794744000314]))` — **13 bytes** (`C1C482221B000001A1DF141F3A`), **never a binary float**, exact down to ticks (100 ns) and deterministic.

### 1.3 Native binary data eliminates Base64 bloat and double-parsing

Modern charging infrastructure moves substantial binary data through OCPP:
- End-to-end message signatures (`COSE_Sign1` / JWS signatures)
- X.509 certificates, CSRs, and OCSP responses
- Signed meter data and Charge Transparency Records (CTR)
- DNS wire messages in [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md)
- Signed [Charging Tickets](../ChargingTickets/README.md) and ticket status lists (`COSE_Sign`)
- ISO 15118 EXI payloads tunneled through OCPP ([ISO 15118 via OCPP](../ISO15118ViaOCPP/README.md))

JSON has no binary type. Every binary blob must be Base64-encoded (+33 % wire overhead), escaped as UTF-8 text, scanned by the JSON parser for quotes and backslashes, and Base64-decoded again. CBOR carries raw bytes natively as major type 2 (`bstr`) with a 1–5 byte length prefix — zero encoding overhead and direct length validation before allocation.

### 1.4 Deterministic encoding and COSE replace fragile JSON canonicalization

End-to-end security across Local Controllers, gateways, and roaming hubs requires signing OCPP messages ([Signed OCPP Messages](../SignedMessages/README.md)). Signing JSON is notoriously error-prone:
- Key order, whitespace, string escaping, and numeric formatting (`1.0` vs. `1` vs. `1e0`) all vary across serializers.
- Even with [RFC 8785 (JCS)], canonicalization depends on IEEE 754 ECMAScript number formatting, which cannot represent decimal precision or integers beyond 2⁵³.
- JWS ([RFC 7515]) then Base64url-encodes the protected header and signature *again* inside JSON.

CBOR has **Core Deterministic Encoding** built directly into its standard ([RFC 8949], Section 4.2.1): shortest integer/length forms, definite-length containers, and map keys sorted by the bytes of their encoding. Paired with **COSE** ([RFC 9052], Tag 18 `COSE_Sign1` and Tag 98 `COSE_Sign`), a charging station, meter, CSMS, or auditor can sign and verify deterministic binary structures directly — no text canonicalization, no Base64 wrapping, and no float ambiguity.

### 1.5 Wire size and constrained-network efficiency

Charging stations frequently communicate over metered cellular links (LTE-M, NB-IoT, roaming SIMs) or drain large offline transaction queues after a network outage. Even while keeping OCPP's human-readable text property names (section 3.2), OCPP-over-CBOR is consistently more compact than minified OCPP-J — and the savings grow precisely on the messages that dominate live traffic (`MeterValues`, `TransactionEvent`, binary extensions):

| Message / structure | Minified JSON | Deterministic mCBOR | Reduction | Notes |
|---|---:|---:|---:|---|
| `BootNotification` CALL | 127 B | 106 B | **−16.5 %** | Pure text/structure payload |
| Single `SampledValue` (`1234.560 kWh`) | 121 B | 86 B | **−28.9 %** | Folds `unitOfMeasure` into 14 B Tag 44252; preserves `.560` scale |
| `MeterValues` CALL (4 readings: kWh, kW, A, V) | 563 B | 379 B | **−32.7 %** | Typical periodic telemetry frame |
| `ChargingSchedulePeriod[3]` (11 / 7.4 / 3.68 kW) | 152 B | 146 B | **−3.9 %** | Smaller *despite* adding explicit `W` and `s` units to every value |
| Timestamp (`2026-11-15T12:00:00Z`) | 22 B | 6 B | **−72.7 %** | Tag 1 integer (`C11A6AF99EC0`) |
| Timestamp (`2026-11-15T12:00:00.314Z`) | 26 B | 13 B | **−50.0 %** | Tag 1 + Tag 4 `decfrac`, exact to tick |
| 2 KiB binary blob (ticket status / DNS / DER) | 2,745 B | 2,059 B | **−25.0 %** | Eliminates +33 % Base64 expansion |

Compactness is a welcome operational gain, **not** the primary reason to adopt mCBOR. Even where wire size is nearly unchanged — as in `ChargingSchedulePeriod` — mCBOR buys type-safe units on every single setpoint and duration at zero extra bandwidth cost.

### 1.6 Lossless interoperability with JSON

Adopting CBOR does not split the ecosystem. Because [Metrological Text Format](metrological-text.md) defines a deterministic, lossless conversion between CBOR (including Tag 44252) and JSON, and because OCPP-over-CBOR preserves the OCPP JSON schema's field names and message semantics, an intermediary such as a Local Controller can translate transparently at the edge between CBOR on one side and JSON on the other (chapter 4).

---

## 2. Transport Binding and Negotiation

### 2.1 Core principle: the frame shows the encoding

**Every message says by its frame how it is written.** A connection has no encoding of its own:

| Encoding | WebSocket | SSH |
|---|---|---|
| JSON (OCPP-J) | text frame (opcode `0x1`) | TEXT (`0x10`) |
| CBOR | binary frame (opcode `0x2`) | BINARY (`0x11`) |

- **Both can be mixed** on one connection, in both directions and in any order. Message ids, the order of the messages and the number of open CALLs are the same for both together.
- **An answer has the encoding of its request.** This holds for CALLRESULT, CALLERROR and CALLRESULTERROR.
- **Migration in small steps.** A station can send its `MeterValues` as CBOR and everything else as JSON, or change over one action at a time, without a second connection and without a new handshake.
- **The subprotocol does not name the encoding.** `ocpp2.1` stays what the OCPP standard defines. It says which version of OCPP is meant where an action names none (section 2.6).

### 2.2 What the other side can read

A CSMS that knows only the OCPP standard does not expect CBOR. So each side announces in the handshake what it can read, the preferred encoding first:

| | WebSocket | SSH |
|---|---|---|
| Client | header `EVQI-Encodings: cbor, json` of the upgrade request | `"encodings": ["cbor","json"]` in HELLO |
| Server | the same header in the `101` response | the same property in WELCOME |

- **Without an announcement `json` alone is assumed.** This is every peer that knows only the standard. It ignores the header, and it never gets a CBOR message. If a proxy removes the header, the result is the same: JSON.
- A side MUST NOT send in an encoding that the other side has not announced, and it MUST announce every encoding in which it sends requests itself. A message in an encoding that was not announced is answered by closing with `1003`.
- Unknown names are ignored, so that a further encoding can be added later.
- There is no extra roundtrip: the first message, `BootNotification`, can already be CBOR.

### 2.3 Three settings per connection

A charging station often has several connections or profiles, such as `ssh://` to a Local Controller and a backup `wss://` to an older CSMS. The setting is therefore made per connection (section 5.2.2):

| `Encoding` | The side announces | It sends | The other side has not announced CBOR |
|---|---|---|---|
| `JSON` | `json` | JSON | nothing happens |
| `Auto` | `cbor, json` | CBOR where the other side can read it, otherwise JSON; both may be mixed | everything is JSON |
| `CBOR` | `cbor` | CBOR | **no connection (fail-closed)** |

**Fail-closed rule for `Encoding = CBOR`.** If the server's response does not announce `cbor`, the client MUST close the connection at once with `1002` and MUST NOT fall back to JSON. A server that requires CBOR refuses a client that does not announce it, with `400` or REFUSED `unsupported-encoding`. In the same way a side set to `JSON` accepts no CBOR.

```mermaid
sequenceDiagram
    participant CS as Charging Station (Encoding = Auto)
    participant S as CSMS / Local Controller
    CS->>S: HTTP Upgrade<br/>Sec-WebSocket-Protocol: ocpp2.1, ocpp2.0.1<br/>EVQI-Encodings: cbor, json
    alt Server can read CBOR
        S-->>CS: 101 Switching Protocols<br/>Sec-WebSocket-Protocol: ocpp2.1<br/>EVQI-Encodings: cbor, json
        CS->>S: BINARY frame: [2, "1", "BootNotification", {...}] (CBOR)
        S-->>CS: BINARY frame: [3, "1", {...}] (CBOR)
        S->>CS: TEXT frame: [2,"7","GetReport",{...}] (JSON)
        CS-->>S: TEXT frame: [3,"7",{...}] (JSON)
    else Server knows only the OCPP standard
        S-->>CS: 101 Switching Protocols<br/>Sec-WebSocket-Protocol: ocpp2.1
        CS->>S: TEXT frame: [2,"1","BootNotification",{...}] (JSON)
        S-->>CS: TEXT frame: [3,"1",{...}] (JSON)
    end
```

Over [OCPP over SSH](../SecureConnections/SSH-Transport.md) it is the same, with the frames of that paper:

```mermaid
sequenceDiagram
    participant CS as Charging Station (Encoding = Auto)
    participant S as Local Controller / CSMS (SSH)
    CS->>S: SSH session + subsystem "ocpp@open.charging.cloud"
    S-->>CS: CHANNEL_SUCCESS
    CS->>S: HELLO {"subprotocols":["ocpp2.1"],"encodings":["cbor","json"],"maxMessageSize":67108864}
    S-->>CS: WELCOME {"subprotocol":"ocpp2.1","encodings":["cbor","json"],"maxMessageSize":67108864}
    CS->>S: BINARY (0x11): [2, "1", "BootNotification", {...}] (CBOR)
    S-->>CS: BINARY (0x11): [3, "1", {...}] (CBOR)
    S->>CS: TEXT (0x10): [2,"7","GetReport",{...}] (JSON)
    CS-->>S: TEXT (0x10): [3,"7",{...}] (JSON)
```

HELLO, WELCOME and REFUSED themselves remain JSON. They belong to the transport and are not OCPP messages.

### 2.4 Rejected alternatives

| Alternative | Decision | Why |
|---|---|---|
| **The kind of frame, with an announcement in the handshake** | **Chosen** | Both encodings on one connection; migration one action at a time; the names of the OCPP standard stay as they are; a peer that knows only the standard gets JSON; fail-closed is possible; the same over WebSocket and SSH. |
| **A subprotocol per encoding** (`ocpp2.1cbor`, `ocpp2.1json`) | Rejected 2026-12-26 | The first solution, and still the built one. It forces one encoding on the whole connection, doubles the number of names for every version, and repeats what the frame shows anyway. |
| **The kind of frame, without an announcement** | Rejected | A sender would not know whether the other side can read CBOR before it has lost a message or the connection. |
| **WebSocket extension** (`Sec-WebSocket-Extensions`) | Rejected | Extensions are meant for transforms of the framing (such as `permessage-deflate`); libraries and proxies often hide or strip unknown ones; there is no equivalent in SSH. |
| **In-band upgrade after `BootNotification`** | Rejected | Adds latency and state, and leaves `BootNotification` and the first signed messages on JSON. |

### 2.5 Framing rules

1. **One message per frame.** A binary frame with CBOR contains exactly one top-level data item, the array of section 3.1, with no bytes after it.
2. **CBOR and the OCPP binary format** share the binary frames and are told apart by the first byte. A CBOR message is an array and starts with a byte from `0x80` to `0x9F`. A message of the binary format starts with its message type, `0x02` to `0x06`. A frame that starts with anything else is neither, and the receiver closes with `1003` unless another extension claims it.
3. **The binary format is announced separately** by its extension. `EVQI-Encodings` says nothing about it. Its messages can also travel as CBOR (section 3.1), and SHOULD do so where both sides can read CBOR.
4. **Max message size.** The limit is the same for all kinds of frames (64 MiB by default in the reference implementation), checked before allocation.

### 2.6 The subprotocol is the default namespace

These rules apply to JSON and CBOR alike. OCPI has the same ones ([OCPI over WebSocket and SSH](../OCPI/OCPI-over-WebSocket-and-SSH.md), section 5.3).

**A subprotocol such as `ocpp2.1` only says which version is meant where an action names none.** Every action can say where it belongs:

```
[<namespace>.]<action>[.v<version>]
```

| Action in the frame | On `ocpp2.1` | On `ocpp` |
|---|---|---|
| `BootNotification` | OCPP 2.1 | the only version the receiver has, otherwise `AmbiguousAction` |
| `BootNotification.v2.0.1` | OCPP 2.0.1 | OCPP 2.0.1 |
| `ocpp.BootNotification.v2.0.1` | OCPP 2.0.1 | OCPP 2.0.1 |
| `ocpp.BootNotification` | the only version the receiver has, otherwise `AmbiguousAction` | the same |
| `vendorXYZ.BootNotification.v2.0.1` | the variant of the vendor `vendorXYZ` | the same |
| `15118.SessionSetup.v20` | ISO 15118-20 | the same |
| `wwcp.<action>` | WWCP | the same |

- **How it is read.** `.v` and a number such as `2.0.1` at the end is the version. What is before the last dot of the rest is the namespace, which may contain dots itself, as in a domain name. The name of an action has no dots. Upper and lower case matter. As everywhere in OCPP-J, the action is written without `Request`.
- **Without a namespace** the action belongs to the namespace of the subprotocol, here `ocpp`. The default version of the subprotocol counts only here: whoever writes a namespace leaves the default and SHOULD also write the version.
- **The subprotocol `ocpp`** has no default version. The action has to name it, unless the receiver has the action in one version only. As an update can add a version, a sender SHOULD always write it. A client that offers `ocpp` SHOULD also offer the names of the standard, as others know only those.
- **`ocpp`, `ocpi`, `15118` and `wwcp` are reserved** for the actions of OCPP, OCPI, ISO 15118 and WWCP. A namespace gives no right: an action of `ocpi` is answered with `NotImplemented` on an OCPP connection, and so is one of `15118` or `wwcp` where the receiver does not offer it to this peer.
- **The version is that of the namespace.** A vendor counts its own. For its variant of an action of OCPP it SHOULD use the version of OCPP on which the variant is based.
- **Nothing is guessed.** If a request names no version, no default applies and the receiver has several, it does nothing and answers with a CALLERROR:

  ```json
  [4, "19223201", "AmbiguousAction", "BootNotification exists in more than one version",
                  { "versions": [ "2.0.1", "2.1" ] }]
  ```

  A SEND of OCPP 2.1 has no answer. It is discarded and logged.
- **A missing version is not replaced by another one.** The answer is `NotImplemented`, with the versions the receiver has in `versions` of the details, if there are any.
- **A peer that knows only the standard** sees an action it does not know, and answers `NotImplemented`. `AmbiguousAction`, which is no error code of OCPP, can only reach a side that has itself used `ocpp` or a namespace.
- **The payload and the answer** are those of the version of the request.
- **Rights, signature policies and limits apply to the resolved name**, that is namespace, action and version, and never to the text in the frame. Otherwise `ocpp.Reset.v2.1` would get past a rule for `Reset`.
- **A Local Controller resolves the name before it passes a message on**, and writes the version if the next connection has another default: `BootNotification` from an `ocpp2.1` connection becomes `BootNotification.v2.1` on an `ocpp2.0.1` connection. A signature covers the resolved name and stays valid ([Signed OCPP Messages](../SignedMessages/README.md), section 4.1).

**ISO 15118** has the namespace `15118`. Its version is the part of the standard: `v2` is ISO 15118-2, `v20` is ISO 15118-20.

| Subprotocol | `SessionSetup` without a version is |
|---|---|
| `15118.v2` | that of ISO 15118-2 |
| `15118.v20` | that of ISO 15118-20 |
| `15118` | not decided; `AmbiguousAction` where the receiver has both parts |

- **The version is always at the end** of an action: `15118.SessionSetup.v20`, not `15118.v20.SessionSetup`. The subprotocols are written with `.v`, as `1511820` could not be read.
- **The action is the name of the message without `Req` and `Res`.** `SessionSetupReq` is the CALL `15118.SessionSetup.v20`, `SessionSetupRes` its CALLRESULT.
- **`v20` is not newer than `v2`** in the sense of a replacement. The two parts have different messages, and nobody derives an order from the numbers.
- Some messages exist in one part only, such as `ChargeParameterDiscovery` in ISO 15118-2 and `AC_ChargeLoop` in ISO 15118-20. Others, such as `SessionSetup`, exist in both.
- **Only the names are defined here.** How the messages, which ISO 15118 defines in XML Schema and sends as EXI, are written as JSON and as CBOR is still open. EXI itself is not sent in these frames.
- **The link between vehicle and station does not change.** V2GTP and `SupportedAppProtocol` stay as they are, also in [ISO 15118 over SSH](../ISO15118-over-SSH/README.md).

**WWCP**, the World Wide Charging Protocol Suite, has the namespace `wwcp` and the subprotocol `wwcp`. It connects networking nodes with each other, such as a Local Controller and a CSMS.

- **On a connection with the subprotocol `wwcp`** an action without a namespace belongs to WWCP. An action of another protocol has to name its own, as in `ocpp.BootNotification.v2.1`.
- **WWCP has no versions so far.** Its actions are written without one. Should there be versions one day, the rules above apply.
- **Over SSH** WWCP has a subsystem of its own, `wwcp@open.charging.cloud` ([OCPP over SSH](../SecureConnections/SSH-Transport.md), chapter 2). It already says what is spoken, so a client there need not offer `wwcp` in its HELLO, but may.
- **Only the names are defined here**, not the actions of WWCP.

---

## 3. The OCPP-over-CBOR Wire Format

The OCPP-over-CBOR binding follows one overarching design rule: **keep the OCPP data model and schema structure intact, and upgrade the representation of values to CBOR and mCBOR.**

### 3.1 Message envelope (frame array)

An OCPP-over-CBOR message is the exact same top-level array defined in OCPP 2.1 Part 4 (OCPP-J), encoded as a CBOR array:

| Message type | Type ID | CBOR Array Structure |
|---|---:|---|
| **CALL** | `2` | `[2, messageId: tstr, action: tstr, payload: map]` |
| **CALLRESULT** | `3` | `[3, messageId: tstr, payload: map]` |
| **CALLERROR** | `4` | `[4, messageId: tstr, errorCode: tstr, errorDescription: tstr, errorDetails: map]` |
| **CALLRESULTERROR** | `5` | `[5, messageId: tstr, errorCode: tstr, errorDescription: tstr, errorDetails: map]` |
| **SEND** (OCPP 2.1) | `6` | `[6, messageId: tstr, action: tstr, payload: map]` |

In overlay-networking mode (`WWCP_OCPP` networking extensions), the routing fields (`destination`, `networkPath`) appear in the same array positions as in JSON — as a `tstr` or an array of `tstr` hops — before the final payload item.

For OCPP binary-format extension messages, the final element of the array MAY be a CBOR byte string (`bstr`) instead of a map; `OCPP_CBORFrame` distinguishes both cleanly by major type without colliding with CBOR-encoded OCPP messages.

### 3.2 Payload maps and conventions

Inside the payload map (and every nested complex object):

1. **Text keys from the OCPP JSON schema.** Map keys are the exact camelCase UTF-8 text strings of the OCPP 2.1 (or 1.6) JSON schemas (e.g. `"evseId"`, `"meterValue"`, `"sampledValue"`, `"customData"`). Keys are *not* replaced by numeric tables (see Decision D2, section 8.2).
2. **Omit absent optional fields.** An optional property that has no value, or an optional list that is empty, MUST be omitted from the map rather than written as CBOR `null` (`0xF6`) or an empty array (unless an empty array is required by the OCPP schema).
3. **Deterministic encoding.** Encoders MUST follow [RFC 8949] Section 4.2.1 Core Deterministic Encoding Requirements:
   - Shortest-form integer and length encodings.
   - Definite-length maps, arrays, text strings, and byte strings only (never indefinite-length `0x9F` / `0xBF`).
   - Map keys sorted in the bytewise lexicographic order of their deterministic encodings. For text keys this puts the shorter key first and orders keys of equal length byte by byte. It is not the length-first order of [RFC 8949] Section 4.2.3, which gives another result when a map mixes types of keys or holds negative integers: `24` (`0x1818`) comes before `-1` (`0x20`).
   - Preferred serialization for integers (no bignum tag 2/3 when major type 0 or 1 suffices).
4. **No binary floats for decimal or metrological quantities.** Numbers with decimal places MUST use CBOR Tag 4 decimal fractions (`#6.4([exponent, mantissa])`) or integers — never IEEE 754 half/single/double floats.

### 3.3 Physical quantities and durations: Metrological CBOR (Tag 44252)

Every OCPP field that represents a physical quantity or a duration is encoded as a **Metrological CBOR value (Tag 44252)** per [Metrological CBOR (README.md)](README.md):

```cddl
metrological-value = #6.44252([
    value         : int / bignum / decfrac,
    unit          : uint / tstr / [+ unit-factor],
    ? prefix      : int,
    ? uncertainty : number / uncertainty-map
])
```

#### 3.3.1 `SampledValue` folding

In OCPP-J, `SampledValue` splits a reading across `value`, `unitOfMeasure.unit`, and `unitOfMeasure.multiplier` (defaulting to `Wh` when `unitOfMeasure` is absent).

In OCPP-over-CBOR:
- When `unitOfMeasure` is a standardized metrological unit (or omitted, meaning `Wh`) and carries no `customData`, `value` is encoded directly as a **Tag 44252** metrological value combining the numeric value, unit ID, and combined SI prefix (`unitBaseExponent + multiplier`).
- Because the unit and prefix are now inside `value`, the redundant `"unitOfMeasure"` key is **omitted**.
- If a `SampledValue` uses a non-metrological/custom unit or attaches `customData` to `unitOfMeasure`, `value` falls back to a plain exact CBOR integer/decimal fraction and `"unitOfMeasure"` is kept as a nested map, guaranteeing 100 % roundtrip fidelity with any valid OCPP 2.1 message.

**Side-by-side example (`1234.560 kWh`, periodic energy register reading):**

*OCPP-J (121 bytes, trailing zero lost in IEEE 754 parsers):*
```json
{"value":1234.560,"context":"Sample.Periodic","measurand":"Energy.Active.Import.Register","unitOfMeasure":{"unit":"kWh"}}
```

*OCPP-over-CBOR (86 bytes, −28.9 %, exact decimal scale & unit locked together):*
```cbor-diag
{
  "value":     44252([4([-3, 1234560]), 2, 3]),
  "context":   "Sample.Periodic",
  "measurand": "Energy.Active.Import.Register"
}
```
Wire bytes (deterministic key order: `"value"` (5), `"context"` (7), `"measurand"` (9)):
```hex
A3 65 76616C7565 D9ACDC 83 C482221A0012D680 02 03
   67 636F6E74657874 6F 53616D706C652E506572696F646963
   69 6D6561737572616E64 781D 456E657267792E4163746976652E496D706F72742E5265676973746572
```

Decoding `SampledValue` from CBOR back to OCPP-J reconstructs `value` and `unitOfMeasure` deterministically (`UnitsOfMeasure.TryFromMetrologicalValue`): `Wh` with prefix `0` restores the implicit OCPP default (omitting `unitOfMeasure`); `kWh` (`prefix = 3`) restores `{"unit": "kWh"}`; a combined prefix such as `MWh` (`prefix = 6`) restores `{"unit": "kWh", "multiplier": 3}`.

#### 3.3.2 Standardized OCPP 2.1 unit mapping

All 25 standardized OCPP 2.1 units of measure map directly to registered Tag 44252 unit IDs and SI prefixes:

| OCPP 2.1 `unit` | Tag 44252 Unit ID | Symbol | Prefix exponent |
|---|---:|---|---:|
| `Wh`, `kWh` | `2` | `Wh` | `0`, `3` |
| `W`, `kW` | `3` | `W` | `0`, `3` |
| `A` | `4` | `A` | `0` |
| `V` | `5` | `V` | `0` |
| `Percent` | `6` | `%` | `0` |
| `Celsius` | `7` | `°C` | `0` |
| `s` | `8` | `s` | `0` |
| `Hz`, `mHz` | `9` | `Hz` | `0`, `-3` |
| `var`, `kvar` | `10` | `var` | `0`, `3` |
| `VA`, `kVA` | `11` | `VA` | `0`, `3` |
| `varh`, `kvarh` | `13` | `varh` | `0`, `3` |
| `Ohm` | `14` | `Ω` | `0` |
| `m` | `15` | `m` | `0` |
| `K` | `17` | `K` | `0` |
| `kPa` | `21` | `Pa` | `3` |
| `N` | `26` | `N` | `0` |
| `lx` | `33` | `lx` | `0` |
| `Deg` | `61` | `°` | `0` |
| `B` | `121` | `B` | `0` |

#### 3.3.3 Power limits, setpoints, and durations

Physical quantities outside `SampledValue` use Tag 44252 as well:
- **Charging limits & setpoints** (`ChargingSchedulePeriod.limit`, `limit_L2`, `dischargeLimit`, `setpoint`, etc.): encoded as Tag 44252 in watts (`unit = 3`) or amperes (`unit = 4`). A receiver checking a `ChargingRateValue` rejects any unrelated unit (such as volts) at decode time.
- **Durations** (`ChargingSchedulePeriod.startPeriod`, `duration`, timeouts, intervals): encoded as Tag 44252 in seconds (`unit = 8`), e.g. `90 s` → `44252([90, 8])`. Decoders accept compatible time units (`ms`, `s`, `min`, `h`) and reject non-time units (e.g. `W`).
- **Network topology and telemetry extensions** (e.g. link capacity in `bit/s`, unit `22`; temperatures in `°C`, unit `7`; percentages in `%`, unit `6`): all use Tag 44252.

### 3.4 Timestamps

Every OCPP `dateTime` field is encoded using **CBOR Tag 1** (epoch-based date/time, UTC):
- Whole seconds: `1(epochSeconds)` where `epochSeconds` is a CBOR integer (major type 0 or 1).
- Fractional seconds: `1(4([exponent, mantissa]))` where the inner item is a CBOR Tag 4 decimal fraction with negative exponent. **Encoders MUST NOT write binary floats inside Tag 1.**
- Interoperability: Decoders SHOULD accept RFC 8949 Tag 1 floating-point values from external implementations (rounding to microseconds) as well as Tag 0 RFC 3339 strings, while always emitting deterministic Tag 1 integers or Tag 4 decimal fractions.

### 3.5 Binary data and `customData`

- **Binary protocol fields**: Extensions whose data is inherently binary — `COSE_Sign1` message signatures, `COSE_Sign` charging tickets and status lists ([Charging Tickets](../ChargingTickets/README.md)), raw DNS wire messages ([DNS over OCPP](../SecureDNS/DNS-over-OCPP.md)), and cryptographic key/signature byte fields — are encoded directly as CBOR byte strings (`bstr`, major type 2).
- **Opaque OCPP string fields**: Standard OCPP 2.1 fields whose specification allows arbitrary text encodings (such as `SignedMeterValue.signedMeterData`, which carries text formats like OCMF as well as Base64-wrapped binary formats) remain `tstr` by default to guarantee lossless JSON↔CBOR translation (see Decision D5, section 8.5).
- **`customData`**: Preserves its JSON structure and values via the deterministic JSON↔CBOR mapping of [metrological-text.md](metrological-text.md) Section 3, with decimal numbers encoded as Tag 4 decimal fractions rather than binary floats so `1.10` survives a roundtrip unchanged.

---

## 4. End-to-End Signatures (COSE) and Mixed-Encoding Paths

### 4.1 COSE signatures over deterministic mCBOR

[Signed OCPP Messages and Signer Roles](../SignedMessages/README.md) defines an OCPP signature protected header carrying the protocol version, message type, action, message ID, source, destination, signing time, expiry, optional nonce, key ID, algorithm, and (for responses) request hash.

Over OCPP-over-CBOR, the signature is a detached **`COSE_Sign1`** (CBOR Tag 18, [RFC 9052]) placed directly inside the message's `"signatures"` array:
- **What is signed**: the deterministic CBOR bytes (RFC 8949 §4.2.1) of the message payload *without* its `"signatures"` field, bound to the OCPP context in the `COSE_Sign1` protected header.
- **No extra wrapper**: inside a CBOR message, each COSE entry in `"signatures"` is the raw Tag 18 `COSE_Sign1` structure itself (not a map wrapping Base64 text).
- **Backward coexistence with JWS**: a JWS signature over JSON can still traverse a CBOR hop (carried as a map with `"protected"`, optional `"header"`, and raw `bstr` `"signature"`), and a `COSE_Sign1` signature can traverse a JSON hop (carried as `{"cose": "<base64url>"}`).

### 4.2 Verifying COSE across mixed JSON / CBOR hops

Charging infrastructure is inherently multi-hop: a charging station may speak CBOR over SSH to a Local Controller, while the Local Controller speaks JSON over WebSocket to a cloud CSMS — or vice versa:

```mermaid
flowchart LR
    CS["Charging Station"] -- "SSH / CBOR<br/>(mCBOR + COSE_Sign1)" --> LC["Local Controller<br/>(OCPPCBOREdge)"]
    LC -- "WSS / JSON<br/>(base64url COSE_Sign1)" --> CSMS["CSMS"]
```

Because deterministic mCBOR encoding is a pure function of the OCPP message's semantic data:
1. The charging station builds the deterministic mCBOR payload and signs it as a detached `COSE_Sign1`.
2. The Local Controller translates the message at its `OCPPCBOREdge` into OCPP-J JSON (preserving the `COSE_Sign1` bytes in `signatures[i].cose` as base64url) and forwards it to the CSMS.
3. The CSMS parses the OCPP message, regenerates the identical deterministic mCBOR bytes from the message object, and verifies the `COSE_Sign1` signature directly — **end-to-end, without trusting the Local Controller**.

### 4.3 Forwarding unknown and vendor-specific actions

An intermediary (such as a Local Controller or gateway) may forward a message whose action it does not implement (a vendor extension or a newer OCPP version). At the CBOR/JSON edge:
- Known actions are translated through their typed message schema (applying Tag 44252, Tag 1, and native `bstr` rules).
- Unknown actions are forwarded **blindly** via the generic lossless CBOR↔JSON conversion of [metrological-text.md](metrological-text.md) Section 3, keeping every field intact across mixed hops without requiring the intermediary to understand the action.

---

## 5. Configuration and the OCPP Device Model

Two distinct concerns must be represented cleanly in the OCPP Device Model:
1. **Node capabilities** — *what* encodings, subprotocols, and CBOR/mCBOR features a charging station (or Local Controller) implements.
2. **Per-connection configuration** — *which* encoding (`JSON`, `CBOR`, or `Auto`) each individual WebSocket or SSH connection slot should use, and what the other side has announced.

### 5.1 Why not overload `NetworkConfiguration.OcppTransport`?

In OCPP 2.1 Edition 2, `NetworkConnectionProfileType` and `NetworkConfiguration[<slot>]` contain a field named `ocppTransport` of type `OCPPTransportEnumType` (`"SOAP" | "JSON"`), with the specification noting *"Is always 'JSON'"*.

Overloading `ocppTransport` with `"CBOR"` fails for two reasons:
1. **Schema compatibility today.** Every OCPP 2.1 JSON schema enforces `additionalProperties: false` and a closed enum `["SOAP", "JSON"]`. Sending `"ocppTransport": "CBOR"` in `SetNetworkProfile` over a JSON connection fails strict schema validation.
2. **Layer conflation.** Transport (WebSocket over TLS vs. SSH subsystem) and wire encoding (JSON vs. CBOR) are orthogonal layers. Every WebSocket connection *and* every SSH connection independently chooses `JSON`, `CBOR`, or `Auto`.

For OCPP 2.1 today, this paper therefore defines a dedicated **`MessageEncodingController`** component (following the pattern of `SSHClientController` in [SSH-Transport.md](../SecureConnections/SSH-Transport.md) and `MessageSignatureController` in [SignedMessages/README.md](../SignedMessages/README.md)), together with per-slot configuration and `SetNetworkProfile` `customData`. Section 5.4 outlines how future OCPP editions can integrate these variables directly into `OCPPCommCtrlr` and `NetworkConfiguration`.

### 5.2 The component `MessageEncodingController`

`MessageEncodingController` is **strictly encoding-agnostic**: it does not assume CBOR. A JSON-only node can expose the exact same component with `SupportedEncodings = "JSON"` and `SupportedSubprotocols = "ocpp2.1"` (or `"ocpp1.6"` in OCPP 1.6), without any CBOR-specific variables. Whether a node supports CBOR — or any future wire encoding — is answered directly by `SupportedEncodings`, and encoding-specific details (such as mCBOR Tag 44252 or supported CBOR tags) are carried under variable instances scoped to that encoding (mirroring `SSHClientController`'s variable instances per purpose in [SSH-Transport.md](../SecureConnections/SSH-Transport.md)).

#### 5.2.1 Node-wide capabilities and global policy (no component instance)

Encoding-agnostic variables (present on any node implementing `MessageEncodingController`):

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| `SupportedEncodings` | required | ro | MemberList | `JSON` | e.g. `JSON`, `CBOR` | The wire encodings implemented by this node (e.g. `"JSON"` on a JSON-only node, `"JSON,CBOR"` on a CBOR-capable node). |
| `EnabledEncodings` | optional | rw | MemberList | *(all supported)* | subset of `SupportedEncodings` | Which of the node's supported encodings are globally permitted. Removing an encoding (e.g. setting `"JSON"`) causes `Auto` slots to omit it; slots explicitly pinned to a disabled encoding do not connect (fail-closed; no silent downgrade). |
| `SupportedSubprotocols` | required | ro | MemberList | `ocpp2.1` | e.g. `ocpp2.1`, `ocpp2.0.1`, `ocpp1.6`, `ocpp` | Every WebSocket and SSH OCPP subprotocol this node can negotiate, across all supported versions. |
| `ActiveSubprotocol` | optional | ro | string | `""` | - | The subprotocol agreed on for the currently active primary CSMS connection (e.g. `"ocpp2.1"`). |
| `ActiveEncoding` | optional | ro | string | `""` | member of `SupportedEncodings` | The encoding this node prefers for its own requests on the active primary CSMS connection (e.g. `"CBOR"` or `"JSON"`). Single messages may have another one (section 2.1). |

Encoding-specific capability variables use the **variable instance** `[<encoding>]` and exist only for encodings listed in `SupportedEncodings`:

| Variable Name | Variable Instance | req/opt | Mutability | Data Type | Example | Description |
|---|---|---|---|---|---|---|
| `Profiles` | `<encoding>` (e.g. `CBOR`, `JSON`) | optional | ro | MemberList | `Profiles[CBOR]` = `"Deterministic,mCBOR/1.0,KeyDict/1.0"`<br/>`Profiles[JSON]` = `"JCS,MetrologicalText/1.0"` | Encoding-specific profiles or extensions supported for `<encoding>` (e.g. RFC 8949 §4.2.1 `Deterministic`, `mCBOR/1.0`, and optional `KeyDict/1.0` for `CBOR`; RFC 8785 `JCS` and `MetrologicalText/1.0` for `JSON`). |
| `SupportedTags` | `CBOR` | optional | ro | MemberList | `"1,4,18,98,44252"` | CBOR tags natively understood by this node's OCPP CBOR binding (`1` epoch time, `4` decimal fraction, `18` `COSE_Sign1`, `98` `COSE_Sign`, `44252` Metrological CBOR). Present only when `"CBOR"` is in `SupportedEncodings`. |

#### 5.2.2 Per-connection-slot configuration (`MessageEncodingController[<slot>]`)

Each network configuration slot (the same `<slot>` identifier used by `SetNetworkProfile`, `NetworkConfiguration[<slot>]`, and `SSHClientController[<slot>]`) has its own component instance of `MessageEncodingController`, so every WebSocket or SSH connection makes its own encoding decision:

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| `Encoding` | optional | rw | OptionList | `Auto` | `Auto` + members of `SupportedEncodings` (e.g. `JSON`, `CBOR`, `Auto`) | Wire encoding policy for this connection slot. A named encoding (`JSON`, `CBOR`, …) is the only one announced and used (fail-closed). `Auto` announces all enabled encodings by preference (CBOR before JSON) and allows both on one connection (section 2.3). |
| `ActiveSubprotocol` | optional | ro | string | `""` | - | Subprotocol negotiated during the last successful handshake on this slot (e.g. `"ocpp2.1"`). |
| `ActiveEncoding` | optional | ro | string | `""` | member of `SupportedEncodings` | Encoding preferred for own requests since the last successful handshake on this slot, after what the other side has announced. Particularly useful when `Encoding` is `Auto`. |

**Effect of changes:** Changing `Encoding` on an active slot takes effect on the next reconnect (or immediately if the CSMS triggers a reconnect / profile switch). Writing an encoding to `Encoding` or `EnabledEncodings` that is not in `SupportedEncodings` MUST be `Rejected` with reason code `UnsupportedParam` / `InvalidValue`.

**Monitoring:** All read-only variables (`ActiveSubprotocol`, `ActiveEncoding`, `SupportedSubprotocols`, `SupportedEncodings`) SHOULD support OCPP 2.1 Variable Monitoring so a CSMS is notified immediately if an `Auto` slot falls back from `CBOR` to `JSON`.

### 5.3 Provisioning via `SetNetworkProfile` and `SetVariables`

#### Via `SetVariables` (OCPP 2.1 `NetworkConfiguration` — recommended for combined profiles)

In OCPP 2.1, a CSMS can configure the connection URL, SSH/TLS trust anchors, and message encoding for slot `2` atomically in a single `SetVariables` request:

- `NetworkConfiguration[2].OcppCsmsUrl` = `"ssh://lc.example.org:22"`
- `SSHClientController[2].HostKeyPins` = `"SHA256:..."`
- `MessageEncodingController[2].Encoding` = `"CBOR"`

This cleanly separates transport configuration, trust-anchor configuration, and message encoding without colliding on `customData`.

#### Via `SetNetworkProfile` (`customData`)

When provisioning a WebSocket profile with `SetNetworkProfile`, the desired encoding can travel atomically in `connectionData.customData`:

```json
"connectionData": {
  "ocppCsmsUrl": "wss://csms.example.org/ocpp",
  "identity": "cs001",
  "ocppTransport": "JSON",
  "securityProfile": 3,
  "messageTimeout": 30,
  "ocppInterface": "Wired0",
  "customData": {
    "vendorId": "cloud.charging.open.encoding",
    "encoding": "CBOR"
  }
}
```

A station that recognizes `cloud.charging.open.encoding` writes `encoding` into `MessageEncodingController[<slot>].Encoding`. A station that does not recognize it ignores `customData` and connects over JSON as usual — or rejects the profile if an unrecognized mandatory policy is enforced locally.

*(Note: Because `connectionData` holds at most one `customData` object, a `SetNetworkProfile` request that configures both `ssh://` pins and CBOR encoding either sets `MessageEncodingController[<slot>].Encoding` via `SetVariables` first, or relies on Decision D6 in section 8.6.)*

### 5.4 Proposal for future OCPP editions (OCPP 2.2+)

When adopted into a future OCPP edition, the cleanest standardization path is:
1. Keep the encoding-agnostic `MessageEncodingController` (or add `SupportedSubprotocols`, `SupportedEncodings`, `EnabledEncodings`, and `ActiveSubprotocol` to **`OCPPCommCtrlr`**).
2. Add an explicit **`messageEncoding`** field (`"JSON" | "CBOR" | "Auto"`) to `NetworkConnectionProfileType` and `NetworkConfiguration[<slot>]`, leaving the legacy `ocppTransport` field deprecated rather than overloading transport with serialization format.
3. Publish a dedicated OCPP Part 4B (*OCPP-C: OCPP over CBOR*) alongside Part 4 (*OCPP-J*), sharing one canonical data model.

### 5.5 OCPP 1.6 configuration keys

OCPP 1.6 has no Device Model or network connection profile slots. Any OCPP 1.6 station — whether JSON-only or CBOR-capable — exposes the equivalent encoding-agnostic capabilities and settings through `GetConfiguration` and `ChangeConfiguration` (with dot-separated suffixes for encoding-specific capabilities, mirroring `SSHClient.ClientPublicKey.<purpose>` in [SSH-Transport.md](../SecureConnections/SSH-Transport.md)):

| Key | req/opt | Accessibility | Data Type | Example | Description |
|---|---|---|---|---|---|
| `MessageEncoding.SupportedEncodings` | optional | ro | CSL String | `"JSON"` or `"JSON,CBOR"` | Wire encodings supported by this station. |
| `MessageEncoding.EnabledEncodings` | optional | rw | CSL String | `"JSON,CBOR"` | Globally permitted subset of `SupportedEncodings`. |
| `MessageEncoding.SupportedSubprotocols` | optional | ro | CSL String | `"ocpp1.6"` | Supported WebSocket and SSH subprotocols. |
| `MessageEncoding.Encoding` | optional | rw | String | `"Auto"` | Desired encoding (`Auto` or a member of `SupportedEncodings`, e.g. `"JSON"`, `"CBOR"`) for the Central System connection. |
| `MessageEncoding.ActiveSubprotocol` | optional | ro | String | `"ocpp1.6"` | Subprotocol negotiated on the active connection. |
| `MessageEncoding.ActiveEncoding` | optional | ro | String | `"CBOR"` | Encoding preferred for own requests on the current connection. |
| `MessageEncoding.Profiles.<encoding>` | optional | ro | CSL String | `MessageEncoding.Profiles.CBOR` = `"Deterministic,mCBOR/1.0,KeyDict/1.0"` | Encoding-specific profiles supported for `<encoding>`. Present only for encodings in `SupportedEncodings`. |
| `MessageEncoding.SupportedTags.CBOR` | optional | ro | CSL String | `"1,4,18,98,44252"` | Supported CBOR tags. Present only when `"CBOR"` is in `SupportedEncodings`. |

### 5.6 Native key-dictionary synchronization messages (`KeyDict/1.0`)

When a node advertises `KeyDict/1.0` in `MessageEncodingController.Profiles[CBOR]`, a CSMS, Local Controller, or Gateway can manage hop-by-hop CBOR map-key lookup tables using four native OCPP 2.1 request/response pairs (no `DataTransfer` wrapper).

**Content-addressed identity.** Every dictionary's `dictionaryId` is always the **SHA-256 hash of the deterministic CBOR encoding ([RFC 8949], Section 4.2.1) of its key map `{ uint => tstr }`**, formatted as `sha256:<64 lowercase hex>`. Any peer can recompute and verify the identifier independently from the key map alone.

**Hop-by-hop scope and race-free activation:**
1. All four dictionary-management actions (`SetKeyDictionary`, `ListKeyDictionaries`, `GetKeyDictionary`, `RemoveKeyDictionary`) are **never** compacted on the wire and are terminated **hop-by-hop** (a Local Controller or Gateway maintains independent dictionaries per connection on its CBOR edge).
2. A new connection always starts with canonical text keys.
3. On `SetKeyDictionary`, the receiver validates and activates the dictionary on that connection before returning `Accepted` (in-flight text-key frames remain valid because expansion accepts both integer and text keys). The sender activates outgoing compaction on that connection **only after** receiving `Accepted`.
4. End-to-end `COSE_Sign1` signatures always sign and verify over the **expanded canonical text-key mCBOR**, never over a connection-local compacted frame.

#### `SetKeyDictionary` (CSMS / LC → Charging Station / LC / GW)

Installs a key dictionary, activates an already-cached dictionary by its SHA-256 id, or deactivates key compaction on the connection when both `keys` and `dictionaryId` are omitted.

*Request fields:*

| Field | Type | Card. | Description |
|---|---|---|---|
| `keys` | map `{ uint => tstr }` (JSON: object `{"0": "value", …}`) | 0..1 | Bijective mapping from unsigned integer ids to non-empty schema text keys. Its `dictionaryId` is computed as `SHA-256(deterministic CBOR of keys)`. |
| `dictionaryId` | string | 0..1 | When `keys` is omitted, activates the cached dictionary with this SHA-256 id. When `keys` is present, verifies that the computed SHA-256 matches (otherwise `Rejected` with `HashMismatch`). When both `keys` and `dictionaryId` are omitted, deactivates compaction on this connection (reverts to canonical text keys). |
| `activate` | boolean | 0..1 | Whether to activate the installed dictionary immediately on this connection (default `true`). `false` caches the dictionary without activating it. |

*Response fields:* `status` (`Accepted` | `Rejected`), `dictionaryId` (0..1, the SHA-256 id of the installed/activated dictionary, omitted when deactivated), `statusInfo` (0..1; reason codes: `InvalidValue`, `HashMismatch`, `NotFound`, `CacheFull`).

#### `ListKeyDictionaries` (CSMS / LC → Charging Station / LC / GW)

Returns the active dictionary id on this connection and metadata (including live usage telemetry) for every dictionary cached on the node.

*Request fields:* *(none beyond optional `signatures` and `customData`)*.

*Response fields:* `activeDictionaryId` (0..1, SHA-256 id currently active on this connection, omitted when canonical text keys are in use) and `dictionaries` (0..\*, array of `CBORKeyDictionaryInfo`):

| Field | Type | Card. | Description |
|---|---|---|---|
| `dictionaryId` | string | 1..1 | SHA-256 identifier of the deterministic CBOR key map. |
| `keyCount` | integer | 1..1 | Number of key mappings in this dictionary. |
| `active` | boolean | 1..1 | Whether this dictionary is currently active on this connection. |
| `installedAt` | dateTime | 1..1 | When this dictionary was cached on the node. |
| `lastUsedAt` | dateTime | 0..1 | When this dictionary last compacted or expanded a frame. |
| `messagesCompacted` | integer | 1..1 | Cumulative outgoing CBOR frames compacted with this dictionary. |
| `messagesExpanded` | integer | 1..1 | Cumulative incoming CBOR frames expanded with this dictionary. |
| `bytesSaved` | integer | 1..1 | Cumulative wire bytes saved on outgoing frames compared to canonical text-key CBOR. |

#### `GetKeyDictionary` (CSMS / LC → Charging Station / LC / GW)

Retrieves the full key map of one cached dictionary by its SHA-256 id.

*Request fields:* `dictionaryId` (1..1, string).

*Response fields:* `status` (`Accepted` | `Rejected`), `dictionaryId` (0..1), `keys` (0..1, `{ uint => tstr }`), `statusInfo` (0..1; reason code `NotFound`).

#### `RemoveKeyDictionary` (CSMS / LC → Charging Station / LC / GW)

Removes a cached dictionary by its SHA-256 id. If it is active on the requesting connection alone, that connection cleanly reverts to canonical text keys; if another connection currently uses it, the request is `Rejected` with reason code `InUse`.

*Request fields:* `dictionaryId` (1..1, string).

*Response fields:* `status` (`Accepted` | `Rejected`), `statusInfo` (0..1; reason codes: `NotFound`, `InUse`).

---

## 6. Security Considerations

1. **Downgrade protection (`Encoding = CBOR`).** An active network attacker (on an unencrypted link) or a misconfigured/compromised intermediary must not be able to force a `CBOR`-only connection onto JSON. Because a `CBOR` slot sends only CBOR and closes the connection if the server does not announce `cbor` (section 2.3), a downgrade only leads to no connection. On an unencrypted link an attacker can remove the announcement and so force an `Auto` slot onto JSON. For `Auto` slots where CBOR is preferred, monitoring `ActiveEncoding` makes unexpected fallbacks visible to the CSMS.
2. **Parser hardening and memory bounds.** CBOR parsers MUST enforce strict limits before allocation:
   - Reject frames exceeding `maxMessageSize`.
   - Enforce a maximum nesting depth (e.g. 64 levels) to prevent stack exhaustion from crafted deeply nested arrays/maps.
   - Reject indefinite-length items where deterministic encoding is required, and reject duplicate map keys (RFC 8949 §5.6).
   - Reject trailing bytes after the top-level OCPP frame array.
   - Reject binary floats in Tag 44252 values and Tag 1 timestamps emitted under deterministic rules where policy forbids them, and validate `decfrac` exponents against reasonable bounds to prevent big-integer allocation DoS (e.g. `4([1000000000, 1])`).
3. **Authorization of `MessageEncodingController` writes.** Under [Signed OCPP Messages](../SignedMessages/README.md), writes to `MessageEncodingController` belong to connection/security configuration — preventing an unprivileged peer from disabling CBOR or altering a slot's encoding policy.
4. **Canonical signing surface.** Deterministic CBOR (RFC 8949 §4.2.1) closes the class of signature-malleability and re-serialization bugs endemic to JSON. Every node participating in COSE signing MUST verify that signed payloads match the deterministic encoding rules.

---

## 7. Implementation Status

As of December 2026, the following components are built and tested in the reference stack:

| Feature | Reference implementation | Status |
|---|---|---|
| CBOR encoder/decoder, RFC 8949 §4.2.1, Tag 44252 (mCBOR), `COSE_Sign1` / `COSE_Sign` | `Vanaheimr/MetrologicalCBOR.NET`, `Vanaheimr/COSE.NET`, `Vanaheimr/MetrologicalCBOR.TS`, `Vanaheimr/COSE.TS`, `MCBORConformanceTests` | Implemented & cross-tested |
| OCPP 2.1 and 1.6 CBOR frame & data-structure serialization (`OCPP_CBORFrame`, `OCPPCBORExtensions`, `SampledValue` Tag 44252 folding, Tag 1+4 timestamps) | `OpenChargingCloud/WWCP_OCPP` (`CBORFoundationTests`, `CBORAsTheSchemaSaysTests`, `EveryMessageHasCBORTests`) | Implemented & tested |
| One encoding per connection, by the subprotocols `ocpp2.1cbor` and `ocpp1.6cbor`, with `JSON` / `CBOR` / `Auto` modes and fail-closed enforcement | `WWCP_OCPP` (`OCPPSubprotocols`), `WWCP_Node` (`WWCPNode.Connections`) | Implemented & tested, to be replaced by the next line |
| JSON and CBOR mixed on one connection, `EVQI-Encodings` and `encodings` (sections 2.1 to 2.5) | - | Not built |
| Namespaces and versions in the names of actions, the subprotocol `ocpp`, `AmbiguousAction`, the namespaces `15118` and `wwcp` with their subprotocols (section 2.6) | - | Not built |
| OCPP-over-CBOR over WebSocket and over SSH | `WWCP_OCPP` (`MessagesOverCBORTests`), `EVChargingTestEnvironment` (`CS_2_CSMS_2_EMSP_WebSocket_CBOR`, `CS_2_CSMS_2_EMSP_SSH_CBOR`) | Implemented & tested |
| `COSE_Sign1` over deterministic mCBOR, verifiable across JSON and CBOR hops | `WWCP_OCPP` (`COSESignatureTests`, `SignedWithCOSETests`) | Implemented & tested |
| Mixed-hop edge translation (`CS --CBOR--> LC --JSON--> CSMS` and blind unknown-action forwarding) | `WWCP_OCPP` (`OCPPCBOREdge`, `ForwardingOverCBORTests`) | Implemented & tested |
| `MessageEncodingController` Device Model component, `SetNetworkProfile` `customData`, `EnabledEncodings` enforcement, and OCPP 1.6 keys | `WWCP_OCPP` (`MessageEncodingController`), `WWCP_OCPP_Node` (`MessageEncodingDeviceModel`, `MessageEncodingDeviceModelTests`) | Implemented & tested |
| Hybrid CBOR key dictionary codec, hop-by-hop `OCPPCBOREdge` compaction/expansion, and native `SetKeyDictionary` / `ListKeyDictionaries` / `GetKeyDictionary` / `RemoveKeyDictionary` OCPP 2.1 messages (`KeyDict/1.0`, COSE-invariant, live usage metrics) | `WWCP_OCPP_Common` (`CBORKeyDictionary`, `CBORKeyDictionaryInfo`, `OCPPCBOREdge`), `WWCP_OCPPv2.1` (`KeyDictionaryExtensions`), `WWCP_OCPPv2.1_Tests` (`KeyDictionaryOverCBORTests`, `LiveKeyDictionaryOverCBORTests`, `EveryMessageHasCBORTests`) | Implemented & tested |

---

## 8. Design Decisions and Open Questions

### D1 — Subprotocol names say the default namespace, not the encoding (Decided anew 2026-12-26)

- **The names of the OCPP standard stay as they are:** `ocpp2.1`, `ocpp2.0.1`, `ocpp1.6`. There is no name with `cbor` or `json` in it. Text and binary frames tell the encodings apart, and one connection can carry both (sections 2.1 to 2.5).
- **A subprotocol is the default namespace of the actions**, and every action can name its own namespace and version. `ocpp` is added as a subprotocol without a default version (section 2.6).
- OCPI does the same with `ocpi2.3.0` and `ocpi`.
- ISO 15118 gets the namespace `15118`, and the names `15118.v2` and `15118.v20` for its parts 2 and 20 (section 2.6).
- WWCP gets the namespace and the subprotocol `wwcp` (section 2.6).
- A side learns that the other one can read CBOR by the header `EVQI-Encodings`, or over SSH by the property `encodings` (section 2.2). Without it, only JSON is sent.

**Replaced:** `ocpp2.1cbor` and `ocpp2.1json`, `ocpp1.6cbor` and `ocpp1.6json`. The names with `cbor` are still used by the reference implementation.

### D2 — Map keys: schema text keys vs. static integer keys vs. hybrid negotiated dictionary (Decided: Text keys baseline + optional `KeyDict/1.0` hybrid dictionary)

Three strategies exist for encoding OCPP map keys in CBOR:

1. **Static global integer-key tables (Rejected).** Ultra-constrained IoT protocols (e.g. SenML, CoAP/LwM2M) replace text map keys with globally standardized integer IDs. OCPP 2.1 has over 150 message types, hundreds of nested data structures, vendor `customData`, and frequent minor revisions; maintaining a global static integer registry across OCA and third-party extensions would create permanent version drift and ID collisions.
2. **Schema text keys (Chosen baseline).** Keeping the exact camelCase UTF-8 keys of the OCPP JSON schema gives zero schema drift, blind forwarding of unknown actions, trivial lossless JSON↔CBOR translation, and self-describing diagnostics — while mCBOR already saves 16–33 % on typical OCPP messages.
3. **Hybrid mode: content-addressed key dictionary (`KeyDict/1.0`, chosen optional extension, section 5.6).** Because CBOR maps natively allow mixed `uint` and `tstr` keys in the same map, a CSMS or Local Controller can provision a lookup table via the native OCPP 2.1 messages `SetKeyDictionary`, `ListKeyDictionaries`, `GetKeyDictionary`, and `RemoveKeyDictionary` (section 5.6), identified by the SHA-256 hash of the deterministic CBOR encoding of its key map. Hot OCPP keys (`"value"`, `"context"`, `"measurand"`, `"phase"`, `"timestamp"`, `"sampledValue"`, `"meterValue"`, `"evseId"`, `"startPeriod"`, `"limit"`, `"numberPhases"`, …) map to 1-byte integers `0..23` and less frequent keys to 2-byte integers `24..255`. Any key not in the dictionary — such as vendor `customData` or newly added fields — simply stays a UTF-8 `tstr`, eliminating global registry drift. Extending the idea to repeated static OCPP enum strings (`"Sample.Periodic"`, `"Energy.Active.Import.Register"`, `"Power.Active.Import"` — analogous to IETF Packed CBOR) could push savings even further in a future revision:

   | Message / structure | Minified JSON | mCBOR (text keys) | Hybrid mCBOR (key dict) | Hybrid mCBOR (key + enum dict) |
   |---|---:|---:|---:|---:|
   | `BootNotification` CALL | 127 B | 106 B (−16.5 %) | **70 B** (−44.9 % vs. JSON / −34.0 % vs. text-CBOR) | — |
   | Single `SampledValue` (`1234.560 kWh`) | 121 B | 86 B (−28.9 %) | **65 B** (−46.3 % vs. JSON / −24.4 % vs. text-CBOR) | **20 B** (−83.5 % vs. JSON) |
   | `MeterValues` CALL (4 readings) | 563 B | 379 B (−32.7 %) | **248 B** (−56.0 % vs. JSON / −34.6 % vs. text-CBOR) | **101 B** (−82.1 % vs. JSON) |
   | `ChargingSchedulePeriod[3]` | 152 B | 146 B (−3.9 %) | **62 B** (−59.2 % vs. JSON / −57.5 % vs. text-CBOR) | — |

   **Key security advantage over generic transport compression (`zlib` / `permessage-deflate`):** Generic stream compression over encrypted links is intentionally forbidden (see [OCPP over SSH](../SecureConnections/SSH-Transport.md), section 11.2) because compressing secret values alongside attacker-influenced data leaks plaintext via ciphertext length (CRIME/BREACH). A static schema-key (and static enum) lookup dictionary replaces *only* fixed, public protocol syntax — never credentials, RFID tokens, or dynamic payloads — achieving 45–82 % wire reduction without introducing compression-oracle side channels.

   **Costs beyond the single setup request/response:**
   - **End-to-end COSE signatures MUST stay dictionary-independent.** A `COSE_Sign1` MUST always sign and verify over the *expanded* canonical text-key mCBOR (RFC 8949 §4.2.1), never over a connection-local dictionary encoding — otherwise signatures break across hops, dictionary rotations, and offline third-party verification. The dictionary is strictly a hop-by-hop wire layer.
   - **Per-connection state and activation barriers.** Both sides must synchronize on the active `dictId` across reconnects, dictionary updates, and multi-homed peers; offline queues must store canonical text-key mCBOR and apply the active peer's dictionary on transmit.
   - **Diagnostic tooling.** Logs and packet captures require the active dictionary to expand integer keys back to readable names.

   **Assessment:** Text keys remain the mandatory interoperable baseline. A negotiated hybrid dictionary (signaled e.g. as a `Profiles[CBOR]` capability such as `KeyDict/1.0` in `MessageEncodingController`) is a strong, well-scoped optional extension for bandwidth-constrained links (NB-IoT, LTE-M, satellite) where cutting `MeterValues` and `ChargingSchedule` frames by 56–82 % directly reduces cellular cost and offline-queue drain time.

### D3 — Per-connection encoding policy vs. node-global encoding (Decided: Per-connection)

Each connection profile (`MessageEncodingController[<slot>].Encoding` / `WWCP_Node` connection entry) selects `JSON`, `CBOR`, or `Auto` independently. A station connected simultaneously to a CBOR-capable Local Controller and a JSON-only CSMS — or migrating between backends — needs per-connection control. `MessageEncodingController.EnabledEncodings` serves as the node-wide allowlist when an operator needs to restrict encodings globally.

### D4 — `MessageEncodingController` vs. extending `OCPPCommCtrlr` (Decided: Dedicated encoding-agnostic controller for OCPP 2.1)

Adding new variables to `OCPPCommCtrlr` works only if every CSMS and validator accepts non-standard variables on a standard component. A dedicated, strictly encoding-agnostic `MessageEncodingController` cleanly advertises capabilities (`SupportedEncodings`, `EnabledEncodings`, `SupportedSubprotocols`, and encoding-instanced profiles such as `Profiles[CBOR]` and `SupportedTags[CBOR]`), works identically for JSON-only nodes and CBOR-capable nodes, mirrors `SSHClientController` and `MessageSignatureController`, and degrades cleanly on standard OCPP 2.1 CSMSs. In a future OCPP edition, the per-slot `MessageEncoding` variable belongs on `NetworkConfiguration` (replacing the deprecated `OcppTransport`), and node-wide capability reporting can live on `OCPPCommCtrlr` or remain on `MessageEncodingController`.

### D5 — `SignedMeterValue.signedMeterData`: `tstr` vs. native `bstr` / embedded COSE (Open)

In `WWCP_OCPPv2.1`, `SignedMeterValue.signedMeterData` and `publicKey` currently travel as `tstr` in CBOR to preserve lossless 1:1 roundtripping with OCPP-J regardless of `encodingMethod` (such as OCMF text strings vs. Base64-encoded binary formats). When `encodingMethod` identifies a binary/CBOR format (such as an mCBOR `COSE_Sign1` meter reading per [tag-44252-signed-example.md](tag-44252-signed-example.md) or CTR-EV), carrying `signedMeterData` as a native CBOR `bstr` (or directly as a Tag 18 `COSE_Sign1`) avoids a redundant Base64 layer. Defining a clean rule (e.g. `bstr` allowed whenever `encodingMethod` is a registered binary/CBOR format, with base64 conversion at the JSON edge) is left as an open refinement.

### D6 — Composing `SetNetworkProfile.customData` for SSH + CBOR (Open)

OCPP 2.1's `NetworkConnectionProfileType` allows only one `customData` object per profile. When provisioning a connection that uses *both* `ssh://` (`vendorId: "cloud.charging.open.ssh"`) and CBOR (`vendorId: "cloud.charging.open.encoding"`), three paths exist:
1. **Use OCPP 2.1 `SetVariables`** to set `NetworkConfiguration[<slot>]`, `SSHClientController[<slot>]`, and `MessageEncodingController[<slot>]` in one atomic request (already works cleanly without `customData` collisions).
2. Allow an optional `"encoding"` property inside `cloud.charging.open.ssh` (or a unified `cloud.charging.open.connection` vendor object) when `SetNetworkProfile` is used.
3. Standardize `messageEncoding` directly on `NetworkConnectionProfileType` in OCPP 2.2+.

---

## 9. Relation to Other White Papers

- **[Metrological CBOR (Tag 44252)](README.md)** — normative specification of Tag 44252, the unit registry, decimal fraction rules, and GUM uncertainty representation used throughout chapter 3.
- **[Metrological Text Format](metrological-text.md)** — canonical text form of Tag 44252 values and the lossless document-level CBOR↔JSON conversion used for `customData`, logs, and unknown-action forwarding.
- **[A Signed Metrological Record, End to End](tag-44252-signed-example.md)** — worked byte-level example of meter, station, and operator COSE signatures over Tag 44252 readings.
- **[Signed OCPP Messages and Signer Roles](../SignedMessages/README.md)** — defines the OCPP protected signature header, signer roles, and policy engine shared between embedded JWS (over JSON) and `COSE_Sign1` (over CBOR).
- **[OCPP over SSH](../SecureConnections/SSH-Transport.md)** — specifies the `ocpp@open.charging.cloud` SSH subsystem whose `HELLO`/`WELCOME` subprotocol negotiation and `BINARY` (`0x11`) frames carry OCPP-over-CBOR identically to WebSockets.
- **[Charging Tickets](../ChargingTickets/README.md)** and **[DNS over OCPP](../SecureDNS/DNS-over-OCPP.md)** — OCPP extensions carrying native CBOR/COSE and binary DNS payloads that benefit directly from CBOR `bstr` transport.

---

## References

- **[RFC 6455]** I. Fette, A. Melnikov, *The WebSocket Protocol*, December 2011. <https://www.rfc-editor.org/rfc/rfc6455>
- **[RFC 6839]** T. Hansen, A. Melnikov, *Additional Media Type Structured Syntax Suffixes*, January 2013. <https://www.rfc-editor.org/rfc/rfc6839>
- **[RFC 8259]** T. Bray, *The JavaScript Object Notation (JSON) Data Interchange Format*, STD 90, December 2017. <https://www.rfc-editor.org/rfc/rfc8259>
- **[RFC 8785]** A. Rundgren, B. Jordan, S. Erdtman, *JSON Canonicalization Scheme (JCS)*, June 2020. <https://www.rfc-editor.org/rfc/rfc8785>
- **[RFC 8949]** C. Bormann, P. Hoffman, *Concise Binary Object Representation (CBOR)*, STD 94, December 2020. <https://www.rfc-editor.org/rfc/rfc8949>
- **[RFC 9052]** J. Schaad, *CBOR Object Signing and Encryption (COSE): Structures and Process*, STD 96, August 2022. <https://www.rfc-editor.org/rfc/rfc9052>
- **[RFC 9110]** R. Fielding, M. Nottingham, J. Reschke, *HTTP Semantics*, STD 97, June 2022. <https://www.rfc-editor.org/rfc/rfc9110>
- **[JCGM 100 / GUM]** BIPM / JCGM, *Evaluation of measurement data — Guide to the expression of uncertainty in measurement (GUM)*, JCGM 100:2008. <https://www.bipm.org/en/committees/jc/jcgm/publications>
- **[OCPP 2.1]** Open Charge Alliance, *OCPP 2.1 Edition 2*, Part 2 (Specification & Appendices) and Part 4 (OCPP-J JSON Specification).
