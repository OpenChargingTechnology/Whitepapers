White Paper

# Structured & Typed Values for the OCPP v2.x Device Model

*Draft 0.1, 2026-12-12.*
*Companion specification to [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md) and [OCPP over CBOR and Metrological CBOR (mCBOR)](../MetrologicalCBOR/OCPP-over-CBOR.md). See also the [Advanced OCPP v2.x Device Model overview](README.md).*

While OCPP v2.0.1 and v2.1 replaced the flat configuration table of OCPP 1.6 with a hierarchical Device Model of components, instances, variables, and attributes, the **values** carried inside that model remain strictly *stringly-typed*. Every scalar (`boolean`, `integer`, `decimal`, `dateTime`) must be encoded as a JSON string, every list (`OptionList`, `MemberList`, `SequenceList`, and `VariableCharacteristics.valuesList`) is an unescaped comma-separated string (CSV), and structured values such as arrays of objects or key-value maps have no native representation at all.

This creates avoidable fragility, payload overhead, variable explosion, and subtle concurrency bugs — especially when combined with optimistic concurrency control (`oldAttributeValue`), cryptographic data, or binary wire encodings such as [OCPP-over-CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md).

This white paper specifies a compact, backwards-compatible, and **wire-format-agnostic** (JSON and CBOR) extension to the OCPP v2.x Device Model:

- **Extended Data Types (`DataEnumType`)**: `Array`, `Object`, `Binary`, and `Any`, complementing standard OCPP v2.1 types.
- **Negotiated Native Value Encodings (`valueEncoding`)**: Clean opt-in selection between standard `OCPPString` (100 % backwards-compatible default), `NativeJSON`, and `NativeCBOR` across `SetVariables`, `GetVariables`, `NotifyReport`, and `NotifyEvent`.
- **Self-Describing Metadata (`VariableCharacteristics`)**: Native `valuesList` arrays, `itemDataType`, `nullable`, and optional compact `valueSchema` descriptions.
- **Semantic Compare-and-Swap & Structured Patch Operations**: Order-insensitive `MemberList` and canonical `Object` CAS checks (`oldAttributeValue` / `oldValueHash`), paired with `MergePatch` (RFC 7396), `JsonPatch` (RFC 6902), and set operations (`AddItems` / `RemoveItems`).
- **Capability Discovery on `DeviceDataCtrlr`**: Wire-format-agnostic read-only variables (`SupportedValueEncodings`, `SupportedDataTypes`, `SupportedPatchModes`, `SemanticCASSupported`, `NullResetSupported`, `MaxStructuredValueDepth`, `MaxStructuredValueBytes`) enabling safe client negotiation.

*Status*: Proposal / Draft 0.1 for discussion. Not yet implemented in `WWCP_OCPP`.


## Contents

1. [Motivation: Structural Quirks of the Standard Device Model](#1-motivation-structural-quirks-of-the-standard-device-model)
2. [Extended Data Types (`DataEnumType`)](#2-extended-data-types-dataenumtype)
3. [Wire Encodings and Backwards-Compatible Negotiation](#3-wire-encodings-and-backwards-compatible-negotiation)
4. [Self-Describing Metadata (`VariableCharacteristics`)](#4-self-describing-metadata-variablecharacteristics)
5. [Semantic CAS and Structured Patch Operations](#5-semantic-cas-and-structured-patch-operations)
6. [Capability Discovery on `DeviceDataCtrlr`](#6-capability-discovery-on-devicedatactrlr)
7. [Security and Interoperability Considerations](#7-security-and-interoperability-considerations)
8. [Examples on the Wire](#8-examples-on-the-wire)
9. [Phased Rollout and Test Criteria](#9-phased-rollout-and-test-criteria)
10. [Related White Papers and References](#10-related-white-papers-and-references)


## 1. Motivation: Structural Quirks of the Standard Device Model

Standard OCPP v2.0.1 and v2.1 require `SetVariableData.attributeValue`, `GetVariableResult.attributeValue`, `VariableAttribute.value`, `EventData.actualValue`, and `VariableCharacteristics.valuesList` to be UTF-8 strings (`"type": "string"`). In practice, this causes six recurring issues:

| Limitation in Standard OCPP v2.x | Concrete Operational Consequence |
|---|---|
| **Unescaped CSV lists** (`OptionList`, `MemberList`, `SequenceList`, `valuesList`) | No quoting or escaping rule exists. Values containing commas (X.500 distinguished names, URLs with query parameters, structured labels) break splitting; whitespace (`"a, b"` vs. `"a,b"`) and empty strings (`""` = empty list or single empty item?) are ambiguous. |
| **Stringly-typed primitives** (`boolean`, `integer`, `decimal`, `dateTime`) | Booleans and numbers are serialized as `"true"`, `"42"`, `"3.14"`, sacrificing wire-level type safety and forcing repeated text parsing/formatting on constrained devices. |
| **No native arrays or objects** | Controllers must either double-encode JSON inside a string (`"{\"mode\":\"Reconnect\",\"spread\":30}"`) — inflating payloads and breaking schema validation — or explode one cohesive record into many flat variables (`OnDNSChange`, `DNSMoveSpread`, `DNSMoveSettle`, `DNSMovesPerHour`, …). |
| **No `null` ("reset to default") value** | Resetting an optional override back to its inherited default must overload the empty string `""`, which collides with legitimate empty string values. |
| **Brittle string-level CAS** | With [Conditional Updates](SafeAndSecureDeviceModelUpdates.md#3-conditional-updates-optimistic-concurrency-control), `"ACID,BASE"` and `"BASE,ACID"` fail raw string comparison even though `MemberList` is unordered; JSON-in-string fails on harmless key reordering or whitespace differences. |
| **Impedance mismatch with OCPP-over-CBOR** | Even when the transport runs [OCPP-over-CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), Device Model payloads remain text strings and Base64 blobs instead of native CBOR arrays, maps, integers, booleans, Tag 1 timestamps, Tag 4 decimals, and `bstr` byte strings. |


## 2. Extended Data Types (`DataEnumType`)

Standard OCPP v2.1 defines eight `DataEnumType` values: `string`, `decimal`, `integer`, `dateTime`, `boolean`, `OptionList`, `SequenceList`, and `MemberList`.

This specification adds four wire-format-agnostic data types:

| Data Type | Semantics | Native JSON Representation | Native CBOR Representation | `OCPPString` Fallback |
|---|---|---|---|---|
| **`Array`** | Ordered list of homogeneous or heterogeneous values (primitives, nested arrays, or objects). | JSON array (`[...]`) | CBOR array (major type 4) | Compact JSON array string (`"[...]"`) |
| **`Object`** | Structured record / key-value map with **unique UTF-8 text-string keys** (ensuring lossless JSON ↔ CBOR round-trips). | JSON object (`{...}`) | CBOR map (major type 5, text keys only) | Compact JSON object string (`"{...}"`) |
| **`Binary`** | Arbitrary raw octet sequence (hashes, public key pins, DER certificates, nonces). | Base64url string without padding (RFC 4648 §5) | Native CBOR byte string (`bstr`, major type 2) | Base64url string without padding |
| **`Any`** | Any valid value from the shared JSON/CBOR value model (`string`, `boolean`, `integer`, `decimal`, `Array`, `Object`, `Binary`, or `null` if nullable). | Native JSON value | Native CBOR item | Compact JSON text |

> [!NOTE]
> **Optional synergy with Metrological CBOR (Tag 44252):** Implementations supporting [mCBOR](../MetrologicalCBOR/README.md) may additionally support a `Quantity` data type carrying an exact decimal value paired with its physical unit (CBOR Tag 44252 on CBOR transports, [Metrological Text Format](../MetrologicalCBOR/metrological-text.md) or `{"value": ..., "unit": ...}` on JSON transports).

### 2.1 Native Representation of Standard OCPP v2.1 Data Types

When native value encoding is negotiated (Section 3), the eight standard OCPP v2.1 data types map directly to native wire types instead of stringified text:

| Standard `DataEnumType` | `OCPPString` (Legacy) | `NativeJSON` | `NativeCBOR` |
|---|---|---|---|
| `string` | `"hello"` | `"hello"` | `tstr` (`"hello"`) |
| `boolean` | `"true"` / `"false"` | `true` / `false` | simple `true` / `false` |
| `integer` | `"42"` | `42` | `uint` / `nint` (major 0/1) |
| `decimal` | `"12.50"` | `12.5` (or string if scale preservation is required) | CBOR Tag 4 `decfrac` (`4([-2, 1250])`, float-free) |
| `dateTime` | `"2026-12-12T12:00:00Z"` | `"2026-12-12T12:00:00Z"` (RFC 3339) | CBOR Tag 1 (+ Tag 4 for sub-seconds) |
| `OptionList` | `"Reconnect"` | `"Reconnect"` (single selected option) | `tstr` (`"Reconnect"`) |
| `MemberList` | `"ACID,BASE"` | `["ACID", "BASE"]` (unordered set of unique strings) | CBOR array of unique `tstr` |
| `SequenceList` | `"NTS,NTP,Heartbeat"` | `["NTS", "NTP", "Heartbeat"]` (ordered list of strings) | CBOR array of `tstr` |

For any variable whose `VariableCharacteristics.nullable` is `true` (and when `DeviceDataCtrlr.NullResetSupported = true`), JSON `null` / CBOR `null` (simple value 22) explicitly means **"unset / revert to inherited default"**, cleanly separated from the empty string `""` or empty array `[]`.


## 3. Wire Encodings and Backwards-Compatible Negotiation

Standard OCPP v2.1 JSON schemas declare `attributeValue`, `value`, `actualValue`, and `valuesList` as `"type": "string"`. Sending native arrays, objects, booleans, or numbers to a strict legacy peer or validating OCPP proxy would fail schema validation. Therefore, **legacy string encoding always remains the unnegotiated default**.

### 3.1 Encoding Identifiers (`ValueEncoding`)

| Identifier | Meaning |
|---|---|
| `OCPPString` | **Default.** Standard OCPP v2.0.1 / v2.1 string and CSV encoding. New types (`Array`, `Object`, `Any`) are serialized as compact JSON strings; `Binary` uses Base64url. Fully compliant with official OCA JSON schemas. |
| `NativeJSON` | Native JSON values (`array`, `object`, `boolean`, `number`, `string`, `null`) carried directly in `attributeValue`, `oldAttributeValue`, `VariableAttribute.value`, `EventData.actualValue`, and `VariableCharacteristics.valuesList`. |
| `NativeCBOR` | Native CBOR values (arrays, text-keyed maps, integers, booleans, Tag 1 timestamps, Tag 4 decimals, `bstr` binary, `null`) over an `ocpp2.1cbor` transport. |
| `Native` *(request shorthand)* | Matches the active wire transport automatically: `NativeJSON` on JSON connections, `NativeCBOR` on CBOR connections. |

### 3.2 Request / Response Negotiation Rules

1. **Read operations (`GetVariablesRequest`, `GetBaseReportRequest`, `GetReportRequest`):**
   - Carry an optional top-level field `valueEncoding` (`"OCPPString"` | `"Native"` | `"NativeJSON"` | `"NativeCBOR"`, default `"OCPPString"`).
   - If omitted, the station **MUST** respond in `OCPPString` mode so standard CSMS implementations never receive unexpected non-string values.
   - If a client requests a native encoding that the station does not support, the station rejects the request (or falls back only if explicitly allowed; fail-closed with `NotSupported` is recommended).
2. **Write operations (`SetVariablesRequest`) — Postel's Law on receive:**
   - A station advertising `NativeJSON` or `NativeCBOR` **MUST** accept both native typed values **and** legacy `OCPPString` values in `SetVariableData.attributeValue` and `oldAttributeValue`.
   - Thus, a legacy CSMS sending `"true"` or `"ACID,BASE"` and a modern CSMS sending `true` or `["ACID", "BASE"]` can coexist seamlessly against the same station.
   - Type mismatches (e.g., sending a JSON object for an `integer` variable, or an integer `1` for a `boolean` variable) **MUST** be rejected with `Rejected` and `reasonCode = "InvalidValue"`.
3. **Asynchronous notifications (`NotifyReport`, `NotifyEvent`):**
   - `NotifyReport` inherits the `valueEncoding` requested by the triggering `GetBaseReportRequest` or `GetReportRequest`.
   - `NotifyEvent` defaults to `OCPPString` unless the CSMS opts in per connection or via a dedicated monitoring/session encoding setting.

### 3.3 Lossless Translation Across Mixed-Encoding Hops

In multi-hop architectures (`Charging Station --CBOR--> Local Controller --JSON--> CSMS`), a Local Controller translating between `ocpp2.1cbor` and `ocpp2.1` (JSON) applies deterministic, lossless rules:

- `NativeCBOR` ↔ `NativeJSON`: CBOR arrays ↔ JSON arrays; text-keyed CBOR maps ↔ JSON objects; CBOR `bstr` ↔ Base64url string (when variable `dataType = Binary`); Tag 1 ↔ RFC 3339 string; Tag 4 `decfrac` ↔ exact JSON decimal.
- `Native*` ↔ `OCPPString`: `MemberList` / `SequenceList` arrays ↔ CSV strings (provided no element contains a comma; otherwise translation fails closed with `EncodingError`); `Array` / `Object` ↔ compact JSON string; primitives ↔ canonical string form.
- For end-to-end signed messages ([Signed OCPP Messages](../SignedMessages/README.md)), intermediaries **MUST NOT** rewrite signed payloads; the signer chooses an encoding supported by the target node (discovered via `DeviceDataCtrlr.SupportedValueEncodings`).


## 4. Self-Describing Metadata (`VariableCharacteristics`)

In `NotifyReport` (`ReportData.variableCharacteristics`), standard OCPP v2.1 provides `dataType`, `unit`, `minLimit`, `maxLimit`, `maxElements`, `valuesList`, and `supportsMonitoring`. This specification extends `VariableCharacteristics` with three optional metadata fields and upgrades `valuesList` in native mode:

| Field | Type | Purpose |
|---|---|---|
| `valuesList` *(upgraded)* | `string` (`OCPPString`) or `Array<string>` (`Native*`) | Allowed enum values for `OptionList`, `MemberList`, and `SequenceList`. Eliminates CSV splitting ambiguities in native mode. |
| `itemDataType` *(new, optional)* | `DataEnumType` | Element data type for homogeneous `Array` variables (e.g., `Array` with `itemDataType: "Binary"` for a list of SHA-256 key pins). |
| `nullable` *(new, optional)* | `boolean` (default `false`) | Indicates whether `null` is accepted to clear an override and restore the variable's default value. |
| `valueSchema` *(new, optional)* | `Object` (`Native*`) or compact JSON string (`OCPPString`) | Compact JSON Schema (Draft 2020-12 subset) describing required keys, value ranges, patterns, and `"writeOnly": true` secret properties for `Object` / `Array` variables. Enables CSMS backends and local Web UIs to validate inputs and auto-generate configuration forms. |

Size and cardinality limits remain unified:
- `VariableCharacteristics.maxElements` (already in OCPP v2.1) bounds the element count of `MemberList`, `SequenceList`, `Array`, and the key count of `Object`.
- `VariableCharacteristics.maxLimit` (for `string`, `Binary`, `Array`, `Object`) or `DeviceDataCtrlr.MaxStructuredValueBytes` bounds the maximum serialized byte length.


## 5. Semantic CAS and Structured Patch Operations

Structured values unlock two major improvements directly complementing [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md):

### 5.1 Semantic Compare-and-Swap (`oldAttributeValue` and `oldValueHash`)

When `DeviceDataCtrlr.SemanticCASSupported = true`, conditional updates evaluate equality **by data-type semantics** rather than raw wire bytes:

| `DataEnumType` | Semantic Equality Rule |
|---|---|
| `MemberList` | **Set equality** (element order and whitespace around commas ignored). `["ACID", "BASE"]` equals `["BASE", "ACID"]` and `"BASE, ACID"`. |
| `SequenceList`, `Array` | **Ordered element-by-element equality** (applied recursively to nested values). |
| `Object` | **Structural equality** independent of key order and whitespace — equivalent to byte equality of [RFC 8785 (JCS)](https://datatracker.ietf.org/doc/html/rfc8785) canonical JSON or [RFC 8949 §4.2.1](https://datatracker.ietf.org/doc/html/rfc8949#section-4.2.1) Core Deterministic CBOR. |
| `decimal` | **Exact numeric equality** (`12.5` equals `12.50`, unless a variable explicitly requires scale-sensitive comparison). |
| `dateTime` | **Instant equality** (`"2026-12-12T12:00:00Z"` equals `"2026-12-12T13:00:00+01:00"` and CBOR `1(1797076800)`). |
| `Binary` | **Raw octet equality** (independent of JSON Base64url vs. CBOR `bstr` encoding). |

**Optional `oldValueHash` on `SetVariableData`:**
For large `Object` or `Array` variables (or `WriteOnly` values), repeating the entire previous value inside `oldAttributeValue` wastes bandwidth. A caller may alternatively supply `oldValueHash` (a SHA-256 digest over the canonical RFC 8785 JCS or RFC 8949 deterministic CBOR representation, tagged with its canonicalization algorithm, e.g., `"jcs-sha256:<base64url>"` or `"dcbor-sha256:<base64url>"`), yielding HTTP `ETag`-style conditional writes.

### 5.2 Structured Patch and Set Operations (`patchMode`)

Replacing an entire `Object` or `Array` on every minor tweak forces read-modify-write loops and increases merge conflicts in multi-actor environments. `SetVariableData` adds an optional `patchMode` field:

| `patchMode` | Applicable Types | Semantics |
|---|---|---|
| `Replace` *(default)* | All | Replaces the entire variable value (standard OCPP behavior). |
| `MergePatch` | `Object` | Applies [RFC 7396 JSON Merge Patch](https://datatracker.ietf.org/doc/html/rfc7396): specified keys are updated/merged recursively, `null` deletes an optional key (reverting it to default), omitted keys remain untouched. |
| `JsonPatch` | `Object`, `Array` | Applies an [RFC 6902 JSON Patch](https://datatracker.ietf.org/doc/html/rfc6902) operation array (`add`, `remove`, `replace`, `test`), evaluated atomically. |
| `AddItems` | `MemberList`, `SequenceList`, `Array` | Appends/inserts elements from `attributeValue` (an array of items). For `MemberList`, duplicates are idempotently ignored. |
| `RemoveItems` | `MemberList`, `SequenceList`, `Array` | Removes matching elements listed in `attributeValue` (idempotent if already absent). |

**Execution order with CAS and transactions:**
1. Authorization (RBAC / signer role) is checked first (no unauthorized oracle).
2. `oldAttributeValue` / `oldValueHash` is verified against the **pre-patch** current value.
3. The patch is computed in memory on a copy of the current value.
4. The **resulting** value is validated against `DataType`, `maxElements`, `MaxStructuredValueDepth`, `MaxStructuredValueBytes`, `valueSchema`, and domain invariants.
5. Under `ACID` or `BASE`, any failure rolls back the entire transaction cleanly with `Rolledback`.


## 6. Capability Discovery on `DeviceDataCtrlr`

Following the convention established in [Safe & Secure OCPP v2.x Device Model Updates §7.4](SafeAndSecureDeviceModelUpdates.md#74-capability-discovery-on-devicedatactrlr), all capabilities in this specification are advertised as **read-only (`ReadOnly`)** variables on the standard **`DeviceDataCtrlr`** component. Every variable name is intentionally wire-format-agnostic so it applies identically across JSON and CBOR transports:

| Variable Name | `DataType` | Mutability | Example Value (`OCPPString` / `Native*`) | Description |
|---|---|---|---|---|
| `SupportedValueEncodings` | `MemberList` | `ReadOnly` | `"OCPPString,NativeJSON,NativeCBOR"` / `["OCPPString", "NativeJSON", "NativeCBOR"]` | Value encodings supported by this node. Absence implies `OCPPString` only. |
| `SupportedDataTypes` | `MemberList` | `ReadOnly` | `"string,decimal,integer,dateTime,boolean,OptionList,SequenceList,MemberList,Array,Object,Binary"` | `DataEnumType` values supported by this node beyond (or including) the standard OCPP 2.1 set. |
| `SupportedPatchModes` | `MemberList` | `ReadOnly` | `"Replace,MergePatch,SetAddRemove"` | `patchMode` values accepted on `SetVariableData`. Absence implies `Replace` only. (`SetAddRemove` covers both `AddItems` and `RemoveItems`.) |
| `SemanticCASSupported` | `boolean` | `ReadOnly` | `"true"` / `true` | `true` when `oldAttributeValue` (and optional `oldValueHash`) compares `MemberList`, `Object`, `decimal`, `dateTime`, and `Binary` semantically rather than by raw string equality. |
| `NullResetSupported` | `boolean` | `ReadOnly` | `"true"` / `true` | `true` when `null` is supported to reset `nullable` variables to their defaults. |
| `MaxStructuredValueDepth` | `integer` | `ReadOnly` | `"16"` / `16` | Maximum allowed container nesting depth for structured values — applies identically to **both** JSON arrays/objects and CBOR arrays/maps. Values exceeding this depth are rejected with `InvalidValue`. |
| `MaxStructuredValueBytes` | `integer` | `ReadOnly` | `"16384"` / `16384` | Maximum serialized byte length of a structured value (UTF-8 bytes in JSON or encoded bytes in CBOR), complementing standard `ConfigurationValueSize` / `ReportingValueSize` / `ValueSize`. |

### Self-Upgrading Discovery Workflow

1. A CSMS sends a standard `GetVariablesRequest` (default `OCPPString` mode) for `DeviceDataCtrlr.SupportedValueEncodings` (or discovers all variables via `GetBaseReport`). Even a legacy station answers cleanly (`UnknownVariable` → stick to standard `OCPPString`).
2. Once the CSMS sees `NativeJSON` or `NativeCBOR` in `SupportedValueEncodings`, it may send subsequent `GetVariables` / `GetBaseReport` requests with `"valueEncoding": "Native"` — from that point on, even `DeviceDataCtrlr` itself returns native arrays, booleans, and integers.


## 7. Security and Interoperability Considerations

1. **Container-Depth and Memory-Exhaustion DoS:**
   - Deeply nested structures (`[[[[...]]]]` in JSON or nested major-type-4/5 headers in CBOR) can trigger stack overflows or quadratic parsing cost. Decoders **MUST** enforce `MaxStructuredValueDepth` (recommended default: `8`–`16`), `MaxStructuredValueBytes`, and `VariableCharacteristics.maxElements` **during streaming decode**, before full object graph allocation.
   - Indefinite-length CBOR containers (`0x9F` / `0xBF`) **SHOULD** be rejected in deterministic/signed contexts and strictly bounded by the same byte and depth limits.
2. **Duplicate Object / Map Keys:**
   - Neither JSON parsers nor CBOR decoders may silently apply "last key wins" or "first key wins" on duplicate keys — doing so creates classic signature-vs-runtime differential vulnerabilities and breaks semantic CAS. Structured values containing duplicate keys **MUST** be rejected with `Rejected` (`InvalidValue`).
3. **Non-String CBOR Map Keys:**
   - `Object` variables restrict CBOR map keys to UTF-8 text strings (major type 3) so every valid `Object` value round-trips cleanly between CBOR and JSON. Maps with integer or binary keys on an `Object` variable **MUST** be rejected unless explicitly defined by a CBOR-only binary schema.
4. **Numeric Precision (`decimal` vs. IEEE 754 Floats):**
   - Implementations **MUST NOT** pass `decimal` Device Model values through IEEE 754 binary64 `double` during CAS comparison or storage (preventing `0.1 + 0.2 != 0.3` drift). Use exact decimal parsing in JSON and CBOR Tag 4 (`decfrac`) in CBOR.
5. **Secrets and `WriteOnly` Fields Inside `Object`:**
   - Mixing public configuration fields and credentials inside the same `Object` complicates access control and redaction.
   - **Recommendation:** Keep secrets in dedicated `WriteOnly` variables (such as `OCPPPeerController.BasicAuthPassword`). Where an `Object` must contain a secret property, mark that property `"writeOnly": true` in `valueSchema`, **never** echo it in `GetVariables` / `NotifyReport` / error messages, and evaluate authorization before CAS (`NotAuthorized` before `ValueChanged`, preventing oracle probes; see [SafeAndSecureDeviceModelUpdates.md §8](SafeAndSecureDeviceModelUpdates.md#8-security-considerations)).
6. **Strict-Schema Middleboxes:**
   - A Local Controller or third-party OCPP gateway validating messages against the official OCA JSON schema will reject non-string `attributeValue` fields unless upgraded. Keeping `OCPPString` as the default ensures zero regressions for unmodified infrastructure.


## 8. Examples on the Wire

### 8.1 Capability Discovery (`GetVariables` with `valueEncoding: "Native"`)

**Request (JSON):**
```json
{
  "valueEncoding": "Native",
  "getVariableData": [
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SupportedValueEncodings" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SupportedDataTypes" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SupportedPatchModes" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SemanticCASSupported" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "MaxStructuredValueDepth" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "MaxStructuredValueBytes" } }
  ]
}
```

**Response (JSON, `NativeJSON`):**
```json
{
  "getVariableResult": [
    {
      "attributeStatus": "Accepted",
      "attributeValue": ["OCPPString", "NativeJSON", "NativeCBOR"],
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "SupportedValueEncodings" }
    },
    {
      "attributeStatus": "Accepted",
      "attributeValue": ["string", "decimal", "integer", "dateTime", "boolean", "OptionList", "SequenceList", "MemberList", "Array", "Object", "Binary"],
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "SupportedDataTypes" }
    },
    {
      "attributeStatus": "Accepted",
      "attributeValue": ["Replace", "MergePatch", "SetAddRemove"],
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "SupportedPatchModes" }
    },
    {
      "attributeStatus": "Accepted",
      "attributeValue": true,
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "SemanticCASSupported" }
    },
    {
      "attributeStatus": "Accepted",
      "attributeValue": 16,
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "MaxStructuredValueDepth" }
    },
    {
      "attributeStatus": "Accepted",
      "attributeValue": 16384,
      "component": { "name": "DeviceDataCtrlr" },
      "variable": { "name": "MaxStructuredValueBytes" }
    }
  ]
}
```

### 8.2 Structured `Object` Update with `MergePatch` and `null` Reset

Instead of writing four separate flat variables (`OnDNSChange`, `DNSMoveSpread`, `DNSMoveSettle`, `DNSMovesPerHour`) with `""` as a magic reset token, a single structured `DNSChanges` `Object` variable is updated atomically:

```json
{
  "dataConsistencyModel": "ACID",
  "setVariableData": [
    {
      "component": { "name": "OCPPPeerController", "instance": "csms-new" },
      "variable":  { "name": "DNSChanges" },
      "patchMode": "MergePatch",
      "oldAttributeValue": {
        "onDNSChange": "MoveOnRemoval",
        "moveSpread": 60,
        "settle": 300,
        "maxMovesPerHour": 3
      },
      "attributeValue": {
        "onDNSChange": "Reconnect",
        "moveSpread": null
      }
    }
  ]
}
```

Here, `"onDNSChange"` switches to `"Reconnect"`, `"moveSpread": null` cleanly reverts the spread override to the node's default, and `"settle"` / `"maxMovesPerHour"` remain untouched — protected by semantic CAS regardless of key order.

### 8.3 Adding a Binary Key Pin with `AddItems` Over OCPP-over-CBOR

In `NativeCBOR` diagnostic notation, appending a raw 32-byte SHA-256 certificate pin to an `Array` (`itemDataType: "Binary"`) requires zero Base64 encoding and preserves any pins added concurrently by another actor:

```cbor-diag
{
  "dataConsistencyModel": "ACID",
  "setVariableData": [
    {
      "component": { "name": "TLSClientController", "instance": "csms-primary" },
      "variable":  { "name": "ServerKeyPins" },
      "patchMode": "AddItems",
      "attributeValue": [
        h'9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
      ]
    }
  ]
}
```


## 9. Phased Rollout and Test Criteria

### 9.1 Phased Implementation Roadmap

- **Phase 1 — Typed & Structured Values + Discovery:**
  - Extend `DataTypes` with `Array`, `Object`, `Binary`, `Any`.
  - Support polymorphic `attributeValue` / `oldAttributeValue` / `VariableAttribute.value` / `valuesList` in JSON and CBOR codecs while keeping `OCPPString` as default.
  - Add `valueEncoding` to `GetVariablesRequest`, `GetBaseReportRequest`, and `GetReportRequest`.
  - Advertise the seven capability variables on `DeviceDataCtrlr` and enforce `MaxStructuredValueDepth`, `MaxStructuredValueBytes`, `maxElements`, and duplicate-key rejection in the decoders.
- **Phase 2 — Semantic CAS, Patches & Schema Metadata:**
  - Implement semantic CAS comparison (unordered `MemberList`, RFC 8785 JCS / RFC 8949 deterministic CBOR for `Object`, numeric `decimal`, instant `dateTime`, raw `Binary`) and optional `oldValueHash`.
  - Implement `patchMode` (`MergePatch`, `JsonPatch`, `AddItems`, `RemoveItems`) integrated into `VariableConfig.SetAsync` and `ISetVariablesSource` `ACID`/`BASE` transactions.
  - Add `itemDataType`, `nullable`, and `valueSchema` to `VariableCharacteristics`.

### 9.2 Conformance Test Criteria

| ID | Phase | Scenario | Expected Result |
|---|---|---|---|
| **SV1** | P1 | `GetVariables` without `valueEncoding` on `MemberList`, `boolean`, `integer`, and `Object` variables. | All returned as standard `OCPPString` values (100 % legacy OCPP 2.1 compatible). |
| **SV2** | P1 | `GetVariables` with `valueEncoding: "Native"` over JSON and over CBOR (`ocpp2.1cbor`). | `MemberList` as array, `boolean`/`integer` as native primitives, `Binary` as Base64url (JSON) / `bstr` (CBOR), `dateTime` as RFC 3339 (JSON) / Tag 1 (CBOR). |
| **SV3** | P1 | `SetVariables` sending legacy `"true"` and `"ACID,BASE"` alongside native `true` and `["ACID", "BASE"]`. | Both accepted when station supports native encoding; mismatched type (e.g., object for `integer`) rejected with `InvalidValue`. |
| **SV4** | P1 | `Array` / `Object` containing commas, quotes, and Unicode inside elements (e.g., X.500 DN). | Round-trips losslessly in `NativeJSON` and `NativeCBOR` without CSV corruption. |
| **SV5** | P1 | Value exceeding `MaxStructuredValueDepth` or `MaxStructuredValueBytes`, or containing duplicate object/map keys (JSON & CBOR). | Rejected with `InvalidValue` before applying any state change. |
| **SV6** | P1 | `GetVariables` on all 7 `DeviceDataCtrlr` capability variables (both `OCPPString` and `Native`), plus write attempt. | All 7 return accurate capabilities; `SetVariables` rejected with `ReadOnly`. |
| **SV7** | P2 | Semantic CAS (`oldAttributeValue`) with reordered `MemberList` (`["BASE","ACID"]` vs. `["ACID","BASE"]`) and reordered `Object` keys. | Matches and succeeds (`Accepted`); genuinely changed value fails with `ValueChanged`. |
| **SV8** | P2 | `patchMode: "MergePatch"` updating one key and resetting another key with `null` on a `nullable` field. | Target key updated, `null` key reverted to default, untouched keys preserved. |
| **SV9** | P2 | `patchMode: "AddItems"` / `"RemoveItems"` on `MemberList` and `Array` combined with `ACID` rollback on sibling failure. | Succeeds idempotently on valid transaction; completely rolled back (`Rolledback`) if sibling fails. |
| **SV10** | P2 | Mixed-hop forwarding `CS --NativeCBOR--> LC --NativeJSON--> CSMS` and `CS --NativeCBOR--> LC --OCPPString--> CSMS`. | Lossless translation for representable types; fail-closed (`EncodingError`) if CSV cannot safely encode an element containing a comma. |


## 10. Related White Papers and References

- [Advanced OCPP v2.x Device Model (Overview)](README.md) — Summary of OCPP v2.x Device Model limitations and companion specifications.
- [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md) — Transactional consistency models (`ACID` / `BASE`), conditional updates (`oldAttributeValue`), recursive transactions, and `DeviceDataCtrlr` transactional capability discovery.
- [Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](RoleBasedDeviceModelAccess.md) — Role-based authorization across Device Model operations, privileged secret reading (`systemadmin` / `ReadSecrets`), and `WriteOnly` vs. `IsSecret` semantics.
- [OCPP over CBOR and Metrological CBOR (mCBOR)](../MetrologicalCBOR/OCPP-over-CBOR.md) — CBOR transport binding, Tag 1 timestamps, Tag 4 decimals, `bstr` binary fields, and COSE mixed-hop forwarding.
- [Metrological CBOR (Tag 44252)](../MetrologicalCBOR/README.md) & [Metrological Text Format](../MetrologicalCBOR/metrological-text.md) — Exact unit-safe physical quantities and lossless JSON ↔ CBOR conversion.
- [Signed OCPP Messages and Signer Roles](../SignedMessages/README.md) — Per-entry authorization and end-to-end JWS/COSE signing.
- [RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format](https://datatracker.ietf.org/doc/html/rfc8259)
- [RFC 8949 — Concise Binary Object Representation (CBOR)](https://datatracker.ietf.org/doc/html/rfc8949) (Section 4.2.1: Core Deterministic Encoding)
- [RFC 8785 — JSON Canonicalization Scheme (JCS)](https://datatracker.ietf.org/doc/html/rfc8785)
- [RFC 7396 — JSON Merge Patch](https://datatracker.ietf.org/doc/html/rfc7396)
- [RFC 6902 — JavaScript Object Notation (JSON) Patch](https://datatracker.ietf.org/doc/html/rfc6902)
- Open Charge Alliance, *OCPP 2.1 Edition 2, Part 2 — Specification* (Device Model & `DeviceDataCtrlr`).
