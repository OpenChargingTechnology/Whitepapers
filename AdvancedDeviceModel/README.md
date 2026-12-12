# Advanced OCPP v2.x Device Model

The [Open Charge Point Protocol (OCPP)](https://openchargealliance.org/protocols/open-charge-point-protocol/) v2.0.1 and v2.1 **Device Model** was a major architectural leap over the flat key-value configuration table of OCPP 1.6. Yet real-world deployment in multi-actor, regulated, and security-critical EV charging infrastructure has exposed structural limitations and design flaws in both **how Device Model updates are executed** and **how Device Model values are represented on the wire**.

This directory collects companion specifications that modernize the OCPP v2.x Device Model while remaining strictly backwards-compatible with standard OCPP v2.0.1 / v2.1 peers and discoverable via standard `DeviceDataCtrlr` capabilities.


## 1. The OCPP v2.x Device Model at a Glance

In OCPP v2.0.1 and v2.1, every manageable aspect of a Charging Station (or Local Controller) is addressed by a three-level hierarchy:

```text
Component (name, optional instance, optional evse { id, connectorId })
  └── Variable (name, optional instance)
        ├── Characteristics (dataType, unit, minLimit, maxLimit, maxElements, valuesList, supportsMonitoring)
        └── Attributes (Actual, Target, MinSet, MaxSet — each with value, mutability, persistent, constant)
```

Operators inspect and mutate this model via `GetBaseReport`, `GetReport` (`NotifyReport`), `GetVariables`, `SetVariables`, and monitoring notifications (`NotifyEvent`). Separating logical controllers (`SecurityCtrlr`, `ClockCtrlr`, `DeviceDataCtrlr`, `OCPPCommCtrlr`, …) from physical hardware (`EVSE`, `Connector`, `FiscalMeter`, …) gives operators a uniform, introspectable management plane.


## 2. Structural Limitations and Design Flaws

Despite that solid foundation, the official OCPP v2.x Device Model inherits several assumptions from single-CSMS, text-only OCPP 1.6 designs that create operational, security, and interoperability hazards in modern charging networks:

### 2.1 Execution, Concurrency, and Transactional Flaws

- **No atomicity or rollback in `SetVariables`:** A `SetVariablesRequest` may bundle dozens of entries, yet OCPP defines no all-or-nothing transaction semantics. A partial failure leaves coupled security or networking settings (e.g., DNS transport + TLS pins, peer URL + credentials, NTP quorum + server list) in an illegal or insecure half-applied state.
- **Undefined dependency ordering:** Array order in `setVariableData` is not a dependency contract, making coupled multi-variable updates order-sensitive and brittle.
- **No optimistic concurrency control (Compare-and-Swap):** Every `SetVariable` entry is an unconditional overwrite. In modern multi-actor environments — primary CSMS, migrating successor CSMS, Local Controllers, technician Web UIs, and autonomous *Trust on First Use (TOFU)* / SSHFP mechanisms — concurrent *read → modify → write* sequences silently clobber each other (*lost updates*).
- **No atomic component instance lifecycle:** Standard OCPP has no `CreateComponentInstance` or `DeleteComponentInstance` RPC. Creating a multi-variable entity (such as a TLS DNS server, an SSH peer, or a successor CSMS peer) in sequential requests forces either invalid intermediate states or ad-hoc vendor workarounds.
- **No isolation, durability ordering, or atomic RBAC integration:** Standard OCPP specifies neither read isolation against in-flight updates, nor durable persistence before activation, nor whole-request refusal when an end-to-end signed request mixes permitted and unauthorized entries.

### 2.2 Data Representation and Typing Flaws

- **Everything is stringly-typed:** `SetVariableData.attributeValue`, `GetVariableResult.attributeValue`, `VariableAttribute.value`, and `EventData.actualValue` are unconditionally JSON strings — even for `boolean`, `integer`, `decimal`, and `dateTime` variables (`"true"`, `"42"`, `"3.14"`).
- **Unescaped CSV lists:** `OptionList`, `MemberList`, `SequenceList`, and `VariableCharacteristics.valuesList` are comma-separated strings without quoting or escaping rules. Values containing commas (X.500 DNs, URLs, structured labels), stray whitespace (`"a, b"` vs. `"a,b"`), or empty lists (`""`) are inherently ambiguous.
- **No native arrays, objects, or binary values:** Structured configuration records must either be double-encoded as JSON-inside-a-string (breaking schema validation, inflating payload sizes, and defeating clean diffs) or flattened into an explosion of loosely coupled scalar variables. Binary cryptographic artifacts (hashes, key pins, certificates) must be Base64-wrapped text even over binary transports.
- **No `null` ("reset to default") semantics:** Clearing an optional override back to an inherited default has to overload the empty string `""`, colliding with valid empty string values.
- **Brittle string-level equality and no partial updates:** Raw string comparisons break conditional updates whenever an unordered `MemberList` is reordered (`"ACID,BASE"` vs. `"BASE,ACID"`) or a JSON-in-string changes key order or whitespace. Updating a single element of a list or record requires replacing the entire value.
- **Impedance mismatch with OCPP-over-CBOR:** Over [OCPP-over-CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), keeping Device Model values as UTF-8 strings and CSV throws away native CBOR arrays, maps, integers, booleans, Tag 1 timestamps, Tag 4 exact decimals, and `bstr` byte strings.


### 2.3 Access Control and Role-Separation Flaws

- **Static, actor-blind mutability:** Standard OCPP only knows a single global `mutability` (`ReadOnly`, `ReadWrite`, `WriteOnly`) per variable regardless of *who* is calling. Every connected CSMS receives the same all-or-nothing access to display settings, power limits, fiscal meters, TLS trust anchors, and credentials.
- **No separation between CPO / CSMS, installer, support, and owner (`systemadmin`):** If a variable is `ReadWrite` so an installer can commission electrical or metrological settings, the CSMS can silently alter it too; conversely, `WriteOnly` hides passwords and shared secrets even from the station's owner (`systemadmin`) during recovery or audit.
- **Unfiltered inventory dumps:** `GetBaseReport` and `GetReport` return the entire Device Model inventory without filtering out sensitive components that a limited role (e.g., support or third-party operator) is not authorized to see.


## 3. Specifications in This Directory

| White Paper | Focus | Status |
|---|---|---|
| **[Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md)** | Atomic transactions (`ACID` / `BASE`), conditional updates (`oldAttributeValue` CAS), atomic instance lifecycle (`INewInstancesSource`), recursive transactions, RBAC/signing integration, and transactional `DeviceDataCtrlr` discovery. | Draft 0.2 — Layer 1 implemented & tested in `WWCP_OCPP` & `WWCP_Node` |
| **[Structured & Typed Values for the OCPP v2.x Device Model](StructuredDeviceModelValues.md)** | Wire-format-agnostic `Array`, `Object`, `Binary`, and `Any` data types, negotiated `OCPPString` / `NativeJSON` / `NativeCBOR` encodings, self-describing `VariableCharacteristics` (`valueSchema`, `nullable`, `itemDataType`), semantic CAS (`oldValueHash`), structured patch operations (`MergePatch`, `JsonPatch`, `AddItems`, `RemoveItems`), and value-capability discovery on `DeviceDataCtrlr`. | Draft 0.1 — Proposal |
| **[Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](RoleBasedDeviceModelAccess.md)** | Applying the unified `WWCP_Node` role and permission model (`systemadmin`, `installer`, `cpo`, `support`, `viewer`, `ReadSecrets`) to every Device Model operation, four-layer decision chain, privileged secret reading, per-entry report/monitoring filtering, real code examples, and variable-level RBAC extensions. | Draft 0.1 — Core model implemented & tested; §8 extensions proposed |

### 3.1 [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md)

Addresses the **execution, concurrency, and security** flaws of `SetVariables`:
- Adds optimistic concurrency control (`oldAttributeValue`) with `WriteOnly` secret redaction and oracle-free authorization ordering (`NotAuthorized` before `ValueChanged`).
- Introduces explicit consistency models (`IndependentRequests`, `BASE`, `ACID`) with dependency-ordered execution, request-scoped instance stand-ins, durable commit ordering, and `Rolledback` status reporting.
- Defines Layer 2 extensions for cross-subsystem Two-Phase Commit (`ITransactionalVariablesSource`) and structured, recursive `transactions[]`.
- Advertises transactional capabilities dynamically on `DeviceDataCtrlr` (`ConditionalUpdatesSupported`, `SupportedConsistencyModels`, `TransactionScope`, `TransactionalComponents`, `RecursiveTransactionsSupported`, `MaxTransactionDepth`).

### 3.2 [Structured & Typed Values for the OCPP v2.x Device Model](StructuredDeviceModelValues.md)

Addresses the **data model, typing, and wire-encoding** flaws across `SetVariables`, `GetVariables`, `NotifyReport`, and `NotifyEvent`:
- Extends `DataEnumType` with `Array`, `Object`, `Binary`, and `Any`, and upgrades standard OCPP v2.1 primitives and lists to native JSON/CBOR types when negotiated via `valueEncoding`.
- Keeps `OCPPString` as the unnegotiated default for 100 % compatibility with strict OCPP v2.1 schemas and middleboxes, while applying Postel's Law on `SetVariables`.
- Pairs naturally with transactional updates through **semantic CAS** (order-insensitive `MemberList`, canonical RFC 8785 JCS / RFC 8949 deterministic CBOR `Object`, optional `oldValueHash`) and atomic **patch/set operations** (`MergePatch`, `JsonPatch`, `AddItems`, `RemoveItems`).
- Advertises value capabilities and DoS bounds on `DeviceDataCtrlr` using wire-format-agnostic names (`SupportedValueEncodings`, `SupportedDataTypes`, `SupportedPatchModes`, `SemanticCASSupported`, `NullResetSupported`, `MaxStructuredValueDepth`, `MaxStructuredValueBytes`).


### 3.3 [Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](RoleBasedDeviceModelAccess.md)

Addresses the **access-control, role-separation, and secret-handling** flaws across OCPP messages, local Web UI, and SSH CLI:
- Reuses one unified `resource:operation` permission vocabulary (`systemadmin`, `installer`, `cpo`, `support`, `viewer`, `ReadSecrets`) across all node interfaces.
- Documents the four-layer decision chain (connection gate → fine-grained policy table → component/variable resource RBAC → variable mutability & `IsSecret` gate) already implemented in `WWCP_Core`, `WWCP_Node`, `WWCP_OCPP`, `ChargingStation`, and `LocalController`.
- Covers privileged secret reading (`systemadmin` and dual-control `ReadSecrets`), installer-vs.-CPO separation (`SampledDataCtrlr` / `meters`, `power`, `calibration`), per-entry report/monitoring filtering, and next-step extensions (variable-level resources, `effectiveMutability`, and `DeviceDataCtrlr` RBAC discovery).


## 4. Shared Design Principles

All three specifications follow four common principles:

1. **Zero breaking changes for standard OCPP v2.0.1 / v2.1 peers:** Unextended requests default to `IndependentRequests` and `OCPPString`.
2. **Self-discovery via standard `DeviceDataCtrlr`:** Every extension is advertised through read-only variables on `DeviceDataCtrlr`, queryable with ordinary `GetVariables` or `GetBaseReport` calls.
3. **Wire-format agnosticism (JSON and CBOR):** Every data type, capability name, security bound, and canonicalization rule is defined cleanly for both OCPP-J (JSON) and [OCPP-over-CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md).
4. **Security by design:** Fail-closed authorization before precondition checks, atomic rollback on partial failure, strict container depth/size limits, and duplicate-key rejection protect charging infrastructure against both misconfiguration and active attack.
