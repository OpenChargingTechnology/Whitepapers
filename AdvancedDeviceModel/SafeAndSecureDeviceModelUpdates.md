White Paper

# Safe & Secure OCPP v2.x Device Model Updates

*Draft 0.2, 2026-12-11.*

The [Open Charge Point Protocol (OCPP)](https://openchargealliance.org/protocols/open-charge-point-protocol/) v2.0.1 and v2.1 Device Model replaces the flat key-value list of OCPP 1.6 with a structured hierarchy of components, instances, variables, and attributes. Its write operation, `SetVariables`, allows a Charging Station Management System (CSMS) to submit multiple variable updates in a single request. However, standard OCPP v2.x defines **no transactional semantics**, **no deterministic dependency ordering**, **no optimistic concurrency control**, and **no atomic instance lifecycle** across the entries of a `SetVariablesRequest`.

In modern charging infrastructure — where a charging station or Local Controller is managed concurrently by a primary CSMS, a migrating successor CSMS, local energy management controllers, technician interfaces, and autonomous mechanisms such as *Trust on First Use (TOFU)* — unconditional, non-atomic writes create real operational and cybersecurity hazards: half-applied security configurations, lost updates, order-dependent failures, and permanent remote self-lockout.

This white paper specifies extensions to OCPP v2.x `SetVariables` that make Device Model updates **safe**, **atomic**, **concurrency-aware**, and **compatible with end-to-end signed authorization**:

- **Conditional Updates (`oldAttributeValue`)**: Compare-and-Swap (CAS) / optimistic concurrency control analogous to HTTP `If-Match`, preventing unintended overwrites in multi-actor environments.
- **Transactional Consistency Models (`dataConsistencyModel`)**: Explicit request-level selection between `IndependentRequests` (standard OCPP), `BASE` (scoped atomicity per logical consistency unit), and `ACID` (all-or-nothing atomic transactions with rollback, dependency ordering, and durable persistence).
- **Dynamic Component Instance Lifecycle**: Atomic creation and removal of component instances within a single `SetVariablesRequest` via request-scoped stand-ins, eliminating insecure intermediate states.
- **Extended Status Reporting**: Machine-readable `Rolledback`, `DatabaseTransactionFailed`, and `SecurityAccessViolation` statuses alongside structured `StatusInfo.reasonCode` values (`ValueChanged`, `NotAuthorized`, `CSMSUnreachable`, `NTSKEUnreachable`).
- **Structured, Recursive Transactions *(Extended Concept)***: A composable, nested transaction model built directly on top of the flat model, supporting explicit sequential/parallel execution, cross-subsystem Two-Phase Commit (2PC), and savepoint error-handling policies.

All statements about *the reference implementation* refer to the open source C# implementation in [WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) and [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node), where Layer 1 (`oldAttributeValue`, `dataConsistencyModel`, `Rolledback`, `ISetVariablesSource`, `INewInstancesSource`, and per-entry signature enforcement) is implemented and covered by automated end-to-end tests across DNS, NTS/NTP, SSH, TLS key pinning, and OCPP peer management.


## Contents

1. [Introduction and Problem Statement](#1-introduction-and-problem-statement)
2. [Design Principles and Layered Architecture](#2-design-principles-and-layered-architecture)
3. [Conditional Updates (Optimistic Concurrency Control)](#3-conditional-updates-optimistic-concurrency-control)
4. [Transactional Consistency Models (`dataConsistencyModel`)](#4-transactional-consistency-models-dataconsistencymodel)
5. [Station-Side Execution Pipeline and Coordination Architecture](#5-station-side-execution-pipeline-and-coordination-architecture)
6. [Extended Concept: Structured, Recursive Transactions](#6-extended-concept-structured-recursive-transactions)
7. [Protocol Specification, Schemas, and Status Codes](#7-protocol-specification-schemas-and-status-codes)
8. [Security Considerations](#8-security-considerations)
9. [Examples on the Wire](#9-examples-on-the-wire)
10. [Reference Implementation and Test Criteria](#10-reference-implementation-and-test-criteria)
11. [Related White Papers and References](#11-related-white-papers-and-references)


## 1. Introduction and Problem Statement

### 1.1 What OCPP v2.x `SetVariables` Defines — and Leaves Undefined

In OCPP v2.0.1 and v2.1 (Use Case B05 *Set Variables*), a CSMS modifies Device Model state by sending a `SetVariablesRequest` containing an array `setVariableData` of one or more `SetVariableDataType` entries (`component`, `variable`, `attributeValue`, optional `attributeType`). The Charging Station replies with a `SetVariablesResponse` containing a `setVariableResult` array reporting an individual `attributeStatus` (`Accepted`, `Rejected`, `UnknownComponent`, `UnknownVariable`, `NotSupportedAttributeType`, or `RebootRequired`) for each entry.

Sending multiple entries in a single JSON message saves round trips, but OCPP v2.x deliberately leaves the **cross-entry semantics** unspecified:

| Aspect | Standard OCPP v2.0.1 / v2.1 | Resulting Risk |
|---|---|---|
| **Atomicity** | No transaction or rollback semantics. Each entry succeeds or fails independently. | Partial configuration leaves the station in an inconsistent or insecure state. |
| **Execution order** | Array order is not guaranteed to define dependency resolution. | Coupled changes succeed or fail depending on incidental array order. |
| **Preconditions (CAS)** | Writes are unconditional overwrites; no expected previous value exists. | Concurrent writers silently overwrite each other (*lost updates*). |
| **Instance creation** | No `CreateComponentInstance` RPC; instances referenced before creation return `UnknownComponent`. | Multi-variable entities (DNS servers, NTP clients, SSH/OCPP peers) cannot be created atomically. |
| **Isolation** | No isolation guarantee between concurrent `SetVariables`, `GetVariables`, or local writes. | Readers observe torn state; concurrent writers interleave updates. |
| **Durability ordering** | No rule requiring durable persistence before activation or response. | Power loss leaves RAM and persistent storage diverged. |
| **Mixed authorization** | OCPP has no message-level RBAC; extensions checking per-entry rights must decide whether partial rejection is safe. | A partially authorized configuration bundle can apply half of a security transition. |

### 1.2 Why Modern Charging Stations Are Multi-Actor Distributed Systems

Classic OCPP assumed a single centralized CSMS acting as the sole writer of a charging station's configuration. That assumption no longer holds in modern EV charging architectures:

1. **Multi-homing and live CSMS migration**: During a migration ([CSMS Migration with EVQI Transport Extensions](../SecureConnections/CSMSMigration.md)), both an *old primary CSMS* and a *new successor CSMS* interact with the same station concurrently, modifying peer configuration, connection modes, and operational settings.
2. **Local Controllers and Energy Management Systems (EMS)**: A Local Controller sitting between stations and backends may manage site-wide networking, DNS/NTP proxying, Modbus energy meters, or power limits while the CSMS manages tariffs and authorizations.
3. **Local administrative interfaces**: Technicians and operators configure stations via a local Web UI, SSH console, or local configuration files — often while the CSMS is also running automated fleet reconciliation jobs.
4. **Protocol bridges**: Dual-stack nodes expose the same underlying settings through both OCPP 2.x Device Model variables and OCPP 1.6 `ChangeConfiguration` keys.
5. **Autonomous station mechanisms**: Features such as *Trust on First Use (TOFU)* certificate/host-key pinning ([Secure Name Resolution](../SecureDNS/README.md), [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md)), SSHFP record adoption ([SSHFP](../SecureDNS/SSHFP.md)), and automated certificate rotation mutate Device Model variables autonomously without a CSMS request.

Whenever two or more of these actors perform a *read → modify → write* sequence on overlapping variables, unconditional `SetVariables` writes are inherently unsafe.

### 1.3 Concrete Failure Modes in EV Charging Infrastructure

The following failure modes occur directly across the protocols specified in this repository:

- **Coupled security settings and illegal intermediate states**:
  - In [Secure Name Resolution](../SecureDNS/README.md), switching a `DNSServerController` from `UDP` to `TLS` and pinning its root CA (`RootPins`) fails if `RootPins` is applied before `Transport = TLS` (pins are forbidden on unencrypted transports). Conversely, creating a new TLS name server sequentially would force it to exist momentarily as clear-text `UDP` or without an `Address`.
  - In [CSMS Migration](../SecureConnections/CSMSMigration.md#44-why-atomic-device-model-updates-would-matter-here), rotating a peer's `Url` and `BasicAuthPassword` in two separate non-atomic steps causes the station to connect to the new URL with the old password (or vice versa) in the window between writes.
  - In [Secure Time Synchronization](../SecureTimeSync/README.md), raising `NTPClientGroupController.MinServers` while enabling additional `NTPClientController` servers fails if evaluated in the wrong order, and `MinInterval` / `MaxInterval` must move together to the same value.
  - In [Key Pins Specification](../SecureConnections/KeyPinsSpecification.md), `TLSClientController.ServerKeyPins` and `ServerKeyPinsVersion` are only meaningful together: updating pins without advancing the monotonic version breaks anti-rollback protection.
  - In [ISO 15118 via OCPP 2.1](../ISO15118ViaOCPP/README.md), changing protocol, TLS, fallback, and certificate policies in unrelated writes can leave an unsafe partial policy active.
- **Lost updates on scalar and list-valued variables**:
  - Two actors simultaneously append a server to `DNSClientController.Servers` (`"dns-1,dns-2"` → Actor A writes `"dns-1,dns-2,dns-a"`, Actor B writes `"dns-1,dns-2,dns-b"`). Without a conditional check, Actor B silently erases `dns-a`.
  - During a CSMS takeover, a successor attempts to switch `OCPPPeerController[csms-old].ConnectionMode` to `OnDemand` while another successor or local operator has already promoted a different primary.
  - A CSMS pushes a cached configuration snapshot, silently overwriting a certificate pin that the station just learned via TOFU or a repair an installer made on site.
- **Remote self-lockout (bricking)**:
  - A CSMS updates `DNSClientController` / `DNSServerController` to an unreachable resolver or an untrusted certificate pin. Because the existing OCPP WebSocket TCP connection remains open, the update appears to succeed — and the station silently loses the ability to reconnect days later, or loses all legal NTS-KE time servers required for EU MID billing.
- **Partial privilege application**:
  - A configurator whose signer role permits `configuration:edit` but not `dns:edit` submits a single `SetVariablesRequest` intended as one coherent change spanning both components. Without transactional integration with authorization, half of the bundle is applied while the other half is rejected.

### 1.4 Regulatory Context

Reliable, atomic, and auditable configuration management is directly tied to European cybersecurity and metrology requirements:

- **EU Radio Equipment Directive (RED) / [EN 18031](../RegulationsAndStandards/EN18031.md)** and **EU Cyber Resilience Act (CRA) / [EN 40000](../RegulationsAndStandards/EN40000.md)**: Require protecting network configuration and security controls against unauthorized modification, inconsistent states, and availability loss (self-lockout).
- **EU Measuring Instruments Directive (MID)**: Metrologically relevant configuration (such as legal time synchronization in [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md) and energy meter parameters in [Secure Modbus](../SecureModbus/README.md)) must never transition through an unverified or partially persisted state, and every modification must be durably recorded in the secure metrological log.


## 2. Design Principles and Layered Architecture

To keep the extensions practical for embedded charging stations while supporting complex enterprise workflows, the specification is organized into two strictly compatible layers:

```
┌───────────────────────────────────────────────────────────────────────────┐
│ Layer 2 (Extended Concept): Composable & Cross-Subsystem Transactions     │
│  • Recursive `transactions[]` groups (Sequential / Parallel)              │
│  • Explicit `onError` propagation (`RollbackGroup` / `RollbackParent` /   │
│    `Continue` savepoints)                                                 │
│  • Cross-source Two-Phase Commit (2PC) coordinator                        │
│  • Device Model capability discovery                                      │
├───────────────────────────────────────────────────────────────────────────┤
│ Layer 1 (Implemented in WWCP_OCPP & WWCP_Node): Core Atomic & CAS Updates │
│  • `SetVariableData.oldAttributeValue` (Compare-and-Swap / If-Match)      │
│  • `SetVariablesRequest.dataConsistencyModel` (`IndependentRequests`,     │
│    `BASE`, `ACID`)                                                        │
│  • `SetVariableStatus.Rolledback` + structured `StatusInfo.reasonCode`    │
│  • `ISetVariablesSource` (per-source atomicity & `BaseUnitOf`)            │
│  • `INewInstancesSource` (transient stand-ins for dynamic instances)      │
│  • `DeviceDataCtrlr` capability discovery (incl. `TransactionalComponents`)│
│  • Per-entry signature & RBAC integration (`SignedMessages`)              │
├───────────────────────────────────────────────────────────────────────────┤
│ Base Standard: OCPP v2.0.1 / v2.1 `SetVariables` (Use Case B05)           │
└───────────────────────────────────────────────────────────────────────────┘
```

Five core principles govern both layers:

1. **Backward compatibility by default**: A `SetVariablesRequest` omitting `dataConsistencyModel`, `oldAttributeValue`, and `transactions` executes with standard OCPP (`IndependentRequests`) semantics.
2. **Fail-closed safety on unsupported guarantees**: If a sender requests `ACID`, `BASE`, or `oldAttributeValue` and the station (or a target component) cannot honor the guarantee, the station **MUST refuse** the write rather than silently degrading to unconditional or non-atomic execution.
3. **Order independence within an atomic scope**: Inside an `ACID` or `BASE` unit, semantic dependency ordering is the station's responsibility, not a brittle burden on the CSMS's JSON array order.
4. **Validate and persist before activating**: All syntactic, authorization, CAS, cross-variable invariant, and liveness pre-flight checks — as well as durable persistence — MUST succeed before the new configuration becomes active in memory.
5. **Security checks precede state checks**: Message signature verification and per-entry RBAC authorization MUST run before any CAS comparison or component validation, preventing unauthorized callers from probing Device Model state.


## 3. Conditional Updates (Optimistic Concurrency Control)

### 3.1 Motivation: HTTP `If-Match` and Compare-and-Swap

In distributed systems, pessimistic locking across unreliable mobile links (where a CSMS acquires a lock on a charging station, edits settings, and releases the lock) is fragile: a dropped connection leaves the station locked until a lease expires.

Instead, this specification adopts **Optimistic Concurrency Control (OCC)** via per-variable **Compare-and-Swap (CAS)** semantics — directly analogous to HTTP conditional requests with `If-Match` ([RFC 9110 §13.1.1](https://datatracker.ietf.org/doc/html/rfc9110#section-13.1.1)):

1. The actor reads the current value of one or more variables via `GetVariables` or `GetReport` (or receives a `NotifyEvent` / `NotifyReport`).
2. The actor computes the desired new value(s).
3. The actor submits a `SetVariablesRequest` in which each conditional `SetVariableData` entry carries both the desired `attributeValue` and the expected current value in `oldAttributeValue`.
4. Atomically with respect to other writers, the station verifies that the current value of the target `(component, variable, attributeType)` still equals `oldAttributeValue`.
   - If it matches, the update proceeds.
   - If it differs, the station rejects the entry with `attributeStatus: "Rejected"` and `attributeStatusInfo.reasonCode: "ValueChanged"`. The actor then re-reads the current state, reconciles the conflict, and retries if appropriate.

### 3.2 Wire Representation

`SetVariableDataType` is extended with one optional string property:

| Property | Type | Cardinality | Description |
|---|---|---|---|
| `oldAttributeValue` | `string` (maxLength 2500, bounded by `ConfigurationValueSize`) | `0..1` (Optional) | Expected current value of the target variable attribute at the moment of execution. When omitted (`null` / absent), the update is unconditional (standard OCPP). |

In CBOR-encoded OCPP 2.1 messages, the same map key `"oldAttributeValue"` carries a CBOR text string (`tstr`).

### 3.3 Comparison Semantics and Edge Cases

Precise CAS behavior requires clear rules for edge cases:

1. **Omitted vs. empty string (`""`)**:
   - **Omitted** (`oldAttributeValue` absent): Unconditional write; no comparison is performed.
   - **Empty string (`""`)**: Conditional write that succeeds *only* if the variable's current attribute value is empty or unset (useful for "set only if not yet configured" semantics, analogous to `If-None-Match: *`).
2. **Value comparison and canonicalization**:
   - Comparison is performed as an **exact string comparison** against the canonical representation that `GetVariables` returns for that `(component, variable, attributeType)`.
   - For structured string types (such as comma-separated `MemberList` / `SequenceList` variables like `DNSClientController.Servers` or `SSHPeerController.Peers`), senders SHOULD pass back the exact string returned by `GetVariables` rather than reformatting whitespace or case.
3. **Newly created component instances**:
   - For a component instance being created within the same request (Section 4.5), there is no prior value on the station; its effective prior value is `""`. Supplying a non-empty `oldAttributeValue` for a newly created instance MUST be rejected with `reasonCode: "ValueChanged"`.
4. **Write-Only and Secret Variables (`Mutability = WriteOnly`)**:
   - A caller that knows a previous secret (e.g., an old `BasicAuthPassword` or `SharedSecret`) MAY supply `oldAttributeValue` to guard against overwriting a secret rotated by another actor.
   - **Confidentiality requirement (MUST)**: When a CAS check fails on a `WriteOnly` variable, the station **MUST NOT** include the actual current value in `attributeStatusInfo.additionalInfo` (nor in unredacted logs). For readable (`ReadWrite`) variables, including the current value in `additionalInfo` (e.g., `"'DNSServerController[dns-1].Port' is \"853\" now, not \"5300\"!"`) is helpful for diagnostics; for `WriteOnly` variables, the message MUST stay opaque (e.g., `"'SecurityCtrlr.BasicAuthPassword' does not match the expected value."`).
5. **Sequential transitions on the same variable**:
   - Under `IndependentRequests`, if the same variable appears multiple times in one request, each entry's `oldAttributeValue` is compared against the value left by the preceding accepted entry (for example, `"A" → "B"` followed by `"B" → "C"` succeeds, whereas `"A" → "B"` followed by `"A" → "C"` rejects the second entry).
   - Under `ACID` or `BASE`, setting the same `(component, variable, attributeType)` twice within one atomic change is ambiguous and MUST be rejected (`InvalidValue`), causing the atomic unit to roll back.
6. **Time-of-Check to Time-of-Use (TOCTOU) across asynchronous pre-flight checks**:
   - Some subsystems perform asynchronous network I/O during validation (for example, `DNSDeviceModel` resolving CSMS and legal NTS-KE hostnames for up to several seconds before committing).
   - Holding a global write lock during network I/O would stall the node; releasing the lock without re-checking would allow a concurrent edit (e.g., via the local Web UI) to be silently overwritten when the pre-flight finishes.
   - Therefore, stations MUST check `oldAttributeValue` (and/or the configuration snapshot identity) **both** during initial validation (fast fail before expensive pre-flight) **and** inside the final atomic commit critical section. If the underlying state changed in the meantime, the commit aborts and returns `Rejected` with `reasonCode: "ValueChanged"` (as implemented in `DNSDeviceModel.Writing.cs` and `NTSDeviceModel.Writing.cs`).

### 3.4 Complementarity with Versioned Preconditions

Value-based CAS (`oldAttributeValue`) works cleanly for any readable variable without adding extra schema state. For variables that are large, write-only, or governed by offline signed bundles (such as `TLSClientController.ServerKeyPins`), a **monotonic version counter** (e.g., `ServerKeyPinsVersion` in [Key Pins Specification](../SecureConnections/KeyPinsSpecification.md)) complements `oldAttributeValue` by also preventing replay of older signed updates. Both mechanisms compose naturally within an atomic `SetVariablesRequest`.


## 4. Transactional Consistency Models (`dataConsistencyModel`)

### 4.1 Overview

`SetVariablesRequest` is extended with an optional `dataConsistencyModel` property selecting how entries in the request are grouped, validated, and committed:

| Model | Atomicity Scope | Partial Success | Duplicate Targets | Typical Use Case |
|---|---|---|---|---|
| `IndependentRequests` *(default)* | Single variable entry | Allowed across all entries | Allowed (sequential) | Standard OCPP 2.x; independent tweaks; sequential state transitions |
| `BASE` | Logical consistency unit (e.g., one DNS server, one NTP group, one EVSE) | Allowed across distinct units; forbidden within a unit | Rejected within the same unit | Fleet batch updates touching multiple servers, groups, or EVSEs in one round trip |
| `ACID` | Entire transaction scope (all entries of a source, or entire request with 2PC) | Forbidden (all-or-nothing) | Rejected | Coupled multi-component changes, dynamic instance creation, security transitions |

If a station receives an unrecognized `dataConsistencyModel` value, it MUST reject every entry of the request with `attributeStatus: "Rejected"` and `attributeStatusInfo.reasonCode: "UnsupportedParam"` without applying any change.

### 4.2 `IndependentRequests` (Standard OCPP Semantics)

When `dataConsistencyModel` is omitted or set to `"IndependentRequests"`:

- Entries are evaluated and applied **one by one, in request array order**.
- Each entry is validated against the configuration state resulting from all preceding accepted entries.
- Failure of one entry (whether syntactic, authorization, CAS mismatch, or semantic) does **not** roll back earlier accepted entries and does **not** prevent subsequent entries from being evaluated.
- Operations that fundamentally require multiple coupled variables to create a valid entity (such as adding a new `DNSServerController` with its mandatory `Address`, or adding an `SSHPeerController` with its `Address` and `HostKeyPins`) are rejected with `InvalidValue`, instructing the caller to use `ACID` or `BASE`.

### 4.3 `ACID` (Atomicity, Consistency, Isolation, Durability)

When `dataConsistencyModel` is `"ACID"`, the request asks for full transactional semantics:

- **Atomicity**: Either every entry in the transaction scope is accepted (including `RebootRequired` where applicable), persisted, and activated together, or **none** is.
  - Every entry that directly caused the failure receives its specific failure status (e.g., `Rejected` with `InvalidValue`, `ValueChanged`, `NotAuthorized`, `CSMSUnreachable`, or `UnknownComponent` / `UnknownVariable` / `NotSupportedAttributeType`).
  - Every other entry in the aborted transaction scope that was otherwise valid receives `attributeStatus: "Rolledback"` with `attributeStatusInfo.additionalInfo` naming the causing entry (e.g., `"Not set, because DNSServerController(office)/Transport of the same change could not be!"`).
  - When a failure stems from a mutual conflict between two or more individually valid entries (for instance, `Transport = UDP` and `RootPins = <hash>` on the same DNS server), all conflicting entries receive `Rejected` and any remaining non-conflicting entries in the scope receive `Rolledback`.
- **Consistency**: All domain invariants are evaluated against the **resulting candidate state** after applying all entries in the transaction, never against transient intermediate states.
  - Within an `ACID` change, the station applies entries in **semantic dependency order** regardless of their order in `setVariableData[]`. For example, in `DNSDeviceModel`, the order is always: (1) `DNSClientController.Servers` membership creation → (2) `Address` → (3) `Transport` → (4) `SSHConnection` → (5) transport-specific parameters (`Port`, `RootPins`, `CertificatePins`, `SSHHostKeyPins`, etc.) → (6) server removal checks.
- **Isolation**: No concurrent reader (`GetVariables`, `GetReport`, local UI, monitoring loop) may observe uncommitted or partially applied entries. Concurrent writers are serialized or rejected via optimistic re-validation (`ValueChanged`).
- **Durability**: The complete candidate configuration MUST be written durably to persistent storage (e.g., write-to-temporary-file + `fsync` + atomic rename, or committed database transaction) **before** the in-memory runtime state is swapped and **before** `SetVariablesResponse` is sent. If persistence fails, nothing is activated in memory and the request fails with `DatabaseTransactionFailed` (or `Rejected` with `reasonCode: "InternalError"`).

#### Handling Non-Rollbackable Variables Under `ACID` and `BASE`

Some legacy or hardware-backed variables only expose an individual imperative setter with no staging/rollback capability. Under `ACID` or `BASE`, a station **MUST NOT** silently execute such a setter alongside transactional entries. Instead, it MUST refuse the non-rollbackable entry with `Rejected` and `reasonCode: "UnsupportedParam"` (explaining that the variable cannot be rolled back), which in an `ACID` scope aborts the transaction cleanly before any state is mutated.

### 4.4 `BASE` (Scoped / Partitioned Atomicity)

In classical distributed databases, *BASE* (*Basically Available, Soft-state, Eventually consistent*) trades global single-transaction coupling for partial availability across independent partitions. Applied to the OCPP Device Model, `BASE` solves a very practical operational problem:

> A CSMS pushes configuration updates for four independent EVSEs — or three independent NTP client groups, or two DNS servers — in a single `SetVariablesRequest`. Each target entity has internal cross-variable invariants that **must** be updated atomically, yet a validation failure in EVSE #4 or a secondary DNS server should **not** block valid updates to EVSEs #1–#3 or the primary DNS server.

Under `"BASE"`:

1. The station partitions the request's entries into **logical consistency units** (defined by each subsystem via `BaseUnitOf(component)`).
2. **Inside each unit**, full `ACID` semantics apply: order-independent validation, candidate-state invariant checking, atomic persistence, and all-or-nothing rollback (`Rolledback` for valid siblings within the failing unit).
3. **Across distinct units**, units succeed or fail independently, preserving availability for healthy units.

Concrete unit boundaries already established in the reference implementation:

| Subsystem | Logical Consistency Units under `BASE` | Rationale |
|---|---|---|
| **DNS** (`DNSDeviceModel`) | Each existing `DNSServerController[<id>]` is one unit; `DNSClientController` together with any newly added `DNSServerController` instances is one unit. | Editing one existing resolver is atomic and isolated from other resolvers; adding a new resolver must be atomic with `DNSClientController.Servers`. |
| **Time Sync** (`NTSDeviceModel`) | Each existing `NTPClientGroupController[<group>]` together with its `NTPClientController` servers is one unit (`ClockCtrlr` belongs to the `legal` unit); `NTPController.ClientGroups` together with newly added groups/servers is one unit. | Each time-source group has internal invariants (`MinServers`, `MinInterval == MaxInterval`, `ClockCtrlr.NtpServerUri`), independent of other groups. |
| **SSH Peers** (`SSHPeerDeviceModel`) | Each existing `SSHPeerController[<peer>]` is one unit; the unnamed `SSHPeerController` (`Peers` list) together with newly added peers is one unit. | Changing one SSH peer's pins or file-transfer paths is atomic without blocking updates to unrelated peers. |
| **OCPP Peers** (`OCPPPeerDeviceModel`) | Each `OCPPPeerController[<peer>]` (existing or newly created via `Url`) is one unit; `OCPPPeersController` is one unit. | Creating an enabled peer with credentials or rotating URL + password is atomic per peer without coupling unrelated peers. |
| **Default (any other component)** | Each distinct component instance (including its EVSE/connector qualifier) is one unit. | Variables of one component instance are updated atomically without coupling unrelated instances. |

### 4.5 Dynamic Component Instance Creation (`INewInstancesSource`)

OCPP v2.x has no dedicated RPC to instantiate a new logical component instance (such as adding a third DNS resolver `DNSServerController[office]`, a new NTP client `NTPClientController[ptb-5]`, or a new SSH peer `SSHPeerController[files]`).

To support instance creation purely through `SetVariables` without leaving incomplete or insecure intermediate states, this specification defines the **Request-Scoped Stand-In Pattern**:

1. **Parent directory declaration**: A parent variable lists the active instance identifiers (e.g., `DNSClientController.Servers = "dns-1,dns-2,office"`, `NTPClientGroupController[legal].Clients = "ptb-1,ptb-2,ptb-5"`, `SSHPeerController.Peers = "files"`), or a creation-trigger variable on the instance itself (e.g., `OCPPPeerController[csms-new].Url`) declares the intent.
2. **Stand-in resolution**: Before per-entry validation begins, the station queries registered `INewInstancesSource` providers for any component instance referenced in the request that does not yet exist on the node. If the request as a whole declares that instance, the source returns a **transient stand-in `ComponentConfig`** defining the writable variables of a new instance.
3. **Isolation of stand-ins**: The stand-in exists **only** for the lifetime of that `SetVariablesRequest` execution. It is never registered into the live Device Model store during validation, so concurrent `GetVariables` or `GetReport` requests never observe a half-created component. All entries in the request referencing that new instance share the same stand-in object and are routed together into the same atomic change.
4. **Atomic promotion or discard**:
   - Under `ACID` or `BASE`, all mandatory attributes of the new instance (e.g., `Address` + `Transport` + `RootPins` for an encrypted DNS server) are validated together with the parent list entry. Only upon successful durable commit does the real instance appear in the Device Model.
   - If any entry fails, the stand-in is simply discarded; nothing was ever added to the station.
   - Under `IndependentRequests`, creating an instance that requires mandatory interdependent variables (e.g., `DNSServerController` or `SSHPeerController`) is rejected with `InvalidValue`, directing the CSMS to use `ACID` or `BASE`.


## 5. Station-Side Execution Pipeline and Coordination Architecture

A compliant Charging Station or Local Controller processes every `SetVariablesRequest` through a deterministic six-phase pipeline:

```mermaid
flowchart TD
    R["SetVariablesRequest received"] --> P1["Phase 1: Signature & Per-Entry RBAC Authorization"]
    P1 -->|"Unauthorized & ACID/BASE"| F1["Reject ALL entries (NotAuthorized)"]
    P1 -->|"Unauthorized & Independent"| F1b["Mark unauthorized entries Rejected;<br/>continue with remaining entries"]
    P1 -->|"All authorized"| P2["Phase 2: Component Resolution & Stand-In Instantiation (INewInstancesSource)"]
    F1b --> P2
    P2 --> P3["Phase 3: Syntactic, Attribute, Mutability, Duplicate & Initial CAS Checks"]
    P3 -->|"Any error in ACID/BASE unit"| F3["Failing entries: specific status;<br/>valid siblings in unit: Rolledback"]
    P3 -->|"All unit entries valid"| P4["Phase 4: Candidate State Copy & Dependency-Ordered Semantic Validation"]
    P4 -->|"Invariant violation"| F4["Causing entries: Rejected;<br/>valid siblings in unit: Rolledback"]
    P4 -->|"Candidate valid"| P5["Phase 5: Bounded Async Liveness / Safety Pre-Flight (e.g. CSMS DNS check)"]
    P5 -->|"Pre-flight failed"| F5["Reject unit (e.g. CSMSUnreachable / NTSKEUnreachable)"]
    P5 -->|"Pre-flight passed"| P6["Phase 6: Atomic Commit Lock -> Re-Check CAS/Snapshot -> Durable Persist -> In-Memory Swap"]
    P6 -->|"Concurrent change detected"| F6["Abort commit -> Rejected (ValueChanged)"]
    P6 -->|"Disk/DB persistence failed"| F6b["Abort commit -> DatabaseTransactionFailed / InternalError"]
    P6 -->|"Committed"| OK["Send SetVariablesResponse -> Trigger Post-Response Connection Cut-Over"]
```

### 5.1 Single-Source vs. Cross-Source Coordination (Two-Phase Commit)

A charging station's Device Model is typically backed by multiple internal subsystems (DNS client, NTS/NTP daemon, TLS/SSH transport manager, meter configuration, EVSE hardware controllers). Two levels of `ACID` scope exist:

1. **Per-Source `ACID` *(Implemented in `WWCP_OCPP`)***:
   - The `DeviceModel` dispatcher groups entries by their `ISetVariablesSource` (and by `BaseUnitOf` under `BASE`) and hands each source all of its entries in a single `SetVariablesAsync(entries, dataConsistencyModel, ct)` call.
   - Each source executes phases 3–6 atomically over its own configuration store.
   - *Limitation*: If a single `ACID` request spans two *different* sources (for example, `DNSClientController` and `NTPController`), each source currently commits independently. Authorization failures in Phase 1 still abort the entire request across all sources.
2. **Cross-Source `ACID` via Internal Two-Phase Commit *(Extended Concept)***:
   - To guarantee true request-wide atomicity across heterogeneous subsystems (for example, adding a DNS server in `DNSDeviceModel` and an NTP server depending on that hostname in `NTSDeviceModel` in one `ACID` transaction), sources implement a two-phase transactional interface (`ITransactionalVariablesSource`):
     - **Phase 1 — Prepare (`PrepareAsync(txId, entries, ct)`)**: Each participating source runs validation, CAS checks, semantic invariant checks, and pre-flight checks, writes its staged configuration to a durable shadow file or transaction log, and returns either `Prepared(txHandle)` or `Aborted(perEntryResults)`.
     - **Phase 2 — Commit or Abort**:
       - If **every** participating source returns `Prepared`, the coordinator writes a local commit decision record and invokes `CommitAsync(txHandle)` on each source (atomic rename / DB commit + in-memory swap).
       - If **any** source returns `Aborted` (or throws), the coordinator invokes `AbortAsync(txHandle)` on all already-prepared sources (deleting shadow state) and maps their entries to `SetVariableStatus.Rolledback` referencing the failing entry.
   - A station MUST advertise whether it supports `PerSource` or `CrossSource` `ACID` (Section 7.4) so a CSMS never mistakenly assumes cross-subsystem rollback where only per-source atomicity exists.

### 5.2 Persistence Before Activation and Post-Response Activation

Two operational invariants prevent state corruption and dropped responses:

- **Persist before activate**: Never apply a change to the live runtime before it has been durably persisted. If writing to flash/disk fails (e.g., full filesystem or I/O error), live state remains untouched, so the station's runtime behavior always matches what will survive a reboot.
- **Post-response transport cut-over**: Some `SetVariables` updates change the very connection over which the request arrived — for example, rotating `TLSClientController.ServerKeyPins`, changing `OCPPServerController` TLS settings, or switching `OCPPPeerController.ConnectionMode` to `OnDemand`. If the station tears down or reconnects the WebSocket/SSH transport synchronously inside the handler, the CSMS never receives `SetVariablesResponse` and treats the change as timed out. Therefore, the station commits the configuration durably, queues the `SetVariablesResponse`, and triggers connection teardown/reconnect only **after** the response frame has been transmitted (or after a short bounded grace delay, as implemented via `ResponsesSent.Answered(request)` in `TLSClientControllerSource` and `OCPPServingNode.DeviceModel`, and `AfterTheResponse` in `OCPPPeerDeviceModel`).

### 5.3 Concurrency Control Across Multiple Actors

To protect against interleaved writes from OCPP, local Web UI, SSH CLI, OCPP 1.6 bridges, and autonomous TOFU learners:

- Each `ISetVariablesSource` serializes OCPP write pipelines with an asynchronous mutex (e.g., `oneRequestAtATime`), preventing two concurrent `SetVariablesRequest` calls from racing each other through pre-flight.
- Because local actors (Web UI, TOFU pin learning) mutate the underlying node configuration store independently, the final commit delegate runs inside the node's own configuration store lock and compares the current configuration snapshot against the snapshot read at the start of the request. Any intervening modification aborts the commit with `ValueChanged` so no external edit is silently clobbered.


## 6. Extended Concept: Structured, Recursive Transactions

### 6.1 Motivation: Beyond a Single Flat Consistency Model

A single top-level `dataConsistencyModel` over a flat `setVariableData[]` array handles single-unit atomic updates (`ACID`) and homogeneous partitioned updates (`BASE`). However, complex fleet management workflows often require **composable transactional structure** within one round trip:

1. **Multi-phase dependent updates**: Configure a new DNS server (`ACID`), *then* configure a new NTP server whose hostname relies on that DNS server (`ACID`), *then* update a non-critical display message (`IndependentRequests`).
2. **Explicit parallel sub-transactions**: Update EVSE 1 (`ACID`) and EVSE 2 (`ACID`) concurrently in one request where each EVSE is atomic, both run in parallel, and a failure on EVSE 2 does not roll back EVSE 1.
3. **Optional / Savepoint sub-transactions**: Execute a mandatory outer `ACID` migration transaction containing an optional inner monitoring or telemetry adjustment (`onError: "Continue"`) whose failure rolls back only the inner savepoint without aborting the critical outer migration.
4. **Mixed consistency across arbitrary components**: Group two variables from *different* components into one explicit atomic unit while leaving a third variable in the same request independent — without depending on implicit `BaseUnitOf` heuristics.

### 6.2 Recursive Transaction Model (`SetVariableTransaction`)

To support these patterns cleanly without breaking Layer 1, `SetVariablesRequest` is extended with an optional recursive `transactions` tree. A flat Layer 1 request (`setVariableData` + `dataConsistencyModel`) is mathematically equivalent to a single root `SetVariableTransaction` node of depth 0.

Each `SetVariableTransaction` node has the following fields:

| Field | Type | Cardinality | Default | Description |
|---|---|---|---|---|
| `transactionId` | `string` (max 50) | `0..1` | *(auto/index)* | Caller-assigned local identifier for correlation, error messages, and response matching. Must be unique within the request. |
| `consistencyModel` | `DataConsistencyModel` | `0..1` | Inherited from parent (or `ACID` for nested group, `IndependentRequests` at root) | Atomicity model governing this node's direct `setVariableData` and child `transactions`: `ACID`, `BASE`, or `IndependentRequests`. |
| `executionMode` | `ExecutionModeEnum` | `0..1` | `"Sequential"` | How child operations/sub-transactions of this node execute: `"Sequential"` or `"Parallel"`. |
| `onError` | `TransactionErrorPolicyEnum` | `0..1` | `"RollbackGroup"` | Behavior when this transaction node fails: `"RollbackGroup"`, `"RollbackParent"`, or `"Continue"`. |
| `setVariableData` | `SetVariableData[]` | `0..*` | `[]` | Leaf variable updates belonging directly to this transaction node. |
| `transactions` | `SetVariableTransaction[]` | `0..*` | `[]` | Nested child transaction nodes (recursive composition). |

A `SetVariableTransaction` node MUST contain at least one entry in `setVariableData` or at least one child in `transactions`. A `SetVariablesRequest` MUST contain either non-empty top-level `setVariableData`, non-empty `transactions`, or both (when both are present, top-level `setVariableData` executes first under the top-level `dataConsistencyModel`, followed by `transactions`, or they are evaluated as children of the implicit root transaction).

### 6.3 Execution Ordering, Concurrency, and Conflict Detection

1. **`executionMode: "Sequential"`**:
   - Direct children (`setVariableData` and child `transactions`) are executed in their declared order.
   - Within a single `ACID` leaf group (only `setVariableData`, no child `transactions`), the station still applies semantic dependency ordering across the leaf entries so the CSMS does not have to guess internal field order.
   - Across sequential child `transactions` `[T1, T2]`, `T2` is guaranteed to observe the tentative (or committed) state produced by `T1`. In particular, a conditional `oldAttributeValue` in `T2` is evaluated against the state *after* `T1`, and a liveness pre-flight in `T2` (e.g., resolving a new NTS-KE hostname) uses the DNS servers staged by `T1`.
2. **`executionMode: "Parallel"`**:
   - Direct children MAY be validated and executed concurrently by the station (or sequentially in any order on single-threaded hardware, since the result must be equivalent).
   - **Disjoint write-set rule (MUST)**: Before executing any child of a `Parallel` node, the station MUST verify that the write sets (target `(component, variable, attributeType)` tuples and any shared parent directory variables such as `Servers` or `ClientGroups`) of sibling parallel branches are **strictly disjoint**.
   - If two parallel sibling branches target the same variable or conflicting logical unit, the station MUST reject the conflicting branches before execution with `attributeStatus: "Rejected"` and `attributeStatusInfo.reasonCode: "Conflict"`, preventing non-deterministic race conditions.

### 6.4 Nested Error Handling and Savepoint Semantics

The `onError` policy makes error propagation explicit and deterministic:

| `onError` Policy | Effect When This Group Fails | Effect on Enclosing Parent Transaction |
|---|---|---|
| **`RollbackGroup`** *(default for `ACID` / `BASE`)* | All tentative writes within this group are rolled back (`Rolledback` for valid siblings inside this group). | Parent observes this child as failed: if parent is `ACID`, parent aborts and rolls back as well; if parent is `IndependentRequests` or `BASE`, parent continues with remaining sibling groups. |
| **`RollbackParent`** | All tentative writes within this group are rolled back. | Forces immediate abort and rollback of the enclosing parent transaction **even if** the parent's `consistencyModel` is `BASE` or `IndependentRequests` (cancelling subsequent sequential siblings and rolling back prior rollbackable siblings in the parent). |
| **`Continue`** *(savepoint / optional)* | All tentative writes within this group are rolled back to the savepoint taken immediately before this group started. | Failure is **contained**: the enclosing parent (even an `ACID` parent!) continues executing and may still commit. The failed inner group's entries report their `Rejected` / `Rolledback` statuses so the CSMS sees that the optional step did not apply. |

**Important safety rule**: `onError: "Continue"` only suppresses rollback of the *parent* — it NEVER commits a half-applied inner `ACID` group. The inner group itself still rolls back cleanly to its savepoint.

### 6.5 Response Representation for Recursive Transactions

For flat Layer 1 requests, `SetVariablesResponse` uses the standard `setVariableResult[]` array in exact 1-to-1 correspondence with `setVariableData[]`.

For Layer 2 requests containing `transactions[]`, `SetVariablesResponse` carries an optional `transactionResults[]` array mirroring the request's transaction hierarchy:

```json
{
  "setVariableResult": [],
  "transactionResults": [
    {
      "transactionId": "tx-dns-add",
      "transactionStatus": "Committed",
      "setVariableResult": [ ... ],
      "transactionResults": []
    }
  ]
}
```

Where `transactionStatus` is one of:

- `Committed` — All entries in this group (and all mandatory children) succeeded and were persisted.
- `PartiallyCommitted` — Allowed under `IndependentRequests`, `BASE`, or when an optional (`onError: "Continue"`) child failed while the parent committed.
- `Rolledback` — This group was valid on its own, or partially prepared, but was rolled back due to a sibling or parent failure.
- `Rejected` — One or more entries in this group directly failed validation, authorization, CAS, or pre-flight, causing the group to fail.
- `Failed` — An internal or persistence error (`DatabaseTransactionFailed` / `InternalError`) prevented commit.

*(Note on OCPP 2.1 schema minimum items: Standard OCPP 2.1 requires `setVariableResult` to have `minItems: 1`. In strict-schema profiles, the flattened leaf results in DFS order MAY also be echoed in `setVariableResult`, or `setVariableResult` may hold the top-level leaf results while `transactionResults` holds the tree.)*

### 6.6 Resource Bounds and DoS Protection

Recursive structures must be bounded on resource-constrained embedded charging stations:

- **`MaxTransactionDepth`**: Maximum nesting depth of `transactions` (recommended default: `4`). Requests exceeding this depth MUST be rejected with `FormationViolation` (or `Rejected` / `ValueOutOfRange`).
- **`MaxItemsPerSetVariables`**: Existing OCPP `DeviceDataCtrlr.ItemsPerMessage` (for `SetVariables`) applies to the **total count of leaf `SetVariableData` entries** summed across all nested transactions.
- **Bounded pre-flight timeout**: Total time spent on external liveness pre-flights across all groups in one request MUST be bounded (e.g., ≤ 10 seconds per pre-flight, capped overall below the OCPP request timeout) to prevent lock starvation.


## 7. Protocol Specification, Schemas, and Status Codes

### 7.1 `SetVariablesRequest` (Extended)

#### Layer 1 Fields (Implemented in `WWCP_OCPP` — JSON & CBOR)

| Location | Field | Type | Cardinality | Description |
|---|---|---|---|---|
| `SetVariablesRequest` | `setVariableData` | `SetVariableDataType[]` | `1..*` *(or `0..*` when Layer 2 `transactions` is present)* | Variable updates to apply. |
| `SetVariablesRequest` | `dataConsistencyModel` | `string` (`IndependentRequests` \| `BASE` \| `ACID`) | `0..1` | Requested consistency model. Defaults to `IndependentRequests`. |
| `SetVariablesRequest` | `signatures` | `SignatureType[]` | `0..*` | End-to-end cryptographic signatures (see [Signed Messages](../SignedMessages/README.md)). |
| `SetVariableDataType` | `oldAttributeValue` | `string` (max 2500) | `0..1` | Expected current value for Compare-and-Swap conditional update. |

#### Layer 2 Fields (Extended Concept)

| Location | Field | Type | Cardinality | Description |
|---|---|---|---|---|
| `SetVariablesRequest` | `transactions` | `SetVariableTransactionType[]` | `0..*` | Structured recursive transaction groups (Section 6.2). |

#### JSON Schema Excerpt (OCPP-CSE Extended)

```json
{
  "$schema": "http://json-schema.org/draft-06/schema#",
  "$id": "urn:OCPP:Cp:2:2025:1:SetVariablesRequest:CSE",
  "definitions": {
    "DataConsistencyModelEnumType": {
      "type": "string",
      "enum": [
        "IndependentRequests",
        "BASE",
        "ACID"
      ]
    },
    "ExecutionModeEnumType": {
      "type": "string",
      "default": "Sequential",
      "enum": [
        "Sequential",
        "Parallel"
      ]
    },
    "TransactionErrorPolicyEnumType": {
      "type": "string",
      "default": "RollbackGroup",
      "enum": [
        "RollbackGroup",
        "RollbackParent",
        "Continue"
      ]
    },
    "SetVariableDataType": {
      "type": "object",
      "properties": {
        "component":         { "$ref": "#/definitions/ComponentType" },
        "variable":          { "$ref": "#/definitions/VariableType" },
        "attributeValue":    { "type": "string", "maxLength": 2500 },
        "oldAttributeValue": { "type": "string", "maxLength": 2500 },
        "attributeType":     { "$ref": "#/definitions/AttributeEnumType" },
        "customData":        { "$ref": "#/definitions/CustomDataType" }
      },
      "required": ["component", "variable", "attributeValue"]
    },
    "SetVariableTransactionType": {
      "type": "object",
      "properties": {
        "transactionId":    { "type": "string", "maxLength": 50 },
        "consistencyModel": { "$ref": "#/definitions/DataConsistencyModelEnumType" },
        "executionMode":    { "$ref": "#/definitions/ExecutionModeEnumType" },
        "onError":          { "$ref": "#/definitions/TransactionErrorPolicyEnumType" },
        "setVariableData": {
          "type": "array",
          "items": { "$ref": "#/definitions/SetVariableDataType" }
        },
        "transactions": {
          "type": "array",
          "items": { "$ref": "#/definitions/SetVariableTransactionType" }
        },
        "customData": { "$ref": "#/definitions/CustomDataType" }
      }
    }
  },
  "type": "object",
  "properties": {
    "setVariableData": {
      "type": "array",
      "items": { "$ref": "#/definitions/SetVariableDataType" }
    },
    "dataConsistencyModel": { "$ref": "#/definitions/DataConsistencyModelEnumType" },
    "transactions": {
      "type": "array",
      "items": { "$ref": "#/definitions/SetVariableTransactionType" }
    },
    "signatures": { "type": "array" },
    "customData": { "$ref": "#/definitions/CustomDataType" }
  }
}
```

### 7.2 `SetVariablesResponse` and Extended `SetVariableStatus`

`SetVariableStatusEnumType` defines six standard OCPP 2.1 values and three `[DistributedSystemsExtensions]` values in `WWCP_OCPP`:

| Status Value | Standard / Extended | Meaning | Usage in Reference Implementation |
|---|---|---|---|
| `Accepted` | Standard OCPP 2.1 | Variable successfully updated and persisted. | Active |
| `Rejected` | Standard OCPP 2.1 | Variable update refused; see `attributeStatusInfo.reasonCode` for exact cause. | Active |
| `UnknownComponent` | Standard OCPP 2.1 | Component (or instance not created by this request) does not exist. | Active |
| `UnknownVariable` | Standard OCPP 2.1 | Variable (or variable instance) does not exist on the component. | Active |
| `NotSupportedAttributeType` | Standard OCPP 2.1 | Requested `attributeType` (e.g., `MinSet`, `MaxSet`) is not supported. | Active |
| `RebootRequired` | Standard OCPP 2.1 | Variable accepted and persisted; takes effect after reboot/restart. | Active |
| `Rolledback` | Extended (`OCPP_CSE`) | Entry itself was valid (or not the failure cause), but was not applied because another entry in the same `ACID`/`BASE` unit failed. | **Active** (`DeviceModel`, `DNSDeviceModel`, `NTSDeviceModel`, `SSHPeerDeviceModel`) |
| `DatabaseTransactionFailed` | Extended (`OCPP_CSE`) | Creating, preparing, or committing the underlying storage transaction failed. | Defined in enum/codecs; handlers currently emit `Rejected` + `InternalError` |
| `SecurityAccessViolation` | Extended (`OCPP_CSE`) | Signer lacks required permission to write the variable. | Defined in enum/codecs; `SignedMessages` currently emits `Rejected` + `NotAuthorized` for standard-client compatibility |

#### Design Note: Extended Status Enum Values vs. `Rejected` + `reasonCode`

A deliberate distinction governs when an extended enum value is returned:

- **`Rolledback`** is **only** emitted in response to a request that explicitly requested `dataConsistencyModel: "ACID"` or `"BASE"` (or Layer 2 `transactions`). Because the sender already opted into this extension, it is guaranteed to understand `Rolledback`, which cleanly separates *root-cause failures* (`Rejected`, `UnknownComponent`, etc.) from *innocent casualties of rollback* (`Rolledback`).
- **`NotAuthorized`** and **`ValueChanged`** are reported via standard `SetVariableStatus.Rejected` paired with a structured `attributeStatusInfo.reasonCode`. This ensures that even on an `IndependentRequests` call (for example, a standard OCPP 2.1 CSMS talking to a station enforcing `SignedMessages`), the response strictly conforms to OCPP 2.1's `SetVariableStatusEnumType`.
- `DatabaseTransactionFailed` and `SecurityAccessViolation` remain available for strict OCPP-CSE profiles where distinct top-level enum discrimination is desired.

### 7.3 Standardized `StatusInfo.reasonCode` Reference

All `reasonCode` strings respect OCPP 2.1's `maxLength: 20` limit (case-insensitive) and carry a human-readable explanation in `additionalInfo` (max 1024 characters in OCPP 2.1, 512 in OCPP 2.0.1):

| `reasonCode` | Typical `attributeStatus` | Meaning |
|---|---|---|
| `ValueChanged` | `Rejected` | Conditional update (`oldAttributeValue`) did not match the current value, or concurrent modification was detected during commit. Caller should re-read and retry. |
| `NotAuthorized` | `Rejected` | Signer role lacks `<resource>:edit` permission for this entry (or for a sibling entry in an `ACID`/`BASE` request). |
| `UnsupportedParam` | `Rejected` | Unknown `dataConsistencyModel`, unsupported `attributeType`, or target variable has no rollbackable source under `ACID`/`BASE`. |
| `UnsupportedRequest` | `Rejected` | Target component explicitly does not support the requested consistency model (e.g., `OCPPPeerController` requiring sequential `IndependentRequests` in current reference code). |
| `InvalidValue` | `Rejected` | Value failed parsing, duplicate target in atomic scope, cross-variable invariant violated (e.g., pins on UDP, `MinInterval != MaxInterval`), or new instance missing mandatory variables. |
| `ValueOutOfRange` | `Rejected` | Numeric value, list length (e.g., `> MaxServers`), or transaction depth exceeds allowed bounds. |
| `ReadOnly` | `Rejected` | Variable has `Mutability = ReadOnly` or subsystem is read-only. |
| `NotFound` | `UnknownComponent` / `UnknownVariable` | Component, instance, or variable does not exist. |
| `Conflict` | `Rejected` | Overlapping write targets across sibling branches of a `Parallel` transaction (Layer 2). |
| `CSMSUnreachable` | `Rejected` | Pre-flight check showed that a previously resolvable CSMS hostname would fail to resolve under the candidate configuration. |
| `NTSKEUnreachable` | `Rejected` *(all lost)* / `Accepted` *(partial warning)* | Pre-flight check showed that legal NTS-KE server hostname(s) would fail to resolve under the candidate configuration. |
| `InternalError` | `Rejected` / `DatabaseTransactionFailed` | Persistence failure, unexpected exception, or misbehaving source returning wrong result count. |
| `Unspecified` | `Rolledback` | Valid entry rolled back because another entry in the same atomic unit failed (`additionalInfo` names the causing entry). |

### 7.4 Wire-Format Compatibility and Device Model Capability Discovery

#### 7.4.1 Why Top-Level Extension Fields Fail Closed Safely

Standard OCPP 2.0.1 and 2.1 JSON Schemas specify `"additionalProperties": false` on `SetVariablesRequest` and `SetVariableDataType`, while allowing arbitrary vendor properties inside `customData`. This creates a subtle **safety trap** if transactional constraints are placed inside `customData`:

- **If `dataConsistencyModel` and `oldAttributeValue` are placed inside `customData`**: An unaware standard OCPP 2.1 charging station that ignores unknown `customData` will **silently strip the CAS guard and ACID guarantee** and apply all writes unconditionally and non-atomically — the exact opposite of safe behavior!
- **If `dataConsistencyModel` and `oldAttributeValue` are placed as top-level OCPP-CSE fields** (as implemented in `WWCP_OCPP`): An unaware strict schema-validating charging station rejects the frame with OCPP `CALLERROR` `FormationViolation` **before writing a single variable** — failing safely closed!

Therefore:
1. Between OCPP-CSE-capable peers, the top-level fields (`dataConsistencyModel`, `oldAttributeValue`, `transactions`) are the primary wire format (in both JSON and CBOR).
2. If strict standard JSON Schema proxies require `customData` encapsulation (e.g., `vendorId: "org.openchargingcloud.ocpp.cse"`), a CSMS **MUST NOT** send transactional or conditional updates inside `customData` unless it has first confirmed station support via capability discovery.

#### 7.4.2 Why Capability Discovery Lives on `DeviceDataCtrlr`

In OCPP 2.0.1 and 2.1, `DeviceDataCtrlr` is the standardized logical component describing the limits and semantics of Device Model operations (`BytesPerMessage[GetReport | GetVariables | SetVariables]`, `ItemsPerMessage[GetReport | GetVariables | SetVariables]`, `ConfigurationValueSize`, `ReportingValueSize`). Placing transactional capability discovery directly on `DeviceDataCtrlr` (without a component instance) has four advantages over a custom component or `DataTransfer`:

1. **Single discovery lookup**: A CSMS querying `DeviceDataCtrlr` after `BootNotification` — or inspecting a `GetBaseReport(FullInventory)` — learns message limits and transactional capabilities in one step.
2. **Clean degradation on standard stations**: A standard OCPP 2.x station that implements `DeviceDataCtrlr` but not these extensions simply answers `UnknownVariable` per extension variable (never failing the whole request with `UnknownComponent`).
3. **Uniform across node types**: Charging stations, battery swap stations, Local Controllers, and Gateways (`IDeviceModelNode`) all advertise their own Device Model's capabilities through the same `DeviceDataCtrlr` variables.
4. **No OCPP 1.6 equivalent needed**: OCPP 1.6 has no multi-variable `SetVariables` operation (only single-key `ChangeConfiguration`), so capability discovery is specific to OCPP 2.x.

#### 7.4.3 `DeviceDataCtrlr` Capability Variables

Every capability variable on `DeviceDataCtrlr` has `AttributeType = Actual` and `Mutability = ReadOnly` (readable under `configuration:read` in [Signed Messages](../SignedMessages/README.md); any `SetVariables` attempt MUST be rejected with `reasonCode: "ReadOnly"`):

| Variable | DataType | Mutability | Constant | ValuesList / Bounds | Default When Absent | Description |
|---|---|---|---|---|---|---|
| `ConditionalUpdatesSupported` | `boolean` | `ReadOnly` | `true` | `true`, `false` | `false` | Whether `SetVariableData.oldAttributeValue` (CAS / `If-Match`) is evaluated. |
| `SupportedConsistencyModels` | `MemberList` | `ReadOnly` | `true` | `IndependentRequests`, `BASE`, `ACID` | `IndependentRequests` | Comma-separated list of `dataConsistencyModel` values accepted on `SetVariablesRequest`. |
| `TransactionScope` | `OptionList` | `ReadOnly` | `true` | `None`, `PerSource`, `CrossSource` | `None` | Atomicity boundary of `ACID` requests: `None` (no atomic grouping), `PerSource` (atomic per `ISetVariablesSource` subsystem), or `CrossSource` (request-wide 2PC across subsystems). |
| `TransactionalComponents` | `MemberList` | `ReadOnly` | `false` *(dynamic)* | — | `""` *(empty)* | Dynamically computed, case-insensitively sorted, comma-separated list of component names currently registered on the node that support `ACID`/`BASE` (i.e. backed by an `ISetVariablesSource`). Plain components with individual non-rollbackable setters (e.g. `SecurityCtrlr`) are omitted. |
| `RecursiveTransactionsSupported` | `boolean` | `ReadOnly` | `true` | `true`, `false` | `false` | Whether Layer 2 structured `SetVariablesRequest.transactions[]` (`executionMode`, `onError`, nested groups) is supported. |
| `MaxTransactionDepth` | `integer` | `ReadOnly` | `true` | `minLimit: 0` | `0` | Maximum nesting depth accepted for `transactions[]`. MUST be `0` when `RecursiveTransactionsSupported` is `false`. |

**Why `TransactionalComponents` is dynamic (`Constant = false`)**: Subsystems on a charging station or Local Controller may be attached or detached depending on hardware or configuration (for instance, a node with or without Modbus meters or DNS/NTS bridges). Computing `TransactionalComponents` dynamically from the node's live component registry ensures the CSMS never receives a stale or hard-coded list and can decide *before* sending a `SetVariablesRequest` whether a target component supports `ACID`/`BASE` (avoiding runtime `UnsupportedParam` rejections on plain components).

#### 7.4.4 CSMS Discovery Workflow and Fallback Matrix

```mermaid
sequenceDiagram
    participant CSMS
    participant Node as Charging Station / Local Controller

    CSMS->>Node: GetVariables (DeviceDataCtrlr: ConditionalUpdatesSupported,<br/>SupportedConsistencyModels, TransactionScope,<br/>TransactionalComponents, RecursiveTransactionsSupported, MaxTransactionDepth)
    alt Standard OCPP 2.x Station (unaware of extension)
        Node-->>CSMS: UnknownVariable (or UnknownComponent)
        Note over CSMS: Treat as IndependentRequests only;<br/>do NOT send oldAttributeValue or dataConsistencyModel.
    else Layer 1 OCPP-CSE Node (WWCP_OCPP today)
        Node-->>CSMS: ConditionalUpdatesSupported=true, SupportedConsistencyModels=IndependentRequests,BASE,ACID,<br/>TransactionScope=PerSource, TransactionalComponents=ClockCtrlr,DNSClientController,...,<br/>RecursiveTransactionsSupported=false, MaxTransactionDepth=0
        Note over CSMS: Use oldAttributeValue everywhere;<br/>use ACID/BASE for components in TransactionalComponents (one source per ACID request).
    else Layer 2 OCPP-CSE Node (future)
        Node-->>CSMS: TransactionScope=CrossSource, RecursiveTransactionsSupported=true, MaxTransactionDepth=4
        Note over CSMS: May send cross-subsystem ACID and nested transactions[] up to depth 4.
    end
```

#### 7.4.5 Example `GetVariables` Discovery Exchange (Layer 1 Node)

```json
[2, "req-disc-1", "GetVariables", {
  "getVariableData": [
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "ConditionalUpdatesSupported" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SupportedConsistencyModels" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "TransactionScope" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "TransactionalComponents" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "RecursiveTransactionsSupported" } },
    { "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "MaxTransactionDepth" } }
  ]
}]
```

```json
[3, "req-disc-1", {
  "getVariableResult": [
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "ConditionalUpdatesSupported" },    "attributeType": "Actual", "attributeValue": "true" },
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "SupportedConsistencyModels" },     "attributeType": "Actual", "attributeValue": "IndependentRequests,BASE,ACID" },
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "TransactionScope" },               "attributeType": "Actual", "attributeValue": "PerSource" },
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "TransactionalComponents" },        "attributeType": "Actual", "attributeValue": "ClockCtrlr,DNSClientController,DNSServerController,NTPClientController,NTPClientGroupController,NTPController,OCPPPeerController,OCPPPeersController,SSHPeerController" },
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "RecursiveTransactionsSupported" }, "attributeType": "Actual", "attributeValue": "false" },
    { "attributeStatus": "Accepted", "component": { "name": "DeviceDataCtrlr" }, "variable": { "name": "MaxTransactionDepth" },            "attributeType": "Actual", "attributeValue": "0" }
  ]
}]
```


## 8. Security Considerations

### 8.1 Interaction with End-to-End Message Signatures and Signer Roles

In [Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md) (Sections 3 and 4, decision D5) and [RBAC for the OCPP v2.x Device Model](RoleBasedDeviceModelAccess.md), `SetVariables` requests are authorized **per entry** against the station's policy table and node role permissions (`<resource of the component>:edit`, e.g., `dns:edit`, `nts:edit`, `configuration:edit`, `signatures:edit`).

Combining per-entry authorization with transactional models follows a strict fail-closed rule:

- Under **`IndependentRequests`**: Each entry is decided individually. Entries outside the signer's rights receive `Rejected` (`reasonCode: "NotAuthorized"`); authorized entries are processed normally.
- Under **`ACID`** or **`BASE`**: If *any* entry in the request is unauthorized, **no entry of the request is applied**. Every entry is answered `Rejected` with `reasonCode: "NotAuthorized"` — the unauthorized entry states which permission is missing, and the authorized entries explain that another entry of the same transactional request was not authorized. (In Layer 2 recursive transactions with `onError: "Continue"` on an inner optional group, an unauthorized entry inside the optional group fails only that inner group; an unauthorized entry in any mandatory group aborts the enclosing transaction.)

This prevents a partially privileged or compromised actor from exploiting a mixed request to leave security-critical settings out of sync with operational settings.

### 8.2 Preventing State-Probing Oracle Attacks and Secret Leakage

Conditional updates introduce a potential **comparison oracle** if implemented naively:

1. **Authorization MUST precede CAS**: If a station checked `oldAttributeValue` *before* verifying message signatures and role permissions, an unauthorized attacker could submit guesses in `oldAttributeValue` and distinguish `"NotAuthorized"` from `"ValueChanged"` to read protected variables. Enforcing Phase 1 (Signature & RBAC) strictly before Phase 3 (CAS) eliminates this oracle.
2. **Never echo `WriteOnly` values**: For any variable with `Mutability = WriteOnly` (such as `BasicAuthPassword`, `SharedSecret`, or private credentials), a failed CAS check MUST NOT return the actual current value in `attributeStatusInfo.additionalInfo`. Stations SHOULD also rate-limit repeated `ValueChanged` failures on `WriteOnly` variables (or disallow `oldAttributeValue` on high-entropy secrets if an operator policy requires it).

### 8.3 Self-Lockout and Denial-of-Service Prevention

- **Liveness pre-flight before commit**: Subsystems whose misconfiguration can sever CSMS connectivity or legal metrology (DNS, TLS/SSH pins, OCPP peers) run bounded liveness checks against the candidate state before committing (e.g., `CSMSUnreachable` and `NTSKEUnreachable` in `DNSDeviceModel`).
- **Bounded work per request**: Enforcing `ItemsPerMessage`, `MaxTransactionDepth`, duplicate-target rejection, and bounded pre-flight timeouts ensures an attacker cannot exhaust RAM, stack depth, or lock availability via deeply nested or cyclic transaction payloads.

### 8.4 Auditability and Origin Tracking

Every `SetVariableEntry` passed to a subsystem source carries the originating `SetVariablesRequest` (including its `NetworkPath` and verified `Signatures`). Subsystems record *who* initiated every committed configuration change (e.g., `"ocpp:CSMS"` plus signer identity where signed) in the security log — and, for metrologically relevant subsystems such as legal time synchronization, in the secure metrological log.


## 9. Examples on the Wire

### 9.1 Conditional Update (CAS) Preventing a Lost Update

Two actors — the CSMS and a local technician — read `DNSClientController.Servers` (`"dns-1,dns-2"`). The technician adds `dns-local` via the local Web UI first. Moments later, the CSMS tries to add `dns-corp` guarded by `oldAttributeValue`:

```mermaid
sequenceDiagram
    participant CSMS
    participant CS as Charging Station
    participant UI as Local Technician (Web UI)

    CSMS->>CS: GetVariables (DNSClientController.Servers)
    CS-->>CSMS: "dns-1,dns-2"
    UI->>CS: Add server "dns-local" -> Servers = "dns-1,dns-2,dns-local"
    CS-->>UI: Saved

    CSMS->>CS: SetVariables (ACID):<br/>Servers = "dns-1,dns-2,dns-corp"<br/>oldAttributeValue = "dns-1,dns-2"<br/>+ DNSServerController[dns-corp].Address / Transport / RootPins
    CS-->>CSMS: Servers: Rejected (ValueChanged)<br/>dns-corp.*: Rolledback
    Note over CSMS: Lost update prevented! CSMS re-reads, merges, and retries.

    CSMS->>CS: GetVariables (DNSClientController.Servers)
    CS-->>CSMS: "dns-1,dns-2,dns-local"
    CSMS->>CS: SetVariables (ACID):<br/>Servers = "dns-1,dns-2,dns-local,dns-corp"<br/>oldAttributeValue = "dns-1,dns-2,dns-local"<br/>+ DNSServerController[dns-corp].*
    CS-->>CSMS: All entries: Accepted
```

#### Failing `SetVariablesRequest` (Stale `oldAttributeValue`)

```json
[2, "req-cas-1", "SetVariables", {
  "dataConsistencyModel": "ACID",
  "setVariableData": [
    {
      "component": { "name": "DNSClientController" },
      "variable": { "name": "Servers" },
      "oldAttributeValue": "dns-1,dns-2",
      "attributeValue": "dns-1,dns-2,dns-corp"
    },
    {
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "Address" },
      "attributeValue": "203.0.113.53"
    },
    {
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "Transport" },
      "attributeValue": "TLS"
    },
    {
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "RootPins" },
      "attributeValue": "9d2e4f6a8b0c1d3e5f7a9b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f1a2b4c6d8e"
    }
  ]
}]
```

#### `SetVariablesResponse` (`ValueChanged` + `Rolledback`)

```json
[3, "req-cas-1", {
  "setVariableResult": [
    {
      "attributeStatus": "Rejected",
      "component": { "name": "DNSClientController" },
      "variable": { "name": "Servers" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "ValueChanged",
        "additionalInfo": "'DNSClientController.Servers' is \"dns-1,dns-2,dns-local\" now, not \"dns-1,dns-2\"!"
      }
    },
    {
      "attributeStatus": "Rolledback",
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "Address" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "Unspecified",
        "additionalInfo": "Not set, because another entry of the same change could not be!"
      }
    },
    {
      "attributeStatus": "Rolledback",
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "Transport" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "Unspecified",
        "additionalInfo": "Not set, because another entry of the same change could not be!"
      }
    },
    {
      "attributeStatus": "Rolledback",
      "component": { "name": "DNSServerController", "instance": "dns-corp" },
      "variable": { "name": "RootPins" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "Unspecified",
        "additionalInfo": "Not set, because another entry of the same change could not be!"
      }
    }
  ]
}]
```

### 9.2 Atomic Dynamic Instance Creation (`ACID`) — Order Independence & Rollback

Because `dataConsistencyModel` is `"ACID"`, the CSMS can list `DNSServerController[office]`'s `RootPins` and `Transport` *before* `Address` and `DNSClientController.Servers`. The station creates a transient stand-in for `office` via `INewInstancesSource`, applies the change in semantic dependency order (`Servers` → `Address` → `Transport` → `RootPins`), runs the CSMS and legal NTS-KE DNS pre-flight checks, persists atomically, and activates the new server (automatically defaulting `Port` to `853` for `TLS`):

```json
[2, "req-acid-1", "SetVariables", {
  "dataConsistencyModel": "ACID",
  "setVariableData": [
    {
      "component": { "name": "DNSServerController", "instance": "office" },
      "variable": { "name": "RootPins" },
      "attributeValue": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
      "component": { "name": "DNSServerController", "instance": "office" },
      "variable": { "name": "Transport" },
      "attributeValue": "TLS"
    },
    {
      "component": { "name": "DNSServerController", "instance": "office" },
      "variable": { "name": "Address" },
      "attributeValue": "203.0.113.53"
    },
    {
      "component": { "name": "DNSClientController" },
      "variable": { "name": "Servers" },
      "attributeValue": "dns-1,dns-2,office"
    }
  ]
}]
```

If instead `Transport` had been `"UDP"` (conflicting with `RootPins`), the station rejects the conflicting entries of `office` with `reasonCode: "InvalidValue"` (`"'DNSServerController[office]' is held to a certificate and asked over UDP, which shows none."`) and rolls back `DNSClientController.Servers` with `attributeStatus: "Rolledback"` — never leaving an unencrypted or half-created server in the configuration.

### 9.3 Scoped Atomicity Across Independent Units (`BASE`)

A CSMS updates two existing NTP client groups (`operational` and `legal`) in a single request using `dataConsistencyModel: "BASE"`. The `operational` group's change is valid; the `legal` group violates the invariant `MinInterval == MaxInterval`:

```json
[2, "req-base-1", "SetVariables", {
  "dataConsistencyModel": "BASE",
  "setVariableData": [
    {
      "component": { "name": "NTPClientGroupController", "instance": "operational" },
      "variable": { "name": "MinInterval" },
      "attributeValue": "300"
    },
    {
      "component": { "name": "NTPClientGroupController", "instance": "operational" },
      "variable": { "name": "MaxInterval" },
      "attributeValue": "300"
    },
    {
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "Timeout" },
      "attributeValue": "5"
    },
    {
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "MinInterval" },
      "attributeValue": "60"
    },
    {
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "MaxInterval" },
      "attributeValue": "120"
    }
  ]
}]
```

Because `NTSDeviceModel.BaseUnitOf` assigns each group to its own consistency unit (`group:operational` vs. `group:legal`):

- Both entries of `operational` are **committed** (`Accepted`).
- In `legal`, `MinInterval` and `MaxInterval` are `Rejected` (`InvalidValue`), and `legal.Timeout` is **`Rolledback`** so `legal` remains completely unchanged:

```json
[3, "req-base-1", {
  "setVariableResult": [
    {
      "attributeStatus": "Accepted",
      "component": { "name": "NTPClientGroupController", "instance": "operational" },
      "variable": { "name": "MinInterval" },
      "attributeType": "Actual"
    },
    {
      "attributeStatus": "Accepted",
      "component": { "name": "NTPClientGroupController", "instance": "operational" },
      "variable": { "name": "MaxInterval" },
      "attributeType": "Actual"
    },
    {
      "attributeStatus": "Rolledback",
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "Timeout" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "Unspecified",
        "additionalInfo": "Not set, because another entry of the same change could not be!"
      }
    },
    {
      "attributeStatus": "Rejected",
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "MinInterval" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "InvalidValue",
        "additionalInfo": "'NTPClientGroupController[legal]' checks at one interval, not between two: set MinInterval and MaxInterval to the same value, in one request with the DataConsistencyModel ACID!"
      }
    },
    {
      "attributeStatus": "Rejected",
      "component": { "name": "NTPClientGroupController", "instance": "legal" },
      "variable": { "name": "MaxInterval" },
      "attributeType": "Actual",
      "attributeStatusInfo": {
        "reasonCode": "InvalidValue",
        "additionalInfo": "'NTPClientGroupController[legal]' checks at one interval, not between two: set MinInterval and MaxInterval to the same value, in one request with the DataConsistencyModel ACID!"
      }
    }
  ]
}]
```

### 9.4 Signed Mixed-Privilege Request: `IndependentRequests` vs. `ACID`

A signer holding role `configurator` (`configuration:edit`, **without** `dns:edit`) sends a signed `SetVariablesRequest` containing both `DNSClientController.Servers` and `SecurityCtrlr.OrganizationName` (as verified in `SetVariablesUserRoleTests`):

- With `dataConsistencyModel` omitted (`IndependentRequests`): `DNSClientController.Servers` returns `Rejected` (`reasonCode: "NotAuthorized"`, naming missing `dns:edit`), while `SecurityCtrlr.OrganizationName` returns `Accepted`.
- With `dataConsistencyModel: "ACID"`: **both** entries return `Rejected` (`reasonCode: "NotAuthorized"`), and `SecurityCtrlr.OrganizationName` is **not** modified:

```json
[3, "req-rbac-acid", {
  "setVariableResult": [
    {
      "attributeStatus": "Rejected",
      "component": { "name": "DNSClientController" },
      "variable": { "name": "Servers" },
      "attributeStatusInfo": {
        "reasonCode": "NotAuthorized",
        "additionalInfo": "The signers of this request do not hold 'dns:edit'!"
      }
    },
    {
      "attributeStatus": "Rejected",
      "component": { "name": "SecurityCtrlr" },
      "variable": { "name": "OrganizationName" },
      "attributeStatusInfo": {
        "reasonCode": "NotAuthorized",
        "additionalInfo": "Another entry of this request is not authorized, and with 'ACID' the request is one change!"
      }
    }
  ]
}]
```

### 9.5 Structured Recursive Transaction *(Extended Concept)*

A CSMS performs a multi-step site reconfiguration in a single round trip:

1. **Mandatory outer sequential `ACID` transaction (`tx-site-reconfig`)**:
   - **Step 1 (`tx-dns`, `ACID`)**: Add new encrypted DNS server `dns-site` with CAS guard on `Servers`.
   - **Step 2 (`tx-evses`, `Parallel`, `BASE`)**: Concurrently update disjoint EVSE #1 (`tx-evse-1`, `ACID`) and EVSE #2 (`tx-evse-2`, `ACID`) payment QR settings.
   - **Step 3 (`tx-telemetry`, `ACID`, `onError: "Continue"`)**: Optionally adjust `SampledDataCtrlr` reporting interval inside a savepoint; if rejected, only `tx-telemetry` rolls back while `tx-dns` and `tx-evses` still commit.

```mermaid
flowchart LR
    Root["tx-site-reconfig<br/>ACID · Sequential"] --> S1["1. tx-dns<br/>ACID · RollbackGroup"]
    S1 --> S2["2. tx-evses<br/>BASE · Parallel"]
    S2 --> E1["tx-evse-1<br/>ACID"]
    S2 --> E2["tx-evse-2<br/>ACID"]
    S2 --> S3["3. tx-telemetry<br/>ACID · onError: Continue<br/>(Savepoint)"]
```

```json
[2, "req-recursive-1", "SetVariables", {
  "transactions": [
    {
      "transactionId": "tx-site-reconfig",
      "consistencyModel": "ACID",
      "executionMode": "Sequential",
      "transactions": [
        {
          "transactionId": "tx-dns",
          "consistencyModel": "ACID",
          "onError": "RollbackGroup",
          "setVariableData": [
            {
              "component": { "name": "DNSClientController" },
              "variable": { "name": "Servers" },
              "oldAttributeValue": "dns-1",
              "attributeValue": "dns-1,dns-site"
            },
            {
              "component": { "name": "DNSServerController", "instance": "dns-site" },
              "variable": { "name": "Address" },
              "attributeValue": "192.0.2.53"
            },
            {
              "component": { "name": "DNSServerController", "instance": "dns-site" },
              "variable": { "name": "Transport" },
              "attributeValue": "TLS"
            },
            {
              "component": { "name": "DNSServerController", "instance": "dns-site" },
              "variable": { "name": "RootPins" },
              "attributeValue": "9d2e4f6a8b0c1d3e5f7a9b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f1a2b4c6d8e"
            }
          ]
        },
        {
          "transactionId": "tx-evses",
          "consistencyModel": "BASE",
          "executionMode": "Parallel",
          "transactions": [
            {
              "transactionId": "tx-evse-1",
              "consistencyModel": "ACID",
              "setVariableData": [
                {
                  "component": { "name": "WebPaymentsCtrlr", "evse": { "id": 1 } },
                  "variable": { "name": "URLTemplate" },
                  "attributeValue": "https://pay.example.com/evse1/{token}"
                },
                {
                  "component": { "name": "WebPaymentsCtrlr", "evse": { "id": 1 } },
                  "variable": { "name": "ValidityTime" },
                  "attributeValue": "300"
                }
              ]
            },
            {
              "transactionId": "tx-evse-2",
              "consistencyModel": "ACID",
              "setVariableData": [
                {
                  "component": { "name": "WebPaymentsCtrlr", "evse": { "id": 2 } },
                  "variable": { "name": "URLTemplate" },
                  "attributeValue": "https://pay.example.com/evse2/{token}"
                },
                {
                  "component": { "name": "WebPaymentsCtrlr", "evse": { "id": 2 } },
                  "variable": { "name": "ValidityTime" },
                  "attributeValue": "300"
                }
              ]
            }
          ]
        },
        {
          "transactionId": "tx-telemetry",
          "consistencyModel": "ACID",
          "onError": "Continue",
          "setVariableData": [
            {
              "component": { "name": "SampledDataCtrlr" },
              "variable": { "name": "TxUpdatedInterval" },
              "oldAttributeValue": "60",
              "attributeValue": "30"
            }
          ]
        }
      ]
    }
  ]
}]
```


## 10. Reference Implementation and Test Criteria

### 10.1 Implementation Status in `WWCP_OCPP` and `WWCP_Node`

| Capability | Status | Location in `WWCP_OCPP` / `WWCP_Node` |
|---|---|---|
| `SetVariableData.oldAttributeValue` (JSON & CBOR) | **Implemented & Tested** | `WWCP_OCPPv2.1/DataStructures/Complex/SetVariableData.cs`, `VariableConfig.SetAsync` (centralized CAS + `WriteOnly` secret redaction), `CSMS_Messages_Tests.SetVariables_Conditional_Test`, `DeviceModelTests`, `DNSDeviceModelWritingTests`, `NTSDeviceModelWritingTests`, `OCPPPeerDeviceModel`, `SSHPeerDeviceModel` |
| `SetVariablesRequest.dataConsistencyModel` (JSON & CBOR) | **Implemented & Tested** | `WWCP_OCPPv2.1/Messages/DeviceModel/Variables/SetVariablesRequest.cs`, `DataConsistencyModel.cs` (`IndependentRequests`, `BASE`, `ACID`) |
| `SetVariableStatus.Rolledback` | **Implemented & Tested** | `WWCP_OCPPv2.1/DataStructures/Enums/SetVariableStatus.cs`, `DeviceModel.cs`, `SetVariablesSourceTests`, `DNSDeviceModel.Writing.cs`, `NTSDeviceModel.Writing.cs`, `SSHPeerDeviceModel.cs` |
| `SetVariableStatus.DatabaseTransactionFailed` & `SecurityAccessViolation` | **Defined in Wire Codecs** | `WWCP_OCPPv2.1/DataStructures/Enums/SetVariableStatus.cs` (handlers currently emit `Rejected` + `InternalError` / `NotAuthorized`) |
| `ISetVariablesSource` & `BaseUnitOf` | **Implemented & Tested** | `WWCP_OCPPv2.1/Components/ISetVariablesSource.cs`, `DeviceModel.cs`, `SetVariablesSourceTests.cs`, `DNSDeviceModel`, `NTSDeviceModel`, `SSHPeerDeviceModel`, `TLSClientControllerSource`, `OCPPServingNode` |
| `INewInstancesSource` (transient stand-ins) | **Implemented & Tested** | `WWCP_OCPPv2.1/Components/INewInstancesSource.cs`, `DeviceModel.cs`, `NewInstancesTests.cs`, `DNSDeviceModel`, `NTSDeviceModel`, `SSHPeerDeviceModel`, `OCPPPeerDeviceModel`, `OCPPServingNode.LoginsDeviceModel` |
| Per-entry RBAC + `ACID`/`BASE` whole-request refusal | **Implemented & Tested** | `DeviceModel.SetVariablesAsync(..., SignaturePolicy, ...)`, `SetVariablesUserRoleTests.cs`, `LocalControllerOwnDeviceModelTests.cs` |
| Optimistic snapshot re-check after async pre-flight | **Implemented & Tested** | `DNSDeviceModel.Writing.cs`, `NTSDeviceModel.Writing.cs` (`ValueChanged` on concurrent external edit) |
| Post-response transport cut-over | **Implemented & Tested** | `TLSClientControllerSource.cs`, `OCPPServingNode.DeviceModel.cs`, `OCPPPeerDeviceModel.cs` |
| `OCPPPeerDeviceModel` `ACID` / `BASE` support | **Implemented & Tested** | `ConnectionStore.TryTransaction` (`WWCP_Node`), `OCPPPeerDeviceModel` (`BaseUnitOf`, dependency-ordered atomic create/rotate/handover/remove + secret-redacted CAS), `OCPPPeerDeviceModelTests` |
| `DeviceDataCtrlr` capability discovery variables | **Implemented & Tested** | `WWCP_OCPPv2.1/Components/Logical/DeviceDataCtrlr.cs` (`ForNode`, dynamic `TransactionalComponents`), wired on `AChargingStationNode`, `ABatterySwapStationNode`, `ADeviceModelNode`, and `DeviceModelBridge`; tested in `DeviceModelTests` and `LocalControllerOwnDeviceModelTests` |
| Cross-source Two-Phase Commit (`ITransactionalVariablesSource`) | **Concept (Layer 2)** | `DeviceModel.cs` currently executes each `ISetVariablesSource` as its own transaction |
| Structured recursive `transactions[]` & `transactionResults[]` | **Concept (Layer 2)** | Specified in Section 6; not yet on the wire |

### 10.2 Open Implementation Work (Layer 2 ToDos)

- [ ] **Cross-Source Two-Phase Commit (`ITransactionalVariablesSource`)**:
  Extend `DeviceModel.SetVariablesAsync` so an `ACID` request spanning multiple independent subsystems (for example, adding a DNS server in `DNSDeviceModel` and an NTP server depending on it in `NTSDeviceModel`, or updating `OCPPPeerDeviceModel` alongside `TLSClientControllerSource`) commits or rolls back as **one single request-wide transaction** instead of per-source transactions. Participating sources implement `PrepareAsync(txId, entries)` (validate, stage shadow persistence, hold commit lock/snapshot), `CommitAsync(txId)` (atomic swap & publish), and `AbortAsync(txId)` (discard shadow state and mark entries `Rolledback`). Once implemented, `DeviceDataCtrlr.TransactionScope` upgrades from `PerSource` to `CrossSource` (and test **T15** is enabled).
- [ ] **Structured, Recursive Transactions (`transactions[]` / `transactionResults[]`)**:
  Add the Layer 2 data structures (`SetVariableTransaction`, `ExecutionMode` = `Sequential` | `Parallel`, `TransactionErrorPolicy` = `RollbackGroup` | `RollbackParent` | `Continue`, and `SetVariableTransactionResult`) to `SetVariablesRequest` and `SetVariablesResponse` (both JSON and CBOR), together with a recursive executor in `DeviceModel` enforcing `MaxTransactionDepth`, disjoint write-set conflict detection (`Conflict`) for `Parallel` branches, sequential state visibility across child transactions, and savepoint rollback for `onError: "Continue"`. Once implemented, `DeviceDataCtrlr` advertises `RecursiveTransactionsSupported = true` and `MaxTransactionDepth` (e.g., `4`), covering tests **T16–T18**.

### 10.3 Test Criteria

An implementation claiming conformance to this white paper should pass the following test cases (T1–T14 cover Layer 1; T15–T18 cover Layer 2):

| ID | Layer | Scenario | Expected Result |
|---|---|---|---|
| **T1** | L1 | `IndependentRequests` with one valid entry and one `ReadOnly` entry. | Valid entry `Accepted`; read-only entry `Rejected` (`ReadOnly`); valid change persisted. |
| **T2** | L1 | `ACID` with one valid entry and one `ReadOnly` / `InvalidValue` entry on the same source. | Invalid entry `Rejected`; valid sibling `Rolledback`; no state modified on disk or in memory. |
| **T3** | L1 | `ACID` containing a plain variable without an `ISetVariablesSource` (non-rollbackable). | Plain variable `Rejected` (`UnsupportedParam`), never silently mutated. |
| **T4** | L1 | `ACID` creating a new component instance (`Servers` + `Address` + `Transport = TLS` + `RootPins`) in reverse array order. | All entries `Accepted`; stand-in invisible to concurrent `GetVariables` prior to commit; new instance persisted and active afterwards. |
| **T5** | L1 | `IndependentRequests` attempting to create a new instance with mandatory interdependent fields (e.g., `DNSServerController`). | Rejected (`InvalidValue`), instructing caller to use `ACID` or `BASE`; nothing created. |
| **T6** | L1 | `BASE` updating two independent units (e.g., two NTP groups or two DNS servers) where unit 1 is valid and unit 2 violates an invariant. | Unit 1 entries `Accepted`; unit 2 causing entries `Rejected`, unit 2 valid siblings `Rolledback`. |
| **T7** | L1 | Conditional update (`oldAttributeValue`) matching current value vs. stale value. | Matching value `Accepted`; stale value `Rejected` (`ValueChanged`); under `ACID`, siblings `Rolledback`. |
| **T8** | L1 | Concurrent modification by local Web UI / TOFU while an async pre-flight check is running. | Commit aborted; all entries `Rejected` (`ValueChanged`); local change preserved intact. |
| **T9** | L1 | `ACID` request with an entry that would cut off CSMS DNS resolution (`CSMSUnreachable`). | All entries of the unit `Rejected` (`CSMSUnreachable`); previous working configuration preserved. |
| **T10** | L1 | Persistence failure (simulated disk/DB write error) during commit. | All entries `Rejected` (`InternalError`) or `DatabaseTransactionFailed`; in-memory runtime state remains unchanged. |
| **T11** | L1 | Signed request with mixed permissions (`configuration:edit` allowed, `dns:edit` denied), sent first with `IndependentRequests`, then with `ACID`. | `IndependentRequests`: `SecurityCtrlr` `Accepted`, `DNSClientController` `Rejected` (`NotAuthorized`). `ACID`: both `Rejected` (`NotAuthorized`), nothing applied. |
| **T12** | L1 | Unauthorized signer sending `oldAttributeValue` guess on a protected or `WriteOnly` variable. | `Rejected` (`NotAuthorized`) — never `ValueChanged`; failed CAS on `WriteOnly` by authorized caller never leaks current value in `additionalInfo`. |
| **T13** | L1 | `GetVariables` on `DeviceDataCtrlr` capability variables (`ConditionalUpdatesSupported`, `SupportedConsistencyModels`, `TransactionScope`, `TransactionalComponents`, `RecursiveTransactionsSupported`, `MaxTransactionDepth`) and `SetVariables` write attempt. | All 6 `Accepted` with accurate values; `TransactionalComponents` reflects newly registered `ISetVariablesSource` components dynamically and excludes plain components; `SetVariables` rejected with `ReadOnly`. |
| **T14** | L1 | `GetVariables` capability discovery addressed to a Local Controller (`ADeviceModelNode`). | Answered from the Local Controller's own `DeviceDataCtrlr` without forwarding to stations behind it. |
| **T15** | L2 | Cross-source `ACID` request spanning two subsystems where subsystem 2 fails during `PrepareAsync`. | Subsystem 1 aborted; subsystem 1 entries `Rolledback`; subsystem 2 failing entry `Rejected`. |
| **T16** | L2 | Recursive `Sequential` transaction `[T1, T2]` where `T2` uses `oldAttributeValue` matching the value written by `T1`. | Both `T1` and `T2` `Committed`. |
| **T17** | L2 | Recursive `Parallel` transaction with two branches writing the same variable. | Conflicting branches rejected before execution (`Conflict`); no partial writes. |
| **T18** | L2 | Outer `ACID` transaction with an inner `ACID` child having `onError: "Continue"` that fails validation. | Inner child rolled back (`Rejected` / `Rolledback`); outer transaction commits (`PartiallyCommitted`). |


## 11. Related White Papers and References

- [Advanced OCPP v2.x Device Model (Overview)](README.md) — Overview of the OCPP v2.x Device Model, its architectural limitations, and companion specifications.
- [Structured & Typed Values for the OCPP v2.x Device Model](StructuredDeviceModelValues.md) — Companion specification introducing wire-format-agnostic `Array`, `Object`, `Binary`, and `Any` data types, `NativeJSON` / `NativeCBOR` value encodings, semantic CAS, structured patches (`MergePatch` / `JsonPatch` / `SetAddRemove`), and `DeviceDataCtrlr` capability discovery.
- [Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](RoleBasedDeviceModelAccess.md) — Applying the unified node role model (`systemadmin`, `installer`, `cpo`, `support`, `viewer`, `ReadSecrets`) to Device Model reads, writes, reports, monitoring, and privileged secret access.
- [Role-Based Access Control (RBAC) in EV Charging Infrastructure](../RBAC/README.md) & [Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md) — Unified RBAC architecture, bidirectional OCPP request/response authorization, policy enforcement, and EU CRA / NIS2 compliance.
- [Signed OCPP Messages](../SignedMessages/README.md) — End-to-end JWS/COSE message signatures, protected OCPP frame headers, and canonicalization.
- [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md) — Connection-level roles and permissions.
- [Secure Name Resolution for OCPP](../SecureDNS/README.md) & [DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md) — Real-world consumer of `ACID`, `BASE`, `INewInstancesSource`, `oldAttributeValue`, and CSMS/NTS-KE liveness pre-flight checks.
- [Secure Time Synchronization for OCPP](../SecureTimeSync/README.md) & [NTS Client Configuration](../SecureTimeSync/NTSClientConfiguration.md) — Real-world consumer of `ACID`, `BASE` per client group, `oldAttributeValue`, and legal metrological logging.
- [CSMS Migration with EVQI Transport Extensions](../SecureConnections/CSMSMigration.md) — Multi-writer migration scenarios and analysis of why atomic peer updates and CAS matter (§4.4).
- [Key Pins Specification](../SecureConnections/KeyPinsSpecification.md) & [Raw Public Keys](../SecureConnections/RawPublicKeys.md) — Atomic pin-set + version updates and post-response connection cut-over.
- [OCPP over SSH](../SecureConnections/SSH-Transport.md) — Atomic `SSHPeerController` creation with mandatory host-key/CA pinning.
- [ISO 15118 via OCPP 2.1](../ISO15118ViaOCPP/README.md) — Atomic policy transitions for ISO 15118 communication profiles.
- [RFC 9110 §13.1.1 — HTTP `If-Match` Conditional Requests](https://datatracker.ietf.org/doc/html/rfc9110#section-13.1.1) — Conceptual foundation for optimistic concurrency control.
- Open Charge Alliance, *OCPP 2.1 Edition 2, Part 2 — Specification* (Use Case B05 *Set Variables*).
