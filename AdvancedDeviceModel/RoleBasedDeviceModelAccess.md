White Paper

# Role-Based Access Control (RBAC) for the OCPP v2.x Device Model

*Draft 0.1, 2026-12-12.*
*Companion specification to [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md), [Structured & Typed Values for the OCPP v2.x Device Model](StructuredDeviceModelValues.md), [Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md), [EVQI Role-Based Access Control](../RBAC/README.md), [Signed OCPP Messages](../SignedMessages/README.md), and [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md). See also the [Advanced OCPP v2.x Device Model overview](README.md).*

Standard OCPP v2.0.1 and v2.1 define a static, actor-blind mutability model on every Device Model variable: `ReadOnly`, `ReadWrite`, or `WriteOnly`. Every authenticated connection is treated as an all-powerful CSMS with identical privileges across every component — from display language and EVSE availability down to grid power limits, fiscal meter parameters, TLS trust anchors, and Basic Authentication passwords.

In real charging infrastructure, this all-or-nothing assumption breaks down across operational, cybersecurity, and legal-metrology boundaries:

- An **installer** must configure grid connection limits, cable ampacity, fiscal meters, and calibration certificates, while a **CSMS / CPO** must not be able to override electrical safety limits or weaken metrological configuration.
- A **telephone support agent** should inspect EVSE state and release stuck cables, without reading network topology, credentials, or logs.
- A **system administrator** (`systemadmin`) — or an explicitly authorized **dual-control secret reader** (`ReadSecrets` + component read permission) — must be able to inspect stored secrets during audits or disaster recovery, whereas every other actor must see those same variables strictly as `WriteOnly`.
- **Hardware claims** (`evses`, `nameplate`), **trust roots** (`certificates:edit`), and **the authorization policy itself** (`signatures:edit`) must remain strictly outside both CPO and installer reach.

This concept paper specifies how the EVQI / `WWCP_Node` role model applies uniformly to the OCPP v2.x Device Model (and its OCPP 1.6 configuration-key projection) across **OCPP messages**, **local Web UI / JSON API**, and **SSH CLI**, documents the mechanisms **already implemented and tested** in the reference stack (`WWCP_Core`, `WWCP_Node`, `WWCP_OCPP`, `ChargingStation`, `LocalController`), and defines the remaining design extensions.


## Contents

1. [Why Static OCPP Mutability Is Not Enough](#1-why-static-ocpp-mutability-is-not-enough)
2. [One Unified Role and Permission Model](#2-one-unified-role-and-permission-model)
3. [The Four-Layer Device Model Access Decision Chain](#3-the-four-layer-device-model-access-decision-chain)
4. [Mapping Device Model Targets to Resources and Roles](#4-mapping-device-model-targets-to-resources-and-roles)
5. [Secrets, `WriteOnly` Variables, and Privileged Secret Reading](#5-secrets-writeonly-variables-and-privileged-secret-reading)
6. [Per-Entry Behavior Across All Device Model Operations](#6-per-entry-behavior-across-all-device-model-operations)
7. [Real-World Examples from the Reference Implementation](#7-real-world-examples-from-the-reference-implementation)
8. [Concept Extensions (Next Evolutionary Steps)](#8-concept-extensions-next-evolutionary-steps)
9. [Security Considerations and Audit Requirements](#9-security-considerations-and-audit-requirements)
10. [Implementation Status and Test Criteria](#10-implementation-status-and-test-criteria)
11. [Related White Papers and References](#11-related-white-papers-and-references)


## 1. Why Static OCPP Mutability Is Not Enough

In standard OCPP v2.1, a variable's `VariableAttribute.mutability` is a single global property (`ReadOnly`, `ReadWrite`, `WriteOnly`) that ignores *who* is calling and *over which channel* the request arrived:

| Real-World Requirement | Standard OCPP v2.1 | Required Role-Aware Behavior |
|---|---|---|
| **Installer vs. CSMS / CPO separation** | If `SampledDataCtrlr` or electrical limits are `ReadWrite`, the CSMS can modify them too. | Editable by `installer` (`meters:edit`, `power:edit`, `calibration:edit`); `ReadOnly` for `cpo` / CSMS. |
| **Owner / `systemadmin` secret recovery** | `WriteOnly` hides passwords and TOTP secrets from everyone permanently, including the owner. | `WriteOnly` for normal actors (`cpo`, `viewer`, `installer`), readable by `systemadmin` or explicit `ReadSecrets` role (with audit trail). |
| **Multi-homing & CSMS migration** | Any connected CSMS has identical write power over peer configuration. | Only `Primary` writes peer configuration; `Successor` may only toggle another peer's `ConnectionMode` during handover; `Observer` is read-only. |
| **Least-privilege support & monitoring** | `GetBaseReport` dumps the entire inventory to any caller. | Reports filter out every component/variable the caller lacks `:read` permission for; `SetVariableMonitoring` requires `:edit`. |
| **Self-protection of security policy** | No separation between general config and trust/policy config. | `MessageSignatureController` and `SignerRoleController` require `signatures:edit` (`systemadmin` only), unoverrideable by policy entries. |


## 2. One Unified Role and Permission Model

Rather than inventing an OCPP-specific permission vocabulary, Device Model access control reuses the exact same role and permission model used by every `WWCP_Node`'s Web UI and SSH CLI (`WWCP_Node/Web/Role.cs`, `WWCP_Node/Web/NodeResources.cs`, specified in [OCPP Role-Based Access Control §4.1](../RBAC/OCPPRoleBasedAccess.md#41-unified-node-resources-and-default-role-matrix)).

### 2.1 Permission Grammar

Every permission has the form **`<resource>:<operation>`**, with three operations:
- `read` — inspect state or configuration (`GetVariables`, `GetBaseReport`, `GetReport`, `GetConfiguration`, local Web UI tree).
- `edit` — mutate configuration or attach variable monitors (`SetVariables`, `SetVariableMonitoring`, `ChangeConfiguration`).
- `run` — trigger operational actions (`Reset`, `UnlockConnector`, `SyncNetworkTime`, `TestTimeServer`, `RequestStartTransaction`).

Wildcards `*:read`, `*:edit`, and `*:run` match all resources of the node.

### 2.2 Built-In Roles Across Node Types

Roles are data (configurable per node, except `systemadmin` which cannot be narrowed):

| Role | Scope | Key Permissions | Typical Device Model Reach |
|---|---|---|---|
| **`systemadmin`** | Every node (`WWCPNode.AdminRole`) | `*:read`, `*:edit`, `*:run` *(unnarrowable)* | Full read/write across all components, exclusive holder of `signatures:edit` and `certificates:edit` (trust roots), hardware claims (`evses`, `nameplate`), and **secret reading**. |
| **`installer`** | Charging Station (`StationAccess.Installer`) | All `cpo` permissions **plus** `power:edit`, `calibration:edit`, `meters:edit/run`, `commissioning:edit/run` | Commissions physical power/cable limits, fiscal meters, `SampledDataCtrlr`, calibration certificates, and OCPP-over-SSH commissioning. **Cannot** change `evses`/`nameplate`, trust roots (`certificates:edit`), or `signatures:edit`. |
| **`cpo`** | Charging Station (`StationAccess.CPO`) & Local Controller (`LocalControllerAccess.CPO`) | `*:read`, `dns:edit/run`, `nts:edit/run`, `connections:edit/run`, `certificates:run` *(CSR only)*, `v2g:edit`, `availability:edit`, `display:edit/run`, `session:run`, `providers:edit`, `firmware:edit`, `monitoring:edit`, `authorization:edit`, `tickets:edit`, `operator:edit` | Day-to-day CSMS operations (network, peers, display, tariffs, sessions, local auth list, charging tickets, non-metrological firmware). **Cannot** modify `power`, `meters` (`SampledDataCtrlr`), `calibration`, `commissioning`, `certificates:edit`, or `signatures:edit`. |
| **`support`** | Every node (`Role.Support` + station `unlock:run`) | `state:read/run`, `reset:run` *(idle only)*, `unlock:run` *(station)* | Read live EVSE/connection state, trigger status reports, idle-only reset, release stuck cable. **No** configuration read/write, **no** logs, **no** immediate reset. |
| **`viewer`** | Every node (`Role.Viewer`) | `*:read` | Read-only access to non-secret Device Model variables; refused on `SetVariables` and `SetVariableMonitoring`. |
| **`ReadSecrets`** | Orthogonal capability role (`DeviceModel.ReadSecretsRole`) | *(No resource permissions of its own)* | Grants secret-reading capability on `IsSecret` variables **only when combined** with `<resource>:read` on the target component (via multi-role key or dual-signature co-signing). |

> [!IMPORTANT]
> **Metrological separation (EU MID / MessEG):** On a Charging Station, `IsMetrologicallyRelevant` is derived automatically by the station (`CalibrationCertificates.Count > 0 || any EVSE has a configured meter`). Both inputs require `calibration:edit` or `meters:edit` (`installer` only). Consequently, a `cpo` / CSMS cannot downgrade a station's metrological status to bypass the `calibration:edit` requirement on firmware updates.


## 3. The Four-Layer Device Model Access Decision Chain

Effective authorization for any Device Model access is the **intersection** of four layers — no later layer may escalate past an earlier refusal:

```text
Incoming Device Model Request (GetVariables / SetVariables / GetReport / SetVariableMonitoring)
   │
   ▼  Layer 1: Transport & Connection Gate
   │  • Connection rights profile (ConnectionRolesAndRights): connection.Holds(resource:op)
   │  • Peer role rules (e.g., OCPPPeerDeviceModel: Primary vs. Successor vs. Observer)
   │  → Refused with PolicyViolationKinds.ConnectionNotAuthorized / SecurityError
   │
   ▼  Layer 2: Fine-Grained Policy Table (SignaturePolicy.PolicyEntries)
   │  • Matches (action, direction, version, component, variable, instance, evse)
   │  • Most-specific entry wins; equal-specificity ambiguity is refused (fail-closed)
   │  • Supports Unsigned (e.g., pin-set signers), AnySigner, anyOf/allOf, quorum (n of m keys)
   │  • Policy self-protection: PolicyPermission ("signatures:edit") cannot be bypassed
   │
   ▼  Layer 3: Component/Variable Resource RBAC (ResourceOfComponent → resource:read|edit)
   │  • Checked against verified signer roles (or authenticated local Web/SSH user roles)
   │  • Refused per entry with NotAuthorized (whole request refused under ACID/BASE)
   │
   ▼  Layer 4: Variable Mutability & Secret Sensitivity Gate
      • ReadOnly rejects writes before CAS; WriteOnly blocks reads for normal roles
      • IsSecret variables readable via GetVariables ONLY if Mode != Off AND
        a valid signature holds "systemadmin" or "ReadSecrets"
      • Authorization ALWAYS executes BEFORE CAS (oldAttributeValue) → zero oracle leakage
```

### Key Invariant: Connection Rights Cap Signer Rights

In `SignaturePolicy.DecideVariable` (`WWCP_CoreData/DataStructures/SignaturePolicy.MessagePolicy.cs`), Layer 1 runs **before** checking message signatures:
> *"What the connection may not carry, nobody's signature brings over it."*

If a connection is bound to a read-only `Observer` or `peer.service` profile, even a message carrying a valid `systemadmin` signature is rejected on that channel. Conversely, on a full `Primary` connection, the message signature determines whether the caller acts as `cpo`, `installer`, `support`, or `systemadmin`.


## 4. Mapping Device Model Targets to Resources and Roles

### 4.1 Default Component-to-Resource Mapping (Implemented Today)

Every node inherits `SignaturePolicy.DefaultResourceOfComponent` (`WWCP_CoreData`), and each node type overrides components specific to its domain:

| Component | Node Type | Mapped Resource | Typical Writers |
|---|---|---|---|
| `DNSClientController`, `DNSServerController` | All nodes | `dns` | `cpo`, `installer`, `systemadmin` |
| `ClockCtrlr`, `NTPController`, `NTPClientGroupController`, `NTPClientController`, `NTSClientController` | All nodes | `nts` | `cpo`, `installer`, `systemadmin` |
| `MessageSignatureController`, `SignerRoleController` | All nodes | `signatures` *(self-protected)* | **`systemadmin` only** |
| `SSHClientController`, `TLSClientController`, `SSHPeerController` | Charging Station | `connections` | `cpo`, `installer`, `systemadmin` |
| `SampledDataCtrlr` | Charging Station | `meters` | **`installer`, `systemadmin`** *(not `cpo`!)* |
| `EVQICtrlr` | Local Controller | `certificates` | **`systemadmin` only** |
| `TLSClientController` | Local Controller | `csms` | `cpo`, `systemadmin` |
| `OCPPServerController`, `StationLoginController`, `StationLoginGroupController` | Local Controller | `stations` | `systemadmin` *(or station-admin role)* |
| *(Any other component)* | All nodes | `configuration` | `systemadmin` *(unless delegated)* |

### 4.2 OCPP 1.6 Configuration Key Projection

On dual-stack nodes, OCPP 1.6 `ChangeConfiguration` and `GetConfiguration` follow the exact same key-by-key resource mapping:
- Key prefixes identify the underlying component (`dns.*` → `dns`, `ntp.*` / `nts.*` / `ntske.*` → `nts`, `MeterValueSampleInterval` / `MeterValuesSampledData` → `meters` via `SampledDataCtrlr`, others → `configuration`).
- An unauthorized write returns `Rejected`; an unauthorized named read returns `unknownKey`, and an unfiltered `GetConfiguration` omits unauthorized keys silently.

### 4.3 Domain-Specific Exceptions: Connection-Bound Pin Sets

Some variables use a dedicated cryptographic trust chain outside normal user roles. In `ChargingStation.SignerRoles.cs`, TLS and SSH **pin-set variables** (e.g., `TLSClientController.ServerKeyPins`) receive explicit `MessagePolicyEntry` entries with `Require = SignerRequirement.Unsigned` at the `(SetVariables, Component, Variable)` level so the policy table defers authorization to the station's connection-specific **pin-set signer verifier** ([Key Pins Specification](../SecureConnections/KeyPinsSpecification.md)) rather than rejecting valid CSMS pin-set keys that hold no node role.


## 5. Secrets, `WriteOnly` Variables, and Privileged Secret Reading

Standard OCPP v2.1 lumps two fundamentally different concepts under `MutabilityTypes.WriteOnly`:

1. **Action / Trigger Variables** (not secrets): e.g., `OCPPPeerController.Remove`, `StationLoginController.SSHKeyAdd`, `StationLoginController.SSHKeyRemove`. Reading them has no meaningful state to return — even for a `systemadmin`.
2. **Secret Variables** (`Mutability = WriteOnly` **and** `VariableConfig.IsSecret = true`): e.g., `SecurityCtrlr.BasicAuthPassword`, `WebPaymentsCtrlr.SharedSecret`, `OCPPPeerController.BasicAuthPassword`, `StationLoginController.Password`, `StationLoginController.TOTPSecret`, `ModbusTLSClientController.Password` / `TOTPSecret`.

### 5.1 Rules for Secret Reading Over OCPP (`GetVariables`)

Implemented in `DeviceModel.MayReadSecrets` and `DeviceModel.GetVariable` (`WWCP_OCPPv2.1/Components/DeviceModel.cs`) and verified by `ReadSecretsTests.cs`:

1. **Both permissions are required:** To read an `IsSecret` variable via `GetVariables`, the request **MUST**:
   - Pass `SignaturePolicy.DecideVariable(..., "read")` for the component's resource (otherwise `Rejected` with `NotAuthorized`), **AND**
   - Carry at least one **verified** (`VerificationStatus.ValidSignature`) signature whose signer holds either **`systemadmin`** (`DeviceModel.AdminRole`) or **`ReadSecrets`** (`DeviceModel.ReadSecretsRole`).
2. **Dual-control (four-eyes) support out of the box:** Because `ReadSecrets` carries *no* resource permissions of its own, a single key holding only `ReadSecrets` is rejected with `NotAuthorized`. Secret reading succeeds either with:
   - One `systemadmin` signature,
   - One signer holding both `[cpo, ReadSecrets]`, or
   - **Two separate signatures** on the same `GetVariablesRequest`: one holding `cpo` (`*:read`) and a second holding `ReadSecrets`!
3. **Fail-closed when signature policy is `Off`:** When `SignaturePolicy.Mode == Off`, no signatures are evaluated and no roles are assigned — therefore **nobody** can read secrets over OCPP, even if a request happens to carry a `systemadmin` signature. Unsigned/internal calls to `DeviceModel.GetVariables(variableData, configs)` default to `MayReadSecrets = false`.
4. **Non-privileged readers see `WriteOnly`:** A caller who may read the controller (e.g., `cpo` or `viewer`) but holds neither `systemadmin` nor `ReadSecrets` receives `Rejected` with `reasonCode = "WriteOnly"` and `attributeValue = null`.
5. **Never in bulk reports:** `GetBaseReport` and `GetReport` (`NotifyReport`) **never** emit `WriteOnly` / `IsSecret` values — not even for `systemadmin` or `ReadSecrets`. Secret retrieval over OCPP always requires an explicit, individually named `GetVariables` request.

### 5.2 Rules for Secret Reading on the Local Web UI / JSON API

Implemented in `OCPPServingHTTPAPI.DeviceModelTree.cs` and `OCPPServingNode.DeviceModelTree.cs`:
- `GET /api/v1/ocpp/deviceModel` requires the permission to read OCPP messages (`ToReadTheOCPPMessages`).
- It computes `showWriteOnly = Node.RolesOf(user).Any(role => role.IsSystemAdmin)`.
- For `systemadmin`, the response sets `"writeOnlyShown": true` and includes the actual values of `WriteOnly` variables (*"a systemadmin is hidden nothing"*).
- For every other user (including `cpo` and `viewer`), `"writeOnlyShown": false` is returned and each `WriteOnly` value is replaced by `{ "hidden": true, "type": "Actual", "mutability": "WriteOnly", "secret": true }`.

### 5.3 Secret Redaction During Conditional Writes (`oldAttributeValue`)

As specified in [Safe & Secure OCPP v2.x Device Model Updates §3.4](SafeAndSecureDeviceModelUpdates.md#34-secret-and-writeonly-variable-redaction):
- Authorization runs **before** CAS comparison (`VariableConfig.SetAsync` / `DeviceModel.SetVariablesAsync`), so an unauthorized caller guessing `oldAttributeValue` always receives `NotAuthorized`, never `ValueChanged`.
- When an authorized caller supplies a wrong `oldAttributeValue` on a `WriteOnly` or `IsSecret` variable, the station returns `Rejected` (`ValueChanged`) with a generic message that **never echoes the stored secret**.


## 6. Per-Entry Behavior Across All Device Model Operations

| OCPP Operation | Required Permission (per entry) | Unauthorized Behavior | Secret (`IsSecret`) Handling |
|---|---|---|---|
| **`GetVariables`** | `<resource>:read` | Entry `Rejected` (`NotAuthorized`), other entries still answered | Returned only if `MayReadSecrets` (`systemadmin` or `ReadSecrets` + `<resource>:read`); otherwise `Rejected` (`WriteOnly`). |
| **`GetBaseReport` / `GetReport`** | `<resource>:read` | Unauthorized variables silently omitted; if none remain, `EmptyResultSet` (no `NotifyReport` sent) | `WriteOnly` / `IsSecret` values **never** included in reports. |
| **`SetVariables` (`IndependentRequests`)** | `<resource>:edit` | Unauthorized entry `Rejected` (`NotAuthorized`); authorized entries applied | Evaluated before CAS; failed CAS never echoes secret. |
| **`SetVariables` (`ACID` / `BASE`)** | `<resource>:edit` | **Entire request refused** (`NotAuthorized` on every entry); zero entries executed | Same as above; atomic rollback on any failure. |
| **`SetVariableMonitoring`** | `<resource>:edit` | Monitor entry `Rejected` (`NotAuthorized`); reading is not enough to attach monitors | Monitoring prohibited on `WriteOnly` / `IsSecret` variables. |
| **`ClearVariableMonitoring` / `SetMonitoringBase` / `SetMonitoringLevel`** | `monitoring:edit` | Whole request refused (`SecurityError`) | N/A |
| **`GetMonitoringReport`** | `monitoring:read` | Whole request refused (`SecurityError`) | N/A |


## 7. Real-World Examples from the Reference Implementation

The following concrete cases are already implemented and verified by automated tests across `WWCP_OCPP`, `WWCP_Node`, `ChargingStation`, and `LocalController`:

### Example 1: Reading `WebPaymentsCtrlr.SharedSecret` & `SecurityCtrlr.BasicAuthPassword` (Dual-Control & `systemadmin`)
*Code:* `WWCP_OCPPv2.1/Components/DeviceModel.cs` (`MayReadSecrets`), `SecurityCtrlr.cs` & `WebPaymentsCtrlr.cs` (`IsSecret = true`) · *Tests:* `WWCP_OCPPv2.1_Tests/Extensions/E2ESecurityExtensions/ReadSecretsTests.cs`

- `systemadmin` sends signed `GetVariables(WebPaymentsCtrlr.SharedSecret)` → **`Accepted` + plaintext secret**.
- `cpo` + `ReadSecrets` (either on one key or **two separate signatures** on the same request) → **`Accepted` + plaintext secret**.
- `cpo` alone → **`Rejected` (`WriteOnly`)**, while `WebPaymentsCtrlr.ValidityTime` in the same controller returns **`Accepted` (`"30"`)**.
- `ReadSecrets` alone (without `*:read` / component read permission) → **`Rejected` (`NotAuthorized`)**.
- `SignaturePolicy.Mode = Off` (even with `systemadmin` signature) → **`Rejected` (`WriteOnly`)**.

### Example 2: Local Device Model Tree API Hiding `WriteOnly` for Non-Admins
*Code:* `WWCP_OCPP_Node/Serving/OCPPServingHTTPAPI.DeviceModelTree.cs`, `OCPPServingNode.DeviceModelTree.cs`, `Frontend/src/pages/deviceModel.ts` · *Tests:* `Frontend/src/pages/deviceModel.test.ts`

- `GET /api/v1/ocpp/deviceModel` called by `systemadmin` → `"writeOnlyShown": true`, `BasicAuthPassword: { "value": "s3cr3t-...", "mutability": "WriteOnly", "secret": true }`.
- Same endpoint called by `cpo` or `viewer` → `"writeOnlyShown": false`, `BasicAuthPassword: { "hidden": true, "mutability": "WriteOnly", "secret": true }`.

### Example 3: Installer vs. CPO Separation on a Charging Station
*Code:* `ChargingStation/Web/StationAccess.cs`, `ChargingStation/ChargingStation.SignerRoles.cs`

- `SampledDataCtrlr` maps to `meters`. A `cpo` signer (`*:read`, no `meters:edit`) may read metering settings (`GetVariables`), but a `SetVariables` changing `SampledDataCtrlr` is refused (`NotAuthorized`, needs `meters:edit`). An `installer` signer (`meters:edit`) succeeds.
- `MessageSignatureController` and `SignerRoleController` map to `signatures`. Neither `cpo` nor `installer` may modify them — only `systemadmin` (`signatures:edit`).

### Example 4: Per-Entry Filtering of `GetBaseReport`, `GetReport`, and `SetVariableMonitoring`
*Code:* `WWCP_OCPPv2.1/Components/DeviceModel.cs`, `WWCP_OCPPv2.1/Components/VariableMonitors.cs` · *Tests:* `WWCP_OCPPv2.1_Tests/CSMS/ReportsPerEntryTests.cs`

- A `configurator` signer holding `[configuration:read, configuration:edit]` (without `security:read/edit`) requests `GetBaseReport(FullInventory)`: `SecurityCtrlr` entries are omitted cleanly while all other components are reported.
- Requesting `GetReport` specifically for `SecurityCtrlr` returns `EmptyResultSet` (zero `NotifyReport` frames).
- Calling `SetVariableMonitoring` with one `SecurityCtrlr` variable and one `configuration` variable rejects the first (`NotAuthorized`, citing `security:edit`) while accepting the second. A `viewer` holding `*:read` is rejected on both (`configuration:edit`).

### Example 5: Mixed-Privilege `SetVariables` with `ACID` and CAS Oracle Prevention
*Code:* `WWCP_OCPPv2.1/Components/DeviceModel.cs` · *Tests:* `WWCP_OCPPv2.1_Tests/CSMS/SetVariablesUserRoleTests.cs`

- A `configurator` signer sends a single `SetVariablesRequest` targeting both `SecurityCtrlr` (`configuration:edit` allowed in test) and `DNSClientController` (`dns:edit` denied):
  - Under `IndependentRequests`: `SecurityCtrlr` is `Accepted`, `DNSClientController` is `Rejected` (`NotAuthorized`).
  - Under `ACID`: **both** entries are `Rejected` (`NotAuthorized`), and nothing is applied.
- An unauthorized signer attempting a CAS probe (`oldAttributeValue: "wrong-guess"`) receives `NotAuthorized` — never `ValueChanged`.

### Example 6: Peer-Role Authorization on `OCPPPeerDeviceModel`
*Code:* `WWCP_OCPP_Node/OCPPPeerDeviceModel.cs` · *Tests:* `WWCP_OCPP_Node_Tests/Connections/OCPPPeerDeviceModelTests.cs`

- Even before message signatures are enabled, `OCPPPeerDeviceModel` enforces peer-role rules derived from the authenticated connection's `PeerRole`:
  - Only the `Primary` peer (or local node) may add, reconfigure, or remove peers and write `OCPPPeersController` rate limits.
  - A `Successor` peer may **only** write `ConnectionMode` on *other* peers (e.g., putting the old primary `OnDemand` during a permitted handover when `MayTakeOver = true` and `BootNotification` is `Accepted`).
  - An `Observer` or `Secondary` peer receives `SecurityError` on every write attempt.


## 8. Concept Extensions (Next Evolutionary Steps)

While the core model above is already running in production code, five concrete extensions will make Device Model RBAC complete:

### 8.1 Variable-Level Resource & Role Metadata (Beyond Component-Level Mapping)

Currently, `SignaturePolicy.ResourceOfComponent(String Component)` maps exclusively at the **component** level. Standard OCPP v2.1 components, however, often group variables of very different sensitivity under one component name:

| Standard OCPP Component | Low-Sensitivity / Operational Variable (`cpo`) | High-Sensitivity / Installer or Admin Variable |
|---|---|---|
| `SecurityCtrlr` | `OrganizationName`, `Identity` (`connections` / `operator`) | `BasicAuthPassword`, `SecurityProfile`, `CertSigningRepeatTimes` (`connections` / `certificates` / `systemadmin`) |
| `SmartChargingCtrlr` | `ACPhaseSwitchingSupported`, schedule preferences (`session`) | `ExternalControlSignalsEnabled`, physical electrical caps (`power` → `installer`) |
| `OCPPCommCtrlr` | `HeartbeatInterval`, `MessageTimeout` (`configuration` / `cpo`) | `NetworkConfigurationPriority`, `ActiveNetworkProfile` (`connections`) |
| `DeviceDataCtrlr` | Read-only capability discovery (`*:read`) | `BytesPerMessage`, `ItemsPerMessage`, `ConfigurationValueSize` (`configuration` → `systemadmin`) |

**Extension:** Extend the mapping hook to `ResourceOfVariable(Component, Variable, Instance?, EVSE?)` (with `ResourceOfComponent(Component)` as fallback) and allow `ControllerVariable` / `VariableConfig` to declare default `ReadResource` / `EditResource` metadata directly on the variable definition. Policy-table entries (`MessagePolicyEntry`) continue to take precedence when more specific.

### 8.2 Consistent `IsSecret` Coverage Across All Secret Variables

Today `IsSecret = true` is set on `SecurityCtrlr.BasicAuthPassword` and `WebPaymentsCtrlr.SharedSecret`, whereas `OCPPPeerController.BasicAuthPassword`, `StationLoginController.Password` / `TOTPSecret`, and `ModbusTLSClientController.Password` / `TOTPSecret` currently set `WriteOnly = true` without `IsSecret = true` (and `OCPPPeerDeviceModel.PeerValue("BasicAuthPassword")` returns `""`).

**Extension:** Mark every genuine credential (`BasicAuthPassword`, `Password`, `TOTPSecret`, `SharedSecret`) with `IsSecret = true` (distinguishing them cleanly from `WriteOnly` action triggers like `Remove`, `SSHKeyAdd`, `SSHKeyRemove`) and provide an internal secret-read path gated strictly by `MayReadSecrets` (OCPP) or `IsSystemAdmin` (local API), plus mandatory audit logging.

### 8.3 Role-Aware Effective Mutability Introspection

Today `GetBaseReport` and `GetReport` emit the variable's *static* `mutability` (`ReadWrite`), even when the requesting role (e.g., `cpo` reading `SampledDataCtrlr`) has only `:read` and will be rejected on `SetVariables`.

**Extension:** Optionally include an **`effectiveMutability`** (or `effectiveAccess`: `ReadOnly` | `ReadWrite` | `WriteOnly`) attribute/field in `NotifyReport` and `GetVariableResult` computed for the authenticated caller's effective permissions — allowing CSMS and local Web UIs to disable read-only fields proactively without trial-and-error `SetVariables` rejections.

### 8.4 Unified Intersection with Connection Profiles & Peer Roles

As noted in [Roles and Rights of Connections §7.4](../SecureConnections/ConnectionRolesAndRights.md#74-no-single-intersection), inbound logins, outbound peer roles, and message signature policies should evaluate against one unified effective-permission set per incoming request so there are no gaps between inbound WebSocket/SSH logins, outbound peer profiles, and per-entry `DecideVariable` checks.

### 8.5 Capability Discovery on `DeviceDataCtrlr`

Consistent with [Safe & Secure OCPP v2.x Device Model Updates §7.4](SafeAndSecureDeviceModelUpdates.md#74-capability-discovery-on-devicedatactrlr) and [Structured & Typed Values §6](StructuredDeviceModelValues.md#6-capability-discovery-on-devicedatactrlr), RBAC capabilities on the Device Model can be advertised as read-only variables on `DeviceDataCtrlr`:

| Variable Name (`DeviceDataCtrlr`) | `DataType` | Mutability | Example Value | Description |
|---|---|---|---|---|
| `RoleBasedAccessControlSupported` | `boolean` | `ReadOnly` | `true` | Station enforces per-entry RBAC on Device Model operations (`GetVariables`, `SetVariables`, `GetBaseReport`, `GetReport`, `SetVariableMonitoring`). |
| `AccessControlMode` | `OptionList` | `ReadOnly` | `Enforce` (`Off`, `Observe`, `Enforce`) | Effective enforcement mode (reflecting `MessageSignatureController.Mode`). |
| `SecretReadRoles` | `MemberList` | `ReadOnly` | `systemadmin,ReadSecrets` | Signer roles permitted to read `IsSecret` variables via signed `GetVariables` (when combined with component `:read`). |
| `EffectiveMutabilityReportingSupported` | `boolean` | `ReadOnly` | `false` *(Layer 2)* | Whether `GetBaseReport` / `GetVariables` can report caller-specific `effectiveMutability`. |


## 9. Security Considerations and Audit Requirements

1. **Authorization Before Preconditions (No Oracle Leakage):** Every Device Model write **MUST** verify connection rights, policy table, and role permissions before evaluating `oldAttributeValue` CAS checks or revealing variable existence on sensitive components.
2. **Mandatory Audit Logging of Secret Reads:** Every successful read of an `IsSecret` variable — whether over OCPP (`GetVariables` by `systemadmin` or `ReadSecrets`) or via the local JSON API (`GET /api/v1/ocpp/deviceModel` with `writeOnlyShown = true`) — **SHOULD** emit a dedicated security audit event recording the actor identity, role(s), key fingerprint(s), target `(component, instance, variable)`, and timestamp.
3. **No Bulk Secret Exfiltration:** `GetBaseReport`, `GetReport`, and `NotifyEvent` **MUST NEVER** carry `IsSecret` values, even for `systemadmin`.
4. **Policy Self-Protection & Fail-Closed Ambiguity:**
   - Writing `MessageSignatureController`, `SignerRoleController`, or policy/role RPCs always requires `signatures:edit` (`systemadmin` only), regardless of any policy-table entry.
   - Two policy entries of equal specificity matching the same target are rejected as a configuration error (and refused fail-closed at runtime).
   - `SignaturePolicy.Mode = Off` never grants `MayReadSecrets`.
5. **No Local Controller Privilege Escalation:** When a Local Controller forwards a `SetVariables` or `GetVariables` request to a Charging Station behind it, the station enforces its **own** roles and signature policy. The Local Controller's own role is never a power of attorney for stations behind it.
6. **Regulatory Alignment:** Enforcing role separation between `cpo`, `installer`, `support`, `viewer`, and `systemadmin` directly satisfies least-privilege and role-separation requirements under **EU RED / [EN 18031](../RegulationsAndStandards/EN18031.md)**, **EU CRA / [EN 40000](../RegulationsAndStandards/EN40000.md)**, and **EU MID / German MessEG** (preventing remote operator tampering with metrologically relevant settings).


## 10. Implementation Status and Test Criteria

### 10.1 Reference Implementation Matrix

| Feature | Status | Code / Tests |
|---|---|---|
| Unified `Role` & `NodeResources` (`systemadmin`, `viewer`, `support`, `cpo`, `installer`) | **Implemented & Tested** | `WWCP_Node/Web/Role.cs`, `NodeResources.cs`, `ChargingStation/Web/StationAccess.cs`, `LocalController/LocalControllerAccess.cs` |
| Per-entry `SignaturePolicy.DecideVariable` (connection gate + policy table + `ResourceOfComponent` + self-protection) | **Implemented & Tested** | `WWCP_CoreData/DataStructures/SignaturePolicy.MessagePolicy.cs`, `ChargingStation.SignerRoles.cs`, `LocalController.SignaturePolicy.cs` |
| `GetVariables`, `SetVariables` (`IndependentRequests` / `ACID` / `BASE`), `GetBaseReport`, `GetReport`, `SetVariableMonitoring` per-entry RBAC | **Implemented & Tested** | `WWCP_OCPPv2.1/Components/DeviceModel.cs`, `VariableMonitors.cs`, `SetVariablesUserRoleTests.cs`, `ReportsPerEntryTests.cs` |
| Privileged secret reading (`systemadmin` & dual-control `ReadSecrets`) on `GetVariables` | **Implemented & Tested** | `DeviceModel.MayReadSecrets`, `SecurityCtrlr.cs`, `WebPaymentsCtrlr.cs`, `ReadSecretsTests.cs` |
| Local Device Model JSON API (`writeOnlyShown` for `systemadmin` only) | **Implemented & Tested** | `OCPPServingHTTPAPI.DeviceModelTree.cs`, `OCPPServingNode.DeviceModelTree.cs`, `Frontend/src/pages/deviceModel.test.ts` |
| Peer-role authorization (`Primary` / `Successor` / `Observer`) on `OCPPPeerDeviceModel` | **Implemented & Tested** | `WWCP_OCPP_Node/OCPPPeerDeviceModel.cs`, `OCPPPeerDeviceModelTests.cs` |
| Variable-level `ResourceOfVariable(Component, Variable)` & declarative `VariableConfig` permissions | **Concept (Planned)** | §8.1 |
| Full `IsSecret = true` coverage on all password/TOTP controllers + secret-read audit event | **Concept (Planned)** | §8.2, §9 |
| Role-aware `effectiveMutability` reporting & `DeviceDataCtrlr` RBAC discovery variables | **Concept (Planned)** | §8.3, §8.5 |

### 10.2 Conformance Test Criteria

| ID | Scenario | Expected Result |
|---|---|---|
| **RBAC1** | `cpo` sends signed `SetVariables` on `DNSClientController` vs. `SampledDataCtrlr` (`meters`). | `DNSClientController` `Accepted`; `SampledDataCtrlr` `Rejected` (`NotAuthorized`, needs `meters:edit`). |
| **RBAC2** | `installer` sends signed `SetVariables` on `SampledDataCtrlr` (`meters`) vs. `SignerRoleController` (`signatures`). | `SampledDataCtrlr` `Accepted`; `SignerRoleController` `Rejected` (`NotAuthorized`, needs `signatures:edit`). |
| **RBAC3** | `GetVariables` on `IsSecret` variable (`BasicAuthPassword` / `SharedSecret`) signed by `systemadmin`, by `[cpo, ReadSecrets]` (1 or 2 keys), by `cpo` alone, and by `ReadSecrets` alone. | `systemadmin` and `[cpo, ReadSecrets]` `Accepted` + value; `cpo` alone `Rejected` (`WriteOnly`); `ReadSecrets` alone `Rejected` (`NotAuthorized`). |
| **RBAC4** | `GetVariables` on `IsSecret` variable while `SignaturePolicy.Mode = Off` (with or without `systemadmin` signature). | `Rejected` (`WriteOnly`) — secrets never disclosed when policy verification is disabled. |
| **RBAC5** | `GetBaseReport(FullInventory)` signed by `systemadmin` and by limited `configurator` role. | Neither report includes `WriteOnly`/`IsSecret` values; `configurator` report omits unauthorized components completely. |
| **RBAC6** | `SetVariables` with `dataConsistencyModel: "ACID"` mixing one allowed and one unauthorized entry. | All entries `Rejected` (`NotAuthorized`); zero state changes persisted. |
| **RBAC7** | Unauthorized signer sends `SetVariables` with wrong `oldAttributeValue` on protected or `WriteOnly` variable. | `Rejected` (`NotAuthorized`) — never `ValueChanged`. |
| **RBAC8** | `systemadmin` signed `SetVariables` sent over a read-only `Observer` connection profile. | Refused at Layer 1 (`ConnectionNotAuthorized`) — signature cannot escalate past connection rights. |
| **RBAC9** | Local `GET /api/v1/ocpp/deviceModel` requested by `systemadmin` vs. `cpo` / `viewer`. | `systemadmin`: `writeOnlyShown: true` with values; others: `writeOnlyShown: false` with `hidden: true`. |
| **RBAC10** | Policy entry attempting to set `Require = Unsigned` on `SignerRoleController` (`signatures:edit`). | Still requires `signatures:edit` (policy self-protection cannot be weakened). |


## 11. Related White Papers and References

- [Advanced OCPP v2.x Device Model (Overview)](README.md) — Summary of OCPP v2.x Device Model limitations and companion specifications.
- [Safe & Secure OCPP v2.x Device Model Updates](SafeAndSecureDeviceModelUpdates.md) — Transactional `ACID`/`BASE` updates, CAS (`oldAttributeValue`), and `DeviceDataCtrlr` transactional capability discovery.
- [Structured & Typed Values for the OCPP v2.x Device Model](StructuredDeviceModelValues.md) — Wire-format-agnostic `Array`/`Object`/`Binary`/`Any` types, `valueSchema` (`"writeOnly": true`), and semantic CAS.
- [Role-Based Access Control (RBAC) in EV Charging Infrastructure](../RBAC/README.md) — Cross-protocol EVQI RBAC architecture and EU CRA / NIS2 / RED (EN 18031) / EU MID compliance mapping.
- [Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md) — Policy tables, unified node roles and permissions, bidirectional request/response RBAC, and role provisioning.
- [Signed OCPP Messages](../SignedMessages/README.md) — End-to-end JWS/COSE cryptographic framing, protected headers, canonicalization, and `SignedDataObject`.
- [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md) — Inbound login groups, outbound peer roles (`Primary`, `Successor`, `Observer`), and connection-level rights profiles.
- [Key Pins Specification](../SecureConnections/KeyPinsSpecification.md) — Connection-bound pin-set signers as an explicit policy-table delegation.
- [EU RED / EN 18031](../RegulationsAndStandards/EN18031.md) & [EU CRA / EN 40000](../RegulationsAndStandards/EN40000.md) — Cybersecurity access-control and role-separation requirements.
- Open Charge Alliance, *OCPP 2.1 Edition 2, Part 2 — Specification* (Device Model & Security).
