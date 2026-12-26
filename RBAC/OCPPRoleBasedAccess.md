# Role-Based Access Control from Signed OCPP Requests and Responses

**Version 0.1, Draft**, 2026-12-12
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · part of [EVQI Role-Based Access Control](README.md) · companion specifications: [Signed OCPP Messages](../SignedMessages/README.md), [RBAC for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md), [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md) · reference implementations: [OpenChargingCloud/WWCP_Core](https://github.com/OpenChargingCloud/WWCP_Core), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation), [OpenChargingCloud/LocalController](https://github.com/OpenChargingCloud/LocalController), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS)

TLS and SSH authenticate a transport hop, not the author of an OCPP message. Whenever an OCPP frame passes through a Local Controller, site gateway, load balancer, or roaming relay — or whenever multiple human roles and automated backend services share one Charging Station Management System (CSMS) — transport security alone cannot answer **who** authorized a command, **who** produced a response, or **whether that actor holds the right to do so**.

Standard OCPP 2.1 Part 4 §7 introduces optional JWS message wrappers (`<Action>-Signed`), but defines **no authorization model**, **no role or permission vocabulary**, **no response authorization**, **no multi-party quorum rules**, and **no key/role provisioning lifecycle**.

This white paper specifies how Charging Stations, Local Controllers, and CSMS nodes derive **roles** and **Role-Based Access Control (RBAC) permissions** from end-to-end signed OCPP v1.6 and v2.x **requests, `SEND` messages, and responses** in both directions:

- **Cryptographic signatures → verified signer roles:** How detached JWS (RFC 8785 JCS) and `COSE_Sign1` signatures ([Signed OCPP Messages](../SignedMessages/README.md)) map public keys and X.509 role certificates to roles of the unified `WWCP_Node` permission model (`<resource>:<operation>`), including **subject-bound machine roles** (`station`, `local-controller`, `meter`) that prevent cross-station spoofing behind intermediaries.
- **Declarative policy engine & quorums:** How a node's policy table (`MessagePolicyEntry`) and protocol catalogues (`ActionPermission` / `ResponsePermission`) enforce single-role permissions, M-of-N key quorums (`anyOf` + `count`), cross-role co-signing (`allOf`), payload field conditions (`where`), and unoverrideable policy self-protection (`signatures:edit`).
- **Full bidirectional Request *and* Response RBAC:**
  1. **`CSMS → CS` Requests (`CALL` / `SEND`):** Separating `systemadmin`, `installer`, `cpo`, `support`, `viewer`, `ReadSecrets`, and third-party signers (`energy-manager`, `release-manager`, `emsp-clearing`), while delegating variable-level checks to [RBAC for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md).
  2. **`CSMS → CS` Responses (`CALLRESULT`):** Preventing untrusted Local Controllers or low-privilege backend keys from forging `AuthorizeResponse`, `TransactionEventResponse` (tariffs/credit), `Get15118EVCertificateResponse`, `GetCertificateStatusResponse`, `NTSKEResponse`, or `ResolveDNSResponse`.
  3. **`CS → CSMS` Requests (`CALL` / `SEND`):** Verifying at the CSMS that session events, meter values, CSRs (`SignCertificate` / `SignSSHKey`), reports, and security events originate from the genuine subject-bound `station` (and `meter`) key rather than an intermediary.
  4. **`CS → CSMS` Responses (`CALLRESULT`):** Proving to the CSMS or auditor — via `OCPPRequestHash` and subject-bound `station` RBAC — that configuration writes (`SetVariablesResponse`, `AddSignerRoleResponse`) and diagnostic/security readbacks (`GetVariablesResponse`, `GetSignerRolesResponse`, `QueryModbusResponse`) were genuinely executed and answered by the target station.
- **Root-of-trust provisioning:** Out-of-band `systemadmin` owner bootstrap, versioned signed `SignerRoleAssignment` objects, X.509 role certificates (`1.3.6.1.4.1.60483.42.1`), Device Model exposure (`MessageSignatureController`, `SignerRoleController[<role>]`), OCPP 1.6 projections, and anti-lockout guarantees.

> [!NOTE]
> Chapters 4 and 6 of this specification consolidate and extend the policy, role-mapping, and provisioning chapters formerly maintained in [Signed OCPP Messages](../SignedMessages/README.md) (Chapters 5 and 6 of v0.2), separating the **cryptographic wire layer** (`SignedMessages`) cleanly from the **authorization and provisioning layer** (`RBAC`). For regulatory mapping to **EU CRA (EN 40000)**, **EU NIS2**, **EU RED (EN 18031)**, and **EU MID**, see the [RBAC Overview](README.md#4-european-regulatory-compliance-eu-cra-nis2-red--en-18031-eu-mid).

---

## Contents

1. [Motivation and Bidirectional Threat Model](#1-motivation-and-bidirectional-threat-model)
2. [From Verified Signatures to Signer Roles and Permissions](#2-from-verified-signatures-to-signer-roles-and-permissions)
3. [The Policy Engine: Quorums, Conditions, and Specificity](#3-the-policy-engine-quorums-conditions-and-specificity)
4. [Request and `SEND` Authorization (`CSMS → CS`, `CSMS → LC`, `CS → CSMS`)](#4-request-and-send-authorization-csms--cs-csms--lc-cs--csms)
5. [Response (`CALLRESULT`) Authorization in Both Directions](#5-response-callresult-authorization-in-both-directions)
6. [Provisioning Roles, Keys, and Policies](#6-provisioning-roles-keys-and-policies)
7. [Refusals, Security Events, and Tamper-Evident Audit Logging](#7-refusals-security-events-and-tamper-evident-audit-logging)
8. [Implementation Status and Design Decisions](#8-implementation-status-and-design-decisions)
9. [Related White Papers and References](#9-related-white-papers-and-references)
10. [License](#10-license)

---

## 1. Motivation and Bidirectional Threat Model

### 1.1 Why Cryptographic Validity Alone Is Not Access Control

Verifying a message signature answers three distinct questions that must never be conflated:

1. **Cryptographic & frame integrity:** Were these exact payload bytes and OCPP frame headers (`OCPPVersion`, `OCPPMessageTypeId`, `OCPPAction`, `OCPPMessageId`, `OCPPSource`, `OCPPDestination`, `iat`/`exp`, `OCPPNonce`, `OCPPRequestHash`) signed by the private key matching `kid` / `x5t#S256`, within the freshness window and without replay? *(Specified in [Signed OCPP Messages](../SignedMessages/README.md) §4.)*
2. **Identity & trust-anchor binding:** Is that public key trusted by this node — through a signed `SignerRoleAssignment` or a trusted `MessageSigningRootCertificate` chain — and, for device roles, is it bound to the claimed node identity?
3. **Role-based authorization (RBAC):** Do the role(s) held by the verified signer(s) — intersected with the transport connection's rights — satisfy the required permissions and quorum for **this specific action, response, payload condition, or Device Model variable**?

Without step 3, any holder of *any* valid key known to a station (for example, a helpdesk `support` key, a `viewer` audit key, or a sibling station's key) could authorize a firmware update or forge an authorization response.

### 1.2 All Four Traffic Quadrants Require RBAC

In an end-to-end zero-trust architecture, threats exist in both directions and across both requests and responses:

| Quadrant | Direction & Frame Type | Threat Without Signer RBAC | RBAC Countermeasure |
|---|---|---|---|
| **Q-I** | **`CSMS → CS` Request**<br/>(`CALL` / `SEND`) | • Compromised Local Controller injects `Reset(Immediate)`, `UnlockConnector`, or `UpdateFirmware`.<br/>• Compromised CSMS runtime rewrites trust anchors or `SignerRoleTable`.<br/>• CPO overwrites metrological or electrical installer limits (`SampledDataCtrlr`, `power`). | Policy table + `ChargingStationActionPermissions` + per-entry [Device Model RBAC](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md); `signatures:edit` restricted to `systemadmin`; `calibration:edit` / `meters:edit` restricted to `installer`. |
| **Q-II** | **`CSMS → CS` Response**<br/>(`CALLRESULT`) | • Local Controller or read-only `Observer`/`support` key intercepts `AuthorizeRequest` and returns a signed `AuthorizeResponse(Accepted)` for free charging.<br/>• Intermediary injects falsified tariffs/costs in `TransactionEventResponse`, a stale `"Good"` OCSP status in `GetCertificateStatusResponse`, or rogue keys in `NTSKEResponse` / `ResolveDNSResponse`. | `DecideResponse` checks `OCPPRequestHash` (when request was signed) + freshness + **response signer role** (`authorization:run`, `tariffs:edit`, `certificates:run`, `nts-authority:run`, `dns-authority:run`). |
| **Q-III** | **`CS → CSMS` Request**<br/>(`CALL` / `SEND`) | • Compromised Local Controller or sibling station `CS-002` injects fake `TransactionEvent` / `MeterValues` or submits a rogue `SignCertificate` CSR claiming to be `CS-001`. | CSMS enforces **subject-bound** `station` (and `meter`) roles: key for `CS-001` is valid *only* when `OCPPSource == "CS-001"`. |
| **Q-IV** | **`CS → CSMS` Response**<br/>(`CALLRESULT`) | • Compromised Local Controller drops a signed `SetVariables`, `UpdateFirmware`, or `AddSignerRole` command and replies with a forged `"Accepted"` response, or returns doctored `GetVariablesResponse` / `GetSignerRolesResponse` data to hide tampering. | CSMS verifies `OCPPRequestHash` binding to the outbound request **and** enforces that the response is signed by `station` subject-bound to `OriginalRequest.Destination`. |

---

## 2. From Verified Signatures to Signer Roles and Permissions

### 2.1 The Four-Stage Derivation Pipeline

Every incoming OCPP message passes through a deterministic pipeline before any application handler (for requests/`SEND`) or awaiting caller continuation (for responses) executes:

```mermaid
flowchart TD
    F["OCPP Frame Received<br/>(CALL, CALLRESULT, or SEND)"] --> S1{"Stage 1: Transport & Connection Gate<br/>(Login/Group, Peer Role, Connection Role)"}
    S1 -- denied --> R1["Refuse / Discard<br/>(ConnectionNotAuthorized)"]
    S1 -- allowed --> S2{"Stage 2: Cryptographic Verification<br/>(JWS/COSE math, header==frame, time, replay, OCPPRequestHash)"}
    S2 -- invalid --> R2["Refuse / Discard + Security Event<br/>(SignatureInvalid / Expired / Replayed)"]
    S2 -- valid or unsigned --> S3["Stage 3: Signer Role & Subject Derivation<br/>(kid / x5t#S256 -> SignerRoleTable / Role Cert -> Subject Filter)"]
    S3 --> S4{"Stage 4: RBAC Policy & Catalogue Decision<br/>(Decide / DecideVariable / DecideResponse)"}
    S4 -- denied in Enforce --> R3["Refuse / Discard + Security Event<br/>(SignatureMissing / SignerUnknown / SignerNotAuthorized)"]
    S4 -- allowed or Observe --> OK["Deliver to Handler / Awaiting Caller"]
```

#### Stage 1: Transport and Connection Cap

As defined in [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md) and [RBAC Overview §2](README.md#2-defense-in-depth-intersecting-transport-and-end-to-end-signer-privileges), the transport connection establishes an **upper bound** (`ConnectionAllows`):

- Inbound connections are checked against the authenticated **Login and Group Rights Profile** (`websocket-logins.json` / SSH login group).
- Outbound-dialled backend connections are checked against the **Peer Role** (`Primary`, `Successor`, `Observer`, `EnergyManager`, `Service`, plus `WhyPrimaryOnly`).
- Where TLS role certificates (EVQI OID `1.3.6.1.4.1.60483.42.1`) or pinned connection rights (`RightsOfConnection`) are present, the **Connection Role** further caps allowed permissions.

No message signature can widen what the connection itself is forbidden to carry.

#### Stage 2: Cryptographic and Context Verification

Each entry in `signatures[]` (General JWS over RFC 8785 JCS for JSON, or `COSE_Sign1` over RFC 8949 deterministic CBOR; see [Signed OCPP Messages §4](../SignedMessages/README.md#4-what-a-signature-covers)) is verified against:

- `OCPPVersion`, `OCPPMessageTypeId`, `OCPPAction`, and `OCPPMessageId` (or `OCPPMessageId: "*"` + `OCPPNonce` across renumbering relays);
- `OCPPDestination` (for requests and `SEND` frames: must name this node or a multicast group it belongs to);
- `iat` and `exp` against synchronized time (`MaxClockSkew`, `MaxSignatureAge`), plus `(kid, OCPPNonce | OCPPMessageId)` replay-cache uniqueness;
- **`OCPPRequestHash`** (for `CALLRESULT` / `CALLRESULTERROR` responses to signed requests: must equal the SHA-256 hash over the concatenated signature values of the request sent under `OCPPMessageId`).

Only signatures reaching `VerificationStatus.ValidSignature` enter Stage 3. Legacy Format-0 signatures (when `AcceptFormat0 = true`) count at most as `Unverified` because they do not bind the OCPP frame.

#### Stage 3: Key Deduplication, Role Lookup, and Subject Scoping

From the verified signatures of a message, the node builds the set of distinct verified signers (`SignersOf`):

1. **One vote per distinct key:** Signatures are deduplicated by canonical public-key thumbprint (`kid`: RFC 7638 JWK SHA-256 thumbprint or RFC 9679 COSE Key thumbprint). Signing the same message twice with the same private key counts as **one** key towards any quorum.
2. **Key-to-Role resolution:** Each verified key is resolved through either or both trust stores configured on the node (Section 6.2):
   - **`SignerRoleTable` (Signed Role Assignments):** Matches `kid` against active assignments where `notBefore <= verificationTime <= notAfter` (using `iat` verified within the freshness window).
   - **X.509 Role Certificates:** Validates `x5c` / `x5chain` (matching `x5t#S256`) up to an installed `MessageSigningRootCertificate` in a permitted `CertificateGroup`, verify certificate validity/revocation, and extract the role name from the EVQI role extension (`1.3.6.1.4.1.60483.42.1`).
3. **Subject / Origin Scoping (`subjects`):**
   - **Domain-wide roles** (e.g., `systemadmin`, `cpo`, `installer`, `support`, `viewer`, `release-manager`, `energy-manager`) omit `subjects` (or set `subjects: ["*"]`): they represent organizational actors authorized across any station that installed the assignment or root CA (per-station targeting is enforced by `OCPPDestination` in the protected signature header).
   - **Subject-bound roles** (e.g., `station`, `local-controller`, `meter`) carry an explicit non-empty `subjects` list in the `SignerRoleAssignment` (or node identity in the X.509 certificate `CN` / `SAN`), such as `["CS-001"]` or `["CS-001#evse:1"]`.
   - A subject-bound role assignment grants its role to a message **if and only if**:
     - For an incoming **Request or `SEND`**, the protected header's `OCPPSource` equals an entry in `subjects` (and matches the routed station identity if non-relayed);
     - For an incoming **Response**, the `Destination` node identity of the correlated outbound request (`OriginalRequest.Destination`) equals an entry in `subjects`.
   - If the subject does not match, the signature does **not** grant that role (`SignerNotAuthorized`), preventing Station B or a Local Controller from using its own valid key to sign requests or responses on behalf of Station A.
4. **Effective permissions of each role:**
   - Each resolved role maps to the `resource:operation` set defined in the node's `Role` model (`PermissionsOfRole(role)`).
   - If a `SignerRoleAssignment` explicitly specifies a `permissions` array, it **narrows** (intersects with) the node's definition of that role by default:
     $$\text{EffectivePermissions}(\text{assignment}) = \text{NodeRole}(\text{role}).\text{Permissions} \cap \text{Assignment}.\text{Permissions}$$
     Widening or defining custom permissions over OCPP is refused unless local station configuration explicitly permits it (Decision Q4).

---

## 3. The Policy Engine: Quorums, Conditions, and Specificity

### 3.1 Policy Modes

`SignaturePolicy.Mode` (`MessageSignatureController.Mode`) governs enforcement across the node:

| Mode | Cryptographic Verification | RBAC Policy & Catalogue Evaluation | On Violation |
|---|---|---|---|
| **`Off`** *(default until provisioned)* | Performed only where legacy rules ask; no RBAC gate | Skipped (`MayReadSecrets` is always `false`) | Message executes normally (backward-compatible with standard OCPP peers) |
| **`Observe`** | All present signatures verified | Full policy table & catalogue evaluated | Message executes, **and** a `SecurityEventNotification` / audit record is emitted (`onViolation` acts as `Record`) |
| **`Enforce`** | Mandatory per policy/catalogue | Full policy table & catalogue enforced | Violating entries with `onViolation: Refuse` are rejected (`CALLERROR SecurityError`, per-entry `NotAuthorized`, or discarded response); `Record` entries execute with a security event |

### 3.2 Policy Table Entries (`MessagePolicyEntry`)

Operators can override default catalogue permissions or require multi-party quorums on specific actions, responses, payload variants, or Device Model variables via declarative JSON policy entries:

```json
{
    "id":            "firmware-two-eyes",
    "match": {
        "messageType": "Request",
        "action":      "UpdateFirmware",
        "direction":   "CSMS->CS",
        "versions":    ["ocpp2.0.1", "ocpp2.1"]
    },
    "require":       { "anyOf": ["release-manager", "systemadmin"], "count": 2 },
    "onViolation":   "Refuse",
    "description":   "Firmware rollouts require signatures from two distinct release managers"
}
```

```json
{
    "id":            "auth-response-trusted-backend",
    "match": {
        "messageType": "Response",
        "action":      "Authorize",
        "direction":   "CSMS->CS",
        "where":       { "idTokenInfo.status": { "equals": "Accepted" } }
    },
    "require":       { "anyOf": ["cpo", "emsp-clearing"], "count": 1 },
    "onViolation":   "Refuse",
    "description":   "Positive charging authorizations must be signed by CPO or EMSP clearing"
}
```

| Field | Meaning |
|---|---|
| `id` | Unique identifier of the policy entry within the table. |
| `match.messageType` | Optional: `"Request"` (default; matches `CALL` and `SEND` for full backward compatibility with v0.2 policy tables), `"Response"` (matches `CALLRESULT`), `"Send"` (matches `SEND` only), or `"*"`. |
| `match.action` | OCPP action name, resolved: without version, and with its namespace only where that is not `ocpp` (e.g., `"Reset"`, `"SetVariables"`, `"vendorXYZ.Reset"`), or `"*"`. The text in the frame does not count, as `ocpp.Reset.v2.1` is the same action ([OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), section 2.6). |
| `match.direction` | `"CSMS->CS"` or `"CS->CSMS"` (on a Local Controller, evaluated per facing side). |
| `match.versions` | Optional list of the versions of the action (`"ocpp1.6"`, `"ocpp2.0.1"`, `"ocpp2.1"`), whatever the subprotocol of the connection; defaults to all versions. |
| `match.component`, `match.variable`, `match.instance`, `match.evse` | Optional Device Model target selectors for per-entry actions (`SetVariables`, `GetVariables`, `SetVariableMonitoring`, `GetReport`, `GetBaseReport`). |
| `match.where` | Optional map of dotted payload field paths to closed operators (`equals`, `in`), e.g. `{ "type": { "in": ["Immediate", "ImmediateAndResume"] } }` or `{ "chargingProfile.chargingProfilePurpose": { "equals": "ChargingStationMaxProfile" } }`. |
| `require` | `"Unsigned"`, `"AnySigner"` (at least 1 valid key holding any recognized role for this subject), `{ "anyOf": ["roleA", "roleB"], "count": k }` ($k \ge 1$ distinct keys each holding at least one listed role), or `{ "allOf": ["roleA", "roleB"] }` (at least one valid key for **every** listed role). |
| `onViolation` | `"Refuse"` (reject/discard + emit security event) or `"Record"` (allow execution during migration + emit security event). |

### 3.3 Specificity, Fallbacks, and Policy Self-Protection

1. **Most specific entry wins:**
   - Device Model `(component + variable)` beats `component` alone; `instance` and `evse` add further specificity;
   - Specific `messageType` (`Request` / `Response` / `Send`) beats `*`;
   - Named `action` beats `*`;
   - Entries with `where` conditions beat entries without `where` (more matched conditions beat fewer).
   - **Fail-closed ambiguity:** Two entries of identical specificity matching the same target are rejected when loading/saving the policy (`InvalidPolicy`), and if ever encountered at runtime, fail closed (`Refuse`).
2. **Three-tier resolution order (`Decide` / `DecideVariable` / `DecideResponse`):**
   - **Tier 1 — Explicit Policy Table:** If a matching `MessagePolicyEntry` exists, its `require` rule decides.
   - **Tier 2 — Built-In Protocol Catalogue:** If no policy entry matches, the node's built-in `ActionPermission` (or `ResponsePermission`) catalogue specifies the required `resource:operation` permission(s). Every required permission must be covered by at least one verified signer's effective permissions (meaning co-signers on the same message may combine permissions, e.g., `cpo` + `calibration` or `cpo` + `ReadSecrets`!).
   - **Tier 3 — Directional Default (Decision Q5):**
     - `CSMS → CS` Requests: `AnySigner` (except `Heartbeat`, which defaults to `Unsigned`).
     - `CS → CSMS` Requests: `Unsigned` by default unless `EnforceStationSignatures` / CSMS policy requires `station` (Section 4.5).
     - Responses (`CALLRESULT`): When the corresponding request was signed (or `SignResponses` / response catalogue demands a role), verified `OCPPRequestHash` + catalogue role; otherwise `Unsigned` unless configured in the response policy/catalogue (Chapter 5).
3. **Unoverrideable Policy Self-Protection:**
   - Any request or Device Model write whose built-in permission includes **`signatures:edit`** (`AddSignerRole`, `UpdateSignerRole`, `DeleteSignerRole`, `SetSignaturePolicy`, and writes to `MessageSignatureController` or `SignerRoleController`) **always** requires a verified signer holding `signatures:edit` — even if a wildcard or explicit `MessagePolicyEntry` in the table sets `require: "Unsigned"` or `require: "AnySigner"`. By default, only `systemadmin` holds `signatures:edit`.

---

## 4. Request and `SEND` Authorization (`CSMS → CS`, `CSMS → LC`, `CS → CSMS`)

### 4.1 Unified Node Resources and Default Role Matrix

All interfaces of a node — Web UI, SSH console, and signed OCPP messages — share one resource and role model (`WWCP_Node/Web/Role.cs`, `NodeResources.cs`, `StationAccess.cs`, `LocalControllerAccess.cs`):

| Role | Default Permissions | Operational Meaning |
|---|---|---|
| **`systemadmin`** | `*:read`, `*:edit`, `*:run` *(cannot be narrowed)* | Station/node security owner. Sole holder of `signatures:edit` and root `certificates:edit`; permitted to read `IsSecret` variables. |
| **`installer`** | All `cpo` permissions **plus** `power:edit`, `calibration:edit`, `meters:edit/run`, `commissioning:edit/run` | Physical electrical & metrological commissioning on site or remotely via signed commissioning requests. |
| **`cpo`** | `*:read`, `node:run`, `reset:run`, `reset-immediate:run`, `state:run`, `unlock:run`, `session:run`, `availability:edit`, `dns:edit/run`, `nts:edit/run`, `connections:edit/run`, `certificates:run`, `firmware:edit`, `monitoring:edit`, `authorization:edit`, `tickets:edit`, `display:edit/run`, `v2g:edit`, `providers:edit`, `operator:edit` | Everyday Charge Point Operator / CSMS signing role. Cannot touch `signatures:edit`, trust anchors (`certificates:edit`), `power:edit`, `meters:edit`, or `calibration:edit`. |
| **`support`** | `state:read`, `state:run`, `reset:run` *(idle only)*, `unlock:run` *(on stations)* | Helpdesk / first-level telephone support. Cannot read logs or configuration, cannot start sessions, cannot trigger immediate resets. |
| **`viewer`** | `*:read` | Auditor / monitoring observer; zero write or execution privileges; cannot read `IsSecret` values. |
| **`ReadSecrets`** | *(Orthogonal capability — no resource permissions)* | Must be co-signed or combined with `<resource>:read` to read `IsSecret` variables via `GetVariables` ([Device Model RBAC §5](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md#5-secrets-writeonly-variables-and-privileged-secret-reading)). |
| **`energy-manager`** | `power-constraints:edit`, `power:read`, `state:read` | External EMS / DSO / grid operator authorized to set and clear `ChargingStationExternalConstraints` profiles over an `EnergyManager` peer or relayed request. |
| **`emsp-clearing`** | `session:run`, `authorization:run`, `tariffs:edit`, `tickets:edit` | Roaming EMSP or clearing authority signing remote session starts/reservations, authorization responses, or charging tickets. |
| **`station`** *(subject-bound)* | `station:report`, `station:session`, `station:enroll`, `station:security`, `station:respond` *(for bound `stationId` only)* | Charging Station's own signing identity towards CSMS and peers. |
| **`meter`** *(subject-bound)* | `meter:measure` *(for bound `stationId` / `evseId` only)* | Fiscal energy meter signing energy measurements and session records. |

### 4.2 `CSMS → CS` Requests on a Charging Station (OCPP 2.1 and OCPP 1.6)

`ChargingStationActionPermissions` (OCPP 2.1) and `ChargePointActionPermissions` (OCPP 1.6) define the built-in request catalogue on a Charging Station:

| OCPP 2.x Action | OCPP 1.6 Equivalent | Required Permission(s) | Conditions & Rules |
|---|---|---|---|
| `GetVariables`, `GetBaseReport`, `GetReport` | `GetConfiguration` | `<component-resource>:read` *(per entry)* | Delegated per variable/key to [Device Model RBAC](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md); unauthorized entries rejected (`GetVariables`), omitted (`GetReport`/`GetBaseReport`), or hidden as `unknownKey` (`GetConfiguration`). |
| `SetVariables`, `SetVariableMonitoring` | `ChangeConfiguration` | `<component-resource>:edit` *(per entry)* | Delegated per variable/key to [Device Model RBAC](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md); under `ACID` or `BASE` ([Safe & Secure Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md)), one unauthorized entry aborts the entire transaction. |
| `GetMonitoringReport` | – | `monitoring:read` | Decided for the request as a whole. |
| `ClearVariableMonitoring`, `SetMonitoringBase`, `SetMonitoringLevel` | – | `monitoring:edit` | Decided for the request as a whole. |
| `Reset` (`OnIdle`) | `Reset` (`Soft`) | `reset:run` | Allowed for `support`, `cpo`, `installer`, `systemadmin`. (A 1.6 station waits until active charging sessions finish.) |
| `Reset` (`Immediate`, `ImmediateAndResume`) | `Reset` (`Hard`) | `reset-immediate:run` | Allowed for `cpo`, `installer`, `systemadmin`; **denied** for `support`. |
| `UnlockConnector` | `UnlockConnector` | `unlock:run` | Allowed for `support`, `cpo`, `installer`, `systemadmin`. |
| `TriggerMessage` (`StatusNotification`) | `TriggerMessage` / `ExtendedTriggerMessage` (`StatusNotification`) | `state:run` | Allowed for `support` to refresh live EVSE state. |
| `TriggerMessage` (`Sign*Certificate`) | `ExtendedTriggerMessage` (`SignChargePointCertificate`) | `certificates:edit` | Triggers key generation and CSR submission. |
| `TriggerMessage` *(any other message)* | `TriggerMessage` / `ExtendedTriggerMessage` *(other)* | `node:run` | Allowed for `cpo`, `installer`, `systemadmin`. |
| `InstallCertificate`, `DeleteCertificate`, `CertificateSigned`, `EnrollCertificate` | Security Whitepaper equivalents | `certificates:edit` | Trust-anchor and certificate lifecycle (`systemadmin` by default; [Certificate Enrollment](../CertificateEnrollment/README.md)). |
| `GetInstalledCertificateIds`, `GetCertificateChainStatus` | `GetInstalledCertificateIds` | `certificates:read` | Readable by any `*:read` role. |
| `GetLog`, `CustomerInformation` *(read)* | `GetLog`, `GetDiagnostics` | `log:read` / `customers:read` | Denied for `support` to protect network/PII data in logs. |
| `SyncNetworkTime`, `TestTimeServer` | `SyncNetworkTime`, `TestTimeServer` | `nts:run` | [Synchronization and Time Server Tests on Demand](../SecureTimeSync/SyncNetworkTime.md). |
| `ResolveDNS`, `SubscribeDNS`, `PushDNS` | `DataTransfer` equivalents | `dns:run` | [DNS over OCPP](../SecureDNS/DNS-over-OCPP.md), [DNS Push](../SecureDNS/DNS-Push.md). |
| `QueryDNS`, `GetDNSSubscriptions`, `TestDNSPush` | `DataTransfer` equivalents | `diagnostics:read` | [QueryDNS](../SecureDNS/QueryDNS.md). |
| `QueryModbus` (`function` 3 or 4) / *(other)* | `DataTransfer` equivalents | `diagnostics:read` / `diagnostics:run` | [QueryModbus](../SecureModbus/QueryModbus.md). |
| `GetConnections` / `TestConnection`, `CloseConnection` | `DataTransfer` equivalents | `connections:read` / `connections:run` | [CSMS Migration](../SecureConnections/CSMSMigration.md). |
| `OpenSSHTunnel` | `DataTransfer` equivalent | `ssh:run` | Opens reverse/tunneled SSH administration channel. |
| `RequestStartTransaction`, `RequestStopTransaction`, `ReserveNow`, `CancelReservation` | `RemoteStartTransaction`, `RemoteStopTransaction`, `ReserveNow`, `CancelReservation` | `session:run` | Everyday charging session control (`cpo`, `emsp-clearing`). |
| `ChangeAvailability` | `ChangeAvailability` | `availability:edit` | EVSE / station operative state (`cpo`, `installer`). |
| `GetLocalListVersion` / `SendLocalList`, `ClearCache` | Same | `authorization:read` / `authorization:edit` | Offline local authorization list and cache. |
| `SetTicketIssuers`, `SetTicketStatus` | `DataTransfer` equivalents | `tickets:edit` | Offline [Charging Tickets](../ChargingTickets/README.md) trust roots and revocation state. |
| `SetChargingProfile` (`TxProfile`, `TxDefaultProfile`, `PriorityCharging`) | `SetChargingProfile` (`TxProfile`, `TxDefaultProfile`) | `session:run` | Session-level load management (`cpo`). |
| `SetChargingProfile` (`ChargingStationMaxProfile`, `LocalGeneration`) | `SetChargingProfile` (`ChargePointMaxProfile`) | `power:edit` | Electrical installation limit (`installer`, `systemadmin`; **not** `cpo`). |
| `SetChargingProfile` (`ChargingStationExternalConstraints`) | – | `power-constraints:edit` *(EMS peer only; refused on CSMS peer)* | Per OCPP 2.1 `K01.FR.22`, a CSMS peer is always refused; an `EnergyManager` peer (or relayed EMS request where enabled) requires `energy-manager` (`power-constraints:edit`). |
| `ClearChargingProfile` | `ClearChargingProfile` | Permission(s) of targeted purpose(s) | Without purpose filter, requires `session:run` **and** `power:edit`. Per OCPP 2.1 `K10.FR.06`, CSMS clearing by criteria naming `ChargingStationExternalConstraints` or `LocalGeneration` is refused. |
| `UpdateFirmware`, `PublishFirmware` | `UpdateFirmware`, `SignedUpdateFirmware` | `firmware:edit` *(+ `calibration:edit` if metrologically relevant)* | See metrological derivation rule below. |
| `SetNetworkProfile` | – | `connections:edit` | Backend connection slots. |
| `DataTransfer` | `DataTransfer` | `node:run` *(overridable by `vendorId`/`messageId`)* | Fine-grained policies match `where.vendorId` and `where.messageId`. |
| `AddSignerRole`, `UpdateSignerRole`, `DeleteSignerRole`, `SetSignaturePolicy` | Same (E2E Security Extensions) | **`signatures:edit`** *(self-protected)* | `systemadmin` owner key(s) only. First-owner TOFU exception only when `AllowFirstOwnerByCSMS = true` and no owner exists yet (Section 6.1). |
| `GetSignerRoles`, `GetSignaturePolicy` | Same (E2E Security Extensions) | `signatures:read` | Any role with `*:read` (`viewer`, `cpo`, `installer`, `systemadmin`). |

> [!IMPORTANT]
> **Autonomous Metrological Relevance (`IsMetrologicallyRelevant`):** Neither `UpdateFirmware` nor `SignedUpdateFirmware` lets the sender declare whether an update affects legally relevant metrology — otherwise a compromised CSMS could omit the flag to bypass `calibration:edit`. Instead, the station derives `IsMetrologicallyRelevant` autonomously (`CalibrationCertificates.Count > 0 || any EVSE has a configured meter`). Because both inputs require `calibration:edit` or `meters:edit` (`installer`), a `cpo` key can never downgrade the station; updating a metrologically relevant station requires either an `installer` / `systemadmin` signature or co-signatures (`cpo` + `installer`).

### 4.3 Per-Entry Device Model RBAC Integration

Five OCPP 2.x actions (`SetVariables`, `GetVariables`, `GetBaseReport`, `GetReport`, `SetVariableMonitoring`) and two OCPP 1.6 actions (`ChangeConfiguration`, `GetConfiguration`) bundle heterogeneous configuration domains inside a single OCPP frame. Rather than granting or rejecting them monolithically at the outer message gate, `SignaturePolicy` places them in `ActionsDecidedPerEntry` and evaluates **`SignaturePolicy.DecideVariable`** per entry.

The complete specification — including component-to-resource mapping (`DNSClientController` → `dns`, `NTPController`/`ClockCtrlr` → `nts`, `SampledDataCtrlr` → `meters`, `SSHClientController`/`TLSClientController` → `connections`, `MessageSignatureController`/`SignerRoleController` → `signatures`), privileged dual-control secret reading (`IsSecret` + `ReadSecrets` / `systemadmin`), connection-bound pin-set delegation, transactional `ACID`/`BASE` rollback, and Compare-and-Swap (`oldAttributeValue`) oracle prevention — is defined in **[Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)** and **[Safe & Secure OCPP v2.x Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md)**.

### 4.4 Requests Addressed to a Local Controller (`CSMS → LC`)

A Local Controller distinguishes strictly between:

1. **Messages addressed to the Local Controller itself** (`OCPPDestination == localControllerId`): evaluated against the Local Controller's own `SignerRoleTable` and `LocalControllerAccess` resources (`csms:edit` for its upstream CSMS connection, `dns:edit`, `nts:edit`, `certificates:edit`, `reset:run` / `reset-immediate:run`, `log:read`, `configuration:read/edit` for `GetFile`/`SendFile`, and `stations:read/edit` exclusively for managing station logins/SSH keys on the Local Controller such as `InstallSSHKey`, `DeleteSSHKey`, `GetInstalledSSHKeys`, and `StationLoginController`).
2. **Messages forwarded to a Charging Station behind it** (`OCPPDestination == stationId`): the Local Controller may pre-verify and optionally countersign forwarded frames, **but its own keys and roles carry zero authority on the Charging Station**. Every downstream Charging Station verifies the original end-to-end signer against its own `SignerRoleTable`.

### 4.5 `CS → CSMS` Requests at the CSMS (Station and Meter Origin RBAC)

When multiple Charging Stations communicate through a Local Controller, protocol gateway, shared SSH tunnel, or HTTP/2 multiplexed proxy — or when internal station subsystems (controller vs. fiscal meter) carry distinct keys — transport authentication at the CSMS proves only that *the intermediary* delivered the message.

To achieve end-to-end origin authenticity and least privilege in the `CS → CSMS` direction, the CSMS evaluates incoming `CALL` and `SEND` frames against **subject-bound device roles**:

| `CS → CSMS` Request / `SEND` | Required Permission | Required Signer Role & Subject Constraint | Security Guarantee at the CSMS |
|---|---|---|---|
| `BootNotification`, `StatusNotification`, `NotifyNetworkTopology`, `NotifyConnectionTestResult`, `NotifyNetworkTimeResult`, `FirmwareStatusNotification`, `LogStatusNotification` | `station:report` | `station` with `OCPPSource ∈ key.subjects` | Prevents an intermediary or sibling station from falsifying operational status, network topology, or firmware version reports. |
| `NotifyReport`, `NotifyMonitoringReport`, `NotifyEvent`, `NotifyPeriodicEventStream` (`SEND`) | `station:report` | `station` with `OCPPSource ∈ key.subjects` *(and for `NotifyReport`, correlation to a `GetBaseReport`/`GetReport` `requestId` sent to that station)* | Ensures asynchronous Device Model inventory streams genuinely reflect the queried station's configuration. |
| `Authorize`, `TransactionEvent`, `StartTransaction`, `StopTransaction`, `MeterValues`, `NotifySettlement`, `CostUpdated` | `station:session` *(+ `meter:measure` on embedded `signedMeterData` where fiscal metering is configured)* | `station` bound to `stationId`; embedded meter payload signed by `meter` bound to `(stationId, evseId)` | Prevents phantom session injection, energy quantity tampering, or cross-station billing fraud through a compromised Local Controller. |
| `SignCertificate`, `SignSSHKey`, `Get15118EVCertificate` | `station:enroll` | `station` bound to `stationId` (+ cryptographic CSR proof-of-possession) | Blocks a compromised Local Controller from enrolling a shadow TLS certificate or SSH key under a downstream station's identity. |
| `SecurityEventNotification` | `station:security` | `station` bound to `stationId` | Authenticates security alarms (`MessageSignatureInvalid`, `RoleTableChanged`, `TamperDetectionActivated`) so attackers cannot spoof false flags. |
| `ResolveDNS`, `SubscribeDNS`, `NTSKE` *(CS acting as client over OCPP)* | `station:network-services` *(or `station:report`)* | `station` bound to `stationId` | Authenticates service queries over OCPP tunnels. |
| `Heartbeat` | *(none — `Unsigned`)* | `Unsigned` by default | Zero asymmetric crypto overhead on keep-alive traffic. |

**Bootstrapping a station's signing key at the CSMS:** As specified in Section 6.5, the CSMS learns a station's public signing key either via X.509 certificate issuance (`SignCertificate` with `certificateType = MessageSigningCertificate` under the operator's station-signing CA, encoding the station ID in `CN`/`SAN` and `station` in OID `1.3.6.1.4.1.60483.42.1`), out-of-band manufacturing/commissioning enrollment, or authenticated initial readback (`GetSignerRoles` for built-in role `station`) over a direct commissioning channel.

---

## 5. Response (`CALLRESULT`) Authorization in Both Directions

### 5.1 Why `OCPPRequestHash` Alone Is Not Enough

In [Signed OCPP Messages §4.1](../SignedMessages/README.md#41-the-protected-header), a signed response carries `OCPPRequestHash` (the SHA-256 hash over the concatenated signature values of the request it answers) and matches `OCPPVersion`, `OCPPMessageTypeId = 3`, `OCPPAction`, and `OCPPMessageId`.

Cryptographically, `OCPPRequestHash` proves **fresh correlation**: the response was created *after* seeing that exact signed request and cannot be replayed against another request of the same action. However, **correlation does not prove authorization**:

1. **Unsigned requests receiving authoritative responses:** Many station-originated requests (`Authorize`, `BootNotification`, `GetCertificateStatus`, `ResolveDNS`, `NTSKE`) may be sent unsigned when `SignOwnMessages` is empty — meaning `OCPPRequestHash` is absent and freshness rests on `OCPPMessageId` + `iat`/`exp`. Even when the request *is* signed, any intermediary on the path sees the request's signatures and can compute `OCPPRequestHash`!
2. **Low-privilege key misuse (`CSMS → CS`):** A station's `SignerRoleTable` typically holds keys for `support`, `viewer`, `installer`, `energy-manager`, and `cpo`. If responses are only checked for *"mathematically valid signature by some known key"*, a compromised `support` or `viewer` key sitting on an intermediary could sign `AuthorizeResponse(Accepted)` or `GetCertificateStatusResponse(Good)`.
3. **Cross-station key misuse (`CS → CSMS`):** A CSMS holds keys for thousands of stations (`CS-001` … `CS-9999`) plus Local Controllers. If `SetVariablesResponse(Accepted)` or `GetSignerRolesResponse` is not checked against the **subject-bound `station` role of the specific destination station**, a Local Controller holding `CS-002`'s key could forge `"Accepted"` responses for commands sent to `CS-001`!

### 5.2 The Response RBAC Decision Algorithm (`DecideResponse`)

For every incoming `CALLRESULT` (`ResponseMessage`) correlated via `OCPPMessageId` to a pending outbound `OriginalRequest`:

1. **Cryptographic & Correlation Verification:**
   - Verify all present JWS/COSE signatures (`OCPPAction == OriginalRequest.Action`, `OCPPMessageId == OriginalRequest.MessageId`, `OCPPMessageTypeId == 3`, `iat`/`exp` within `MaxClockSkew` / `MaxSignatureAge`).
   - If `OriginalRequest` carried one or more signatures, **every** valid signature on `ResponseMessage` **MUST** carry `OCPPRequestHash` equal to `SHA-256(concat(OriginalRequest.Signatures.Value))`; a mismatch is rejected as `WrongFrame`.
2. **Subject-Scoped Role Resolution:**
   - Resolve `SignersOf(ResponseMessage)` through `SignerRoleTable` and/or `MessageSigningRootCertificate`.
   - Filter subject-bound roles against **`ExpectedResponder = OriginalRequest.Destination`** (for example, when the CSMS sent `SetVariables` to `"CS-001"`, only keys whose `subjects` cover `"CS-001"` — or fleet-wide keys without subject restriction — retain their roles; `"CS-002"`'s key yields zero roles).
3. **Transport / Peer Gate Check:**
   - Verify the response arrived on the exact transport connection over which `OriginalRequest` was sent ([Multi-Channel Communication §11](../SecureConnections/Multi-Channel%20Communication.md#11-several-back-ends-multi-homed-stations)) and that the peer/connection role is authoritative for this response (e.g., an `Observer` peer's responses to copied transaction events are never authoritative).
4. **Policy Table & Response Catalogue Evaluation:**
   - **Tier 1:** Match `MessagePolicyEntry` entries with `match.messageType ∈ {"Response", "*"}`, `match.action == OriginalRequest.Action`, `match.direction`, `match.versions`, and `match.where` against the response payload. Most specific entry wins.
   - **Tier 2:** Match the built-in **`ResponsePermission` catalogue** (Sections 5.3 and 5.4).
   - **Tier 3 (Default):**
     - If `OriginalRequest` was signed and the peer is required to sign responses (`RequireSignedResponses = true`), require at least one authorized responder role (`station[ExpectedResponder]` for `CS → CSMS`, `cpo` / `AnySigner` for `CSMS → CS`);
     - For pure empty acknowledgement responses (`HeartbeatResponse`, `StatusNotificationResponse`, `SecurityEventNotificationResponse`), default to `Unsigned`.

### 5.3 `CSMS → CS` Response Permission Catalogue (Station / Local Controller Verifying Backend)

| Response (`CSMS → CS`) | Payload Condition (`where`) | Required Permission | Authorized Roles | Effect When Refused in `Enforce` Mode |
|---|---|---|---|---|
| `BootNotificationResponse` | `status ∈ {Accepted, Pending}` | `registration:edit` | `cpo`, `systemadmin` | Station remains unregistered; retries backoff; logs `ResponseSignerNotAuthorized`. |
| `AuthorizeResponse` | `idTokenInfo.status == Accepted` | `authorization:run` | `cpo`, `emsp-clearing`, `systemadmin` | Station refuses online authorization (falls back to local list/tickets if applicable, never starts unauthenticated charging). |
| `TransactionEventResponse` / `StartTransactionResponse` | `idTokenInfo` present **or** `totalCost` / `updatedPersonalMessage` present | `authorization:run` *(for `idTokenInfo`)*; `tariffs:edit` *(when cost/tariff message present)* | `cpo`, `emsp-clearing` | De-authorization or tariff update is rejected; running session follows fail-safe local policy. |
| `Get15118EVCertificateResponse` | `status == Accepted` | `certificates:run` | `cpo`, `pki-responder`, `systemadmin` | Exi response is **not** forwarded to EV; prevents rogue contract/provisioning cert injection. |
| `GetCertificateStatusResponse`, `GetCRLResponse` | – | `certificates:run` | `cpo`, `pki-responder`, `systemadmin` | OCSP / CRL answer discarded; prevents replay or forgery of `"Good"` revocation status. |
| `NTSKEResponse` | – | `nts-authority:run` *(or `nts:edit`)* | `nts-authority`, `systemadmin` *(or `cpo` on non-MID clocks)* | Key establishment aborted; legal clock fails closed ([Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md)). |
| `ResolveDNSResponse`, `SubscribeDNSResponse` | *(when response carries non-DNSSEC-validated records)* | `dns-authority:run` *(or `dns:edit`)* | `dns-authority`, `cpo`, `systemadmin` | Unauthenticated DNS answer discarded; prevents hostname redirection over OCPP relays. |
| `DataTransferResponse` | Per `vendorId` | `node:run` *(overridable via policy table)* | `cpo`, vendor-specific role | Handed to caller with `SignatureError` / `NotAuthorized`. |
| `HeartbeatResponse`, `StatusNotificationResponse`, `MeterValuesResponse`, `NotifyReportResponse`, `SecurityEventNotificationResponse`, `SignCertificateResponse` *(ACK only)* | – | *(none — `Unsigned` by default)* | – | Pure delivery acknowledgements carry no authority (actual signed cert arrives later via `CertificateSignedRequest`, requiring `certificates:edit`). |

### 5.4 `CS → CSMS` Response Permission Catalogue (CSMS Verifying Station / Local Controller)

Whenever the CSMS (or an operator/installer signing tool) sends a signed command or a security-sensitive query to destination node `D`, the CSMS evaluates the response under `IncomingDirection = "CS->CSMS"`:

| Response (`CS → CSMS`) | Required Permission | Subject Constraint | Security Purpose at the CSMS |
|---|---|---|---|
| `SetVariablesResponse`, `ChangeConfigurationResponse` | `station:respond` | `D ∈ key.subjects` | Proves `D` itself executed (or rolled back) the Device Model transaction — an intermediary cannot mask a dropped hardening update with a fake `Accepted`. |
| `AddSignerRoleResponse`, `UpdateSignerRoleResponse`, `DeleteSignerRoleResponse`, `SetSignaturePolicyResponse` | `station:respond` | `D ∈ key.subjects` | Non-repudiable confirmation that `D` persisted the new `SignerRoleAssignment` or policy `version`. |
| `GetSignerRolesResponse`, `GetSignaturePolicyResponse` | `station:respond` | `D ∈ key.subjects` *(plus embedded `SignedDataObject` owner signatures)* | Double protection: `SignedDataObject` proves an owner authored the role table, while the station's response signature with `OCPPRequestHash` proves `D` is currently running *that* version (preventing stale-version replay by a Local Controller). |
| `GetVariablesResponse`, `GetConfigurationResponse`, `GetInstalledCertificateIdsResponse`, `GetInstalledSSHKeysResponse`, `GetConnectionsResponse`, `GetLocalListVersionResponse` | `station:respond` | `D ∈ key.subjects` | Prevents an intermediary from returning falsified configuration, hiding rogue certificates/SSH keys, or spoofing secret reads (`ReadSecrets`). |
| `UpdateFirmwareResponse`, `SignedUpdateFirmwareResponse`, `ResetResponse`, `UnlockConnectorResponse`, `ChangeAvailabilityResponse`, `InstallCertificateResponse`, `DeleteCertificateResponse`, `EnrollCertificateResponse` | `station:respond` | `D ∈ key.subjects` *(for `EnrollCertificateResponse`, also binds generated CSR / public key proof)* | Proves command receipt and authenticates generated public keys/CSRs returned inline in `EnrollCertificateResponse`. |
| `QueryDNSResponse`, `QueryModbusResponse`, `GetDNSSubscriptionsResponse`, `TestConnectionResponse` | `station:respond` | `D ∈ key.subjects` | Guarantees remote diagnostic probes reflect the true view of station `D` rather than the Local Controller's view. |

### 5.5 Handling Unauthorized or Invalid Responses Without Notification Loops

In OCPP-J, a `CALLRESULT` cannot be answered with a `CALLERROR` (and OCPP 2.1 `CALLRESULTERROR` is reserved for schema/formation errors such as `FormationViolation` or `PayloadTypeMismatch`, though `SecurityError` MAY be sent where negotiated). Consequently, when `DecideResponse` refuses a `CALLRESULT` in `Enforce` mode:

1. **Fail closed locally:** The OCPP adapter does **not** return the untrusted response payload as a normal success to application logic; it surfaces `ResultCode.SignatureError` / `NotAuthorized` with the policy violation details.
2. **Signed local audit record:** The rejected response frame, its signatures, and the missing role/subject reason are written to the node's signed security log.
3. **Loop-free security event rule:**
   - On a Charging Station or Local Controller, a rejected `CSMS → CS` response queues a `SecurityEventNotification` (`ResponseSignatureInvalid` or `ResponseSignerNotAuthorized`) — **EXCEPT** when the rejected response is itself a `SecurityEventNotificationResponse` (or `HeartbeatResponse`), preventing infinite notification storms!
   - On a CSMS, a rejected `CS → CSMS` response raises an internal SIEM / audit alert directly on the station's security monitor without sending an OCPP message back into a compromised path.

---

## 6. Provisioning Roles, Keys, and Policies

### 6.1 Root of Trust and Anti-Lockout

- **The Owner (`systemadmin`):** Every node designates `systemadmin` as its security owner. `systemadmin` holds `*` for `read`, `edit`, and `run`, including `signatures:edit`, and cannot be narrowed by configuration files or over OCPP. An **owner key** is a public key bound to `systemadmin`.
- **Out-of-band first-owner bootstrap:** A newly manufactured station trusts no remote signer until its first owner key (or owner `MessageSigningRootCertificate`) is installed via one of three paths:
  1. **At manufacture:** Pre-provisioned with the ordering operator's owner public key or root CA.
  2. **On-site physical commissioning:** Imported over the local Web UI or SSH console by the authenticated local administrator.
  3. **Controlled Trust-on-First-Use (TOFU) over OCPP:** *Disabled by default.* Only when `MessageSignatureController.AllowFirstOwnerByCSMS = true` (a variable writable **only locally**, never over OCPP) and `SignerRoleTable` currently holds zero owner keys, the station accepts an initial self-signed `AddSignerRole` assignment for `systemadmin`.
- **Everyday CSMS is NOT owner by default (Decision Q1):** In production deployments, the CSMS holds operational `cpo` keys, while `systemadmin` owner keys reside offline or in a dedicated security officer HSM. Even a complete compromise of the CSMS application servers cannot rewrite `SignerRoleTable`, disable `MessageSignatureController.Mode = Enforce`, or add rogue `installer` / `systemadmin` keys.
- **Owner rotation and anti-lockout (`WouldLockOut`):** Once an owner exists, any change to roles or signature policies requires valid owner signature(s) satisfying the configured owner quorum. Any `UpdateSignerRole` or `DeleteSignerRole` that would leave the node with zero valid (non-expired) `systemadmin` keys is refused with `reasonCode: "WouldLockOut"`. Emergency recovery requires local physical/console access (`signerroles reset`), which emits a high-priority `RoleTableChanged` security event.

### 6.2 Binding Keys to Roles: Signed Role Assignments vs. X.509 Role Certificates

EVQI supports two complementary mechanisms for binding asymmetric public keys to roles. Every compliant node **MUST** implement Signed Role Assignments; X.509 Role Certificates **MAY** be enabled alongside them for large PKI-managed fleets:

| Aspect | Signed Role Assignment (Raw Public Keys) | X.509 Role Certificate |
|---|---|---|
| **Stored on node** | One signed `SignerRoleAssignment` JSON object per role (`signatures/signer-roles.json`) | One or more `MessageSigningRootCertificate` anchors per `CertificateGroup` |
| **Trust rule** | Exact listed public keys (`kid`, within key `notBefore`/`notAfter`) | Any valid X.509 chain under the group's root CA carrying OID `1.3.6.1.4.1.60483.42.1` = `<role>` |
| **Subject scoping** | Optional `"subjects": ["CS-001"]` array on the assignment or key entry | Certificate Subject `CN` / `SAN` matching `OCPPSource` / destination station ID |
| **Key rotation & revocation** | Owner signs `UpdateSignerRole` with `version + 1` | CA issues short-lived technician/service certificates (hours to days) or OCSP/CRL |
| **Best fit** | Private networks, SSH/RPK setups without X.509 PKI, owner/CPO/installer bootstrap | Large fleets, rotating field-service technicians, station signing certificates at CSMS |

#### Structure of a `SignerRoleAssignment` (`SignedDataObject`)

A role assignment is a standalone signed data object ([Signed OCPP Messages §4.4](../SignedMessages/README.md#44-signed-data-objects)) carrying `typ: "ocpp-signer-role"` in its JWS/COSE protected header:

```json
{
    "role":         "installer",
    "description":  "Certified metrology & electrical installers (Region North)",
    "permissions":  [ "power:edit", "meters:edit", "meters:run", "calibration:edit", "configuration:read", "state:read" ],
    "subjects":     [ "*" ],
    "keys": [
        {
            "kid":        "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
            "jwk":        { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
            "label":      "Installer #4711 (HSM Token)",
            "notBefore":  "2026-11-10T00:00:00Z",
            "notAfter":   "2027-11-10T00:00:00Z"
        }
    ],
    "version":      7,
    "issued":       "2026-11-10T12:00:00Z",
    "signatures":   [ { "protected": "…", "signature": "…" } ]
}
```

For a subject-bound station or meter assignment stored on a CSMS (or peer), `"subjects": ["CS-001"]` (or per-key `"subjects"`) restricts that key strictly to messages originating from or answered by `"CS-001"`.

**Mandatory validation rules on import (`SignerRoleTable`):**

1. **Authorized signers:** All embedded `signatures` on the object itself MUST be mathematically valid (`ParseAsReceived` without reformatting timestamps/numbers), and the signers MUST hold `signatures:edit` satisfying the owner quorum.
2. **Strict monotonic versioning:** `version` MUST be strictly greater than the highest `version` ever stored for `role` on this node (tracked even across `DeleteSignerRole`), preventing replay and rollback to revoked key sets.
3. **No privilege escalation:** `permissions` (when present) MUST be valid `resource:operation` strings and cannot widen the node's local definition of `role` unless local policy allows custom permissions (Decision Q4); `systemadmin` permissions cannot be altered.
4. **Public keys only:** Any JWK/COSE_Key containing private key parameters (`"d"`, `"private"`) is immediately rejected (`InvalidKey`). `kid` MUST match the computed RFC 7638 / RFC 9679 thumbprint of the public key (`EC` P-256/P-384/P-521, brainpool, `OKP` Ed25519, and future PQC ML-DSA).
5. **Verbatim persistence:** The accepted JSON object is persisted verbatim on disk (`signatures/signer-roles.json`) so `GetSignerRoles` and post-incident forensic audits can verify the original owner signatures at any future date.

### 6.3 OCPP 2.x Device Model and OCPP 1.6 Configuration Keys

Two Device Model components expose RBAC and signature configuration (`ResourceOfComponent` maps both to **`signatures`**, so reading requires `signatures:read` and writing requires `signatures:edit`; see [RBAC for the OCPP v2.x Device Model §4.1](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md#41-default-component-to-resource-mapping-implemented-today)):

#### 6.3.1 `MessageSignatureController` (Singleton)

| Variable | Mutability | Type | Default | Description |
|---|---|---|---|---|
| `Enabled` | `ReadWrite` | `boolean` | `true` | Master enable for producing and verifying message signatures. |
| `Mode` | `ReadWrite` | `OptionList` (`Off`, `Observe`, `Enforce`) | `Off` | RBAC policy evaluation mode (Section 3.1). Leaving `Enforce` requires `signatures:edit`. |
| `Formats` | `ReadWrite` | `MemberList` (`Embedded`, `COSE`) | Per connection (`Embedded`) | Signature encodings emitted by this node; all supported formats are verified on receipt. |
| `AcceptFormat0` | `ReadWrite` | `boolean` | `false` | Accept legacy WWCP Format-0 signatures as `Unverified` during migration. |
| `Algorithms` | `ReadOnly` | `MemberList` | `ES256,ES384,ES512` | Cryptographic algorithms verified by this node. |
| `SignResponses` | `ReadWrite` | `boolean` | `true` | Automatically sign every response to a signed request (and responses listed in policy). |
| `RequireSignedResponses` | `ReadWrite` | `boolean` | `false` *(true in strict zero-trust)* | Require verified responder signatures & RBAC on authoritative `CALLRESULT` responses (Chapter 5). |
| `SignOwnMessages` | `ReadWrite` | `MemberList` | `""` | Outbound requests this node signs autonomously with its own key (e.g., `TransactionEvent,MeterValues,SecurityEventNotification,SignCertificate`). |
| `MaxClockSkew` | `ReadWrite` | `integer` (s) | `300` | Maximum allowed future skew for `iat`. |
| `MaxSignatureAge` | `ReadWrite` | `integer` (s) | `900` | Default freshness lifetime when `exp` is omitted. |
| `ReplayCacheSize` | `ReadOnly` | `integer` | – | Capacity of the `(kid, nonce/messageId)` replay cache. |
| `Roles` | `ReadOnly` | `MemberList` | Node roles | Active `SignerRoleController[<role>]` role identifiers on this node. |
| `PolicyVersion` | `ReadOnly` | `integer` | `0` | Monotonic version of the active `SetSignaturePolicy` table. |
| `OwnKeyId` | `ReadOnly` | `string` | – | RFC 7638 / RFC 9679 `kid` thumbprint of this node's own message-signing public key. |
| `AllowFirstOwnerByCSMS` | `ReadWrite` *(local only)* | `boolean` | `false` | Permit one-time TOFU installation of the initial `systemadmin` key over OCPP (writable locally only). |

#### 6.3.2 `SignerRoleController[<role>]` (Per Role Instance)

| Variable | Mutability | Type | Description |
|---|---|---|---|
| `Description` | `ReadOnly` / `ReadWrite` | `string` | Human-readable purpose of `<role>`. |
| `Permissions` | `ReadOnly` / `ReadWrite` | `MemberList` (`resource:op`) | Effective permissions of `<role>` on this node (`systemadmin` is always `*` and read-only). |
| `KeyIds` | `ReadOnly` | `MemberList` | Active `kid` thumbprints currently bound to `<role>`. Public keys themselves are provisioned exclusively via signed `AddSignerRole`/`UpdateSignerRole` objects so owner signatures are preserved as evidence. |
| `CertificateGroup` | `ReadWrite` | `string` | Certificate group of `MessageSigningRootCertificate` anchors permitted to assert `<role>` via OID `1.3.6.1.4.1.60483.42.1`. |
| `Version` | `ReadOnly` | `integer` | Monotonic version of the stored `SignerRoleAssignment`. |
| `LastUsed` | `ReadOnly` | `dateTime` | Timestamp when a valid signature under `<role>` was last accepted. |

#### 6.3.3 OCPP 1.6 Configuration Keys

On OCPP 1.6 nodes, the same settings project onto `signatures.*` keys (`ChangeConfiguration` / `GetConfiguration`, gated by `signatures:edit` / `signatures:read`):

- `signatures.mode`, `signatures.formats`, `signatures.acceptFormat0`, `signatures.algorithms`, `signatures.signResponses`, `signatures.requireSignedResponses`, `signatures.signOwnMessages`, `signatures.maxClockSkew`, `signatures.maxSignatureAge`, `signatures.roles`, `signatures.policyVersion`, `signatures.allowFirstOwnerByCSMS`;
- Per role: `signatures.roles.<role>.permissions`, `signatures.roles.<role>.keyIds`, `signatures.roles.<role>.certificateGroup`, `signatures.roles.<role>.version`, `signatures.roles.<role>.lastUsed`.

### 6.4 OCPP Provisioning Messages

Six OCPP messages (supported natively in OCPP 2.1 JSON/CBOR and as OCPP 1.6 E2E Security Extensions, replacing the legacy `Add/Update/DeleteUserRole` and `Add/Update/DeleteSignaturePolicy` drafts) manage role assignments and policy tables end-to-end:

| Action | Required Permission | Request Payload | Response Payload |
|---|---|---|---|
| **`AddSignerRole`** | `signatures:edit` *(or TOFU first owner)* | `signerRole`: signed `SignerRoleAssignment` for a role holding no keys yet | `status` (`Accepted` / `Rejected`), `statusInfo.reasonCode` |
| **`UpdateSignerRole`** | `signatures:edit` | `signerRole`: signed `SignerRoleAssignment` with `version > currentVersion` | `status` (`Accepted` / `Rejected`), `statusInfo.reasonCode` |
| **`DeleteSignerRole`** | `signatures:edit` | `role`, `version` *(must match current stored version to prevent stale deletes)* | `status` (`Accepted` / `Rejected`), `statusInfo.reasonCode` |
| **`GetSignerRoles`** | `signatures:read` | Optional `roles` array filter | `signerRoles`: verbatim stored `SignerRoleAssignment` objects (including owner signatures) |
| **`SetSignaturePolicy`** | `signatures:edit` | `policy`: signed policy table (`typ: "ocpp-signature-policy"`, monotonic `version`, `entries[]`) replacing previous remote entries atomically | `status` (`Accepted` / `Rejected`), `statusInfo.reasonCode` |
| **`GetSignaturePolicy`** | `signatures:read` | *(empty)* | `policy`: verbatim stored signed policy object |

Standardized `reasonCode` values (`SignerRoleReasons`):

- `NotAuthorized` — outer message or inner signed object lacks required `signatures:edit` owner signature(s)/quorum, or attempts prohibited permission widening;
- `VersionNotNewer` — `version <= storedVersion` (anti-replay / anti-rollback);
- `UnknownRole` — node has no such role (or no assignment to update/delete);
- `RoleExists` — `AddSignerRole` called for a role that already holds keys (use `UpdateSignerRole`);
- `InvalidKey` — malformed key, mismatched `kid` thumbprint, or forbidden private key fields present;
- `KeyLimitReached` — exceeds per-role key bound;
- `WouldLockOut` — operation would remove or expire the last `systemadmin` owner key;
- `InvalidPolicy` — malformed `MessagePolicyEntry` or two equally specific ambiguous entries;
- `InvalidRoleAssignment` — missing `role`, missing `version`, or invalid `resource:operation` syntax.

**X.509 Role Certificate provisioning** reuses standard OCPP certificate management: `InstallCertificate` (`certificateType = MessageSigningRootCertificate`, with `certificateGroup`), `GetInstalledCertificateIds`, and `DeleteCertificate` (or [Certificate Enrollment over OCPP](../CertificateEnrollment/README.md) `EnrollCertificate`).

### 6.5 The Station's Own Signing Identity and Local Provisioning

- **Dedicated station signing key (Key Separation):** A Charging Station or Local Controller generates its message-signing key pair on device (inside a TPM 2.0 or Secure Element where available), strictly separated from its TLS/SSH transport keys.
  - With a PKI, it enrolls via `SignCertificate` / `EnrollCertificate` (`certificateType = MessageSigningCertificate`), receiving a certificate carrying its station ID and role `station` (OID `1.3.6.1.4.1.60483.42.1`).
  - Without a PKI, it exposes its public key thumbprint in `MessageSignatureController.OwnKeyId` and its verifiable public key under the built-in `station` entry of `GetSignerRoles`.
- **Local Web UI & SSH CLI parity:** Every node exposes `/api/v1/signatures/roles`, the *Configuration → Signer Roles* Web UI page, and the `signerroles` SSH CLI command to list roles/keys/versions, import signed `SignerRoleAssignment` files, bootstrap the initial `systemadmin` key, or perform an audited local role-table reset. Local imports pass through the exact same `SignerRoleTable` validation path as OCPP `AddSignerRole`/`UpdateSignerRole` messages.

---

## 7. Refusals, Security Events, and Tamper-Evident Audit Logging

### 7.1 Wire Refusal Semantics

| Frame Type | Whole-Message Refusal | Per-Entry Device Model Refusal (`SetVariables`, `GetVariables`, `SetVariableMonitoring`, `ChangeConfiguration`) |
|---|---|---|
| **Request (`CALL`)** | `CALLERROR` `SecurityError` with human-readable `errorDescription` naming the missing permission, quorum, or policy entry ID (never leaking key/secret material). | Normal `CALLRESULT` where unauthorized entries carry `status: "Rejected"` and `statusInfo.reasonCode: "NotAuthorized"` (under `ACID`/`BASE`, all entries are aborted; `GetBaseReport`/`GetReport` omit unauthorized entries). |
| **Unidirectional (`SEND`)** | Frame dropped before handler + logged/audited (a `SEND` frame has no wire reply). | N/A |
| **Response (`CALLRESULT`)** | Response payload discarded locally; awaiting caller receives `SignatureError` / `NotAuthorized`; station/CSMS fails closed. | N/A (validated against target station's `station` role + `OCPPRequestHash`). |

### 7.2 `SecurityEventNotification` Telemetry

Every signature or RBAC violation (both refused in `Enforce` mode and recorded in `Observe` / `onViolation: Record` mode) and every role/policy change emits a typed `SecurityEventNotification` (with loop suppression on `SecurityEventNotificationResponse`):

| Security Event Type | Trigger Condition |
|---|---|
| `MessageSignatureMissing` | Policy or catalogue requires a signature, and the request carries none. |
| `MessageSignatureInvalid` | JWS/COSE cryptographic verification failed, `crit` header unsupported, or frame/header mismatch (`WrongFrame`). |
| `MessageSignatureExpired` | `iat` exceeds `MaxClockSkew` in the future or `exp` / `MaxSignatureAge` has elapsed (`OutOfTime`). |
| `MessageReplayed` | `(kid, OCPPNonce | OCPPMessageId)` already present in the replay cache within the validity window. |
| `MessageSignerUnknown` | Cryptographically valid signature, but `kid` / certificate chains to zero roles on this node. |
| `MessageSignerNotAuthorized` | Valid signature(s) from known key(s), but effective roles/subjects fail the required permission, quorum (`count`), or connection cap. |
| `ResponseSignatureInvalid` / `ResponseSignerNotAuthorized` | Authoritative `CALLRESULT` failed cryptographic/`OCPPRequestHash` verification or responder RBAC/subject check (Chapter 5). |
| `RoleTableChanged` | Any addition, update, deletion, or local reset of `SignerRoleTable` or `SignaturePolicy` (`techInfo` records role ID, new version, and actor/source). |

### 7.3 Non-Repudiable Signed Audit Log

Every signed OCPP request or response that mutates configuration, trust material, firmware, charging limits, or authorization state — together with every `SignerRoleAssignment` and `SetSignaturePolicy` object — is recorded **verbatim as received** (preserving its detached JWS or COSE signatures) in the node's hash-chained, signed audit log. Third-party auditors, DSOs, or calibration authorities can verify authorship and role authorization offline long after the transport session has closed.

---

## 8. Implementation Status and Design Decisions

### 8.1 Reference Implementation Status (`WWCP_Core`, `WWCP_Node`, `WWCP_OCPP`, `ChargingStation`, `LocalController`)

| Capability | Status | Reference Implementation & Tests |
|---|---|---|
| Detached JWS (RFC 8785 JCS) & `COSE_Sign1` (`ocpp2.1cbor`, `ocpp1.6cbor`) with protected OCPP header & `OCPPRequestHash` | **Implemented & Tested** | `WWCP_Core` (`JWS.cs`, `COSESignatures.cs`, `SignaturePolicy.cs`), 15 cross-language JS/C# test vectors |
| Unified `Role` & `resource:operation` model across Web UI, SSH CLI, and OCPP (`systemadmin`, `installer`, `cpo`, `support`, `viewer`, `ReadSecrets`) | **Implemented & Tested** | `WWCP_Node/Web/Role.cs`, `NodeResources.cs`, `ChargingStation/Web/StationAccess.cs`, `LocalControllerAccess.cs` |
| `SignaturePolicy` policy table (`MessagePolicyEntry`, `anyOf`/`allOf`/`count` quorums, `where` conditions, specificity, `signatures:edit` self-protection) | **Implemented & Tested** | `WWCP_CoreData/Signatures/MessagePolicy.cs`, `SignaturePolicy.MessagePolicy.cs`, `MessagePolicyTests.cs` |
| `CSMS → CS` Request RBAC catalogues for OCPP 2.1 & OCPP 1.6 (incl. autonomous `IsMetrologicallyRelevant` & `K01.FR.22` / `K10.FR.06` smart-charging guards) | **Implemented & Tested** | `ChargingStationActionPermissions.cs`, `ChargePointActionPermissions.cs`, `OCPPActionPermissionsTests.cs` |
| Per-entry Device Model RBAC (`GetVariables`, `SetVariables` + `ACID`/`BASE`, `GetBaseReport`/`GetReport` filtering, `SetVariableMonitoring`, `IsSecret` + `ReadSecrets`) | **Implemented & Tested** | `WWCP_OCPPv2.1/Components/DeviceModel.cs`, `SetVariablesUserRoleTests.cs`, `ReportsPerEntryTests.cs`, `ReadSecretsTests.cs` ([Device Model RBAC](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)) |
| Signed Data Objects (`SignedDataObject`), `SignerRoleTable`, persistence (`signatures/signer-roles.json`), `MessageSignatureController` & `SignerRoleController`, OCPP 1.6 `signatures.*` keys, local Web/CLI `signerroles` | **Implemented & Tested** | `WWCP_CoreData/Signatures/SignerRoles.cs`, `ChargingStation.SignerRoles.cs`, `SignerRoleTableTests.cs`, `SignerRolesProvisioningTests.cs`, `SignerRolesTests.cs` |
| End-to-end provisioning RPCs (`AddSignerRole`, `UpdateSignerRole`, `DeleteSignerRole`, `GetSignerRoles`, `SetSignaturePolicy`, `GetSignaturePolicy`) in OCPP 2.1 & 1.6 (JSON + CBOR) | **Implemented & Tested** | `WWCP_OCPPv2.1` & `WWCP_OCPPv1.6` `Messages/Common/E2ESecurityExtensions/Messages/SignerRoles` & `SignaturePolicy` |
| Security events (`MessageSignatureMissing`, `Invalid`, `Expired`, `Replayed`, `SignerUnknown`, `SignerNotAuthorized`, `RoleTableChanged`) | **Implemented & Tested** | `WWCP_Core` & `WWCP_OCPP` incoming adapters (OCPP 2.1 & 1.6) |
| X.509 Role Certificates (`MessageSigningRootCertificate`, EVQI OID `1.3.6.1.4.1.60483.42.1`) & station self-signing key (`MessageSigningCertificate` / `OwnKeyId`) | **Specified (Planned)** | Section 6.2, Section 6.5 |
| Bidirectional Response RBAC (`DecideResponse`, `match.messageType: "Response"`, `ResponsePermission` catalogues) & subject-bound `subjects` filtering (`station`, `meter`) on CSMS | **Specified (Planned)** | Section 2.1 (Stage 3), Section 4.5, Chapter 5 (currently `SignaturePolicy` verifies response signatures & `OCPPRequestHash` cryptographically, skipping `Decide` on `IResponse`) |

### 8.2 Summary of Architectural Decisions

| ID | Question | Decision |
|---|---|---|
| **D1** *(Q1)* | Is the everyday CSMS an `owner` (`systemadmin`) by default? | **No.** The CSMS holds operational roles (`cpo`) by default so a compromised CSMS cannot rewrite `SignerRoleTable` or disable signature enforcement. |
| **D2** *(Q2)* | May the CSMS install the first owner key (TOFU)? | **Off by default.** Available via `MessageSignatureController.AllowFirstOwnerByCSMS`, writable **only locally** and active only while zero owner keys exist. |
| **D3** *(Q4)* | May an OCPP `SignerRoleAssignment` widen a role's permissions? | **No by default.** Assignments only bind keys (or narrow permissions via intersection); defining wider permissions over OCPP requires explicit local opt-in; `systemadmin` is immutable. |
| **D4** *(Q5)* | Default requirement in `Enforce` mode when no policy entry or catalogue matches? | `AnySigner` for `CSMS → CS` requests (except `Heartbeat`: `Unsigned`); `Unsigned` for `CS → CSMS` and pure ACK responses unless response catalogue / `RequireSignedResponses` applies. |
| **D5** *(Q6)* | Mixed-privilege `SetVariables` requests: per-entry or whole-request refusal? | **Per entry** (`Rejected` with `reasonCode: "NotAuthorized"`) under `IndependentRequests`; **whole transaction refused** under `ACID` and per logical unit under `BASE`. |
| **D6** *(Q10/Q11)* | Naming of provisioning messages, controllers, and 1.6 keys? | `AddSignerRole`, `UpdateSignerRole`, `DeleteSignerRole`, `GetSignerRoles`, `SetSignaturePolicy`, `GetSignaturePolicy`; `MessageSignatureController`, `SignerRoleController[<role>]`; `MessageSigningRootCertificate`, `MessageSigningCertificate`; OCPP 1.6 prefix `signatures.*`. |
| **D7** *(Q12)* | How do OCPP signer roles relate to Web UI / SSH roles? | **Identical role and permission model** (`Role`, `resource:operation`), eliminating privilege drift across Web, SSH, and OCPP. |
| **D8** *(C4)* | How can an external Energy Manager set `ChargingStationExternalConstraints` under `Enforce`? | Refused on CSMS peers (`K01.FR.22`), permitted for role `energy-manager` (`power-constraints:edit`) over an `EnergyManager` peer or explicitly configured EMS policy entry. |
| **D9** *(New)* | How are signed Responses (`CALLRESULT`) and multi-station `CS → CSMS` messages authorized? | Via `DecideResponse` (`match.messageType: "Response"` + `ResponsePermission` catalogues + `OCPPRequestHash`) and **subject-bound role assignments/certificates** (`subjects: ["<stationId>"]`) so Station B or a Local Controller cannot impersonate Station A. |

---

## 9. Related White Papers and References

### EVQI White Papers in This Repository

- **[Role-Based Access Control (RBAC) in EV Charging Infrastructure (Overview)](README.md)** — Cross-protocol RBAC architecture, four-layer intersection formula, and EU CRA / EN 40000 / NIS2 / RED (EN 18031) / EU MID compliance matrix.
- **[Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)** — Variable- and component-level RBAC across `GetVariables`, `SetVariables`, `GetBaseReport`, `GetReport`, `SetVariableMonitoring`, `IsSecret` dual-control secret reading (`ReadSecrets`), and role-aware `effectiveMutability`.
- **[Safe & Secure OCPP v2.x Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md)** — Transactional `ACID`/`BASE` Device Model updates, Compare-and-Swap (`oldAttributeValue`), and oracle-free authorization ordering.
- **[Signed OCPP Messages](../SignedMessages/README.md)** — Cryptographic framing, protected JWS/COSE OCPP headers, RFC 8785 JCS and RFC 8949 deterministic CBOR canonicalization, `OCPPRequestHash`, `SignedDataObject`, and test vectors.
- **[Roles and Rights of Connections: Signatures, Logins and Peers](../SecureConnections/ConnectionRolesAndRights.md)** — Inbound login groups, outbound multi-homing peer roles (`Primary`, `Successor`, `Observer`, `EnergyManager`, `Service`), and protocol gates.
- **[Multi-Channel Communication (EVQI Transport)](../SecureConnections/Multi-Channel%20Communication.md)** — X.509 role certificates (`1.3.6.1.4.1.60483.42.1`), privileged channels, and multi-homed CSMS architecture.
- **[CSMS Migration](../SecureConnections/CSMSMigration.md)** · **[Key Pins Specification](../SecureConnections/KeyPinsSpecification.md)** · **[Certificate Enrollment over OCPP](../CertificateEnrollment/README.md)** · **[Charging Tickets](../ChargingTickets/README.md)** · **[Firmware Updates with Software Separation](../FirmwareUpdateSeparation/README.md)**.
- **[Secure Time Synchronization](../SecureTimeSync/README.md)** ([Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md), [SyncNetworkTime](../SecureTimeSync/SyncNetworkTime.md)) · **[Secure Name Resolution](../SecureDNS/README.md)** ([DNS over OCPP](../SecureDNS/DNS-over-OCPP.md), [DNS Push](../SecureDNS/DNS-Push.md), [QueryDNS](../SecureDNS/QueryDNS.md)) · **[Secure Modbus](../SecureModbus/README.md)** ([Modbus/TLS](../SecureModbus/ModbusTLS.md), [Modbus over SSH](../SecureModbus/ModbusSSH.md), [QueryModbus](../SecureModbus/QueryModbus.md)).

### Normative Standards and Specifications

- Open Charge Alliance: *OCPP 2.1 Edition 2* (Part 2 Specification, Part 3 Schemas, Part 4 JSON over WebSockets §4.2.3, §6, §7); *OCPP-J 1.6* & *OCPP 1.6 Security Whitepaper Edition 3*.
- IETF: [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) (JWS), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) (JWA), [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) (JWK Thumbprint), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS), [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) (CBOR), [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) / [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) (COSE), [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338) (COSE Countersignatures), [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679) (COSE Key Thumbprint), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) (Fully-Specified JOSE/COSE Algorithms).

---

## 10. License

© 2026 GraphDefined GmbH

This document is published under the
[Creative Commons Attribution Share Alike 4.0 International (CC-BY-SA 4.0)](https://creativecommons.org/licenses/by-sa/4.0/).
You are free to share, adapt, and build upon it, even for commercial purposes, as long as you give
appropriate credit and distribute your work and contributions under the same license.

Verbatim quotations from the OCPP specifications remain © Open Charge Alliance and are subject to
their license (CC BY-ND 4.0).
