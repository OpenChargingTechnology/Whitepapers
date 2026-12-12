# Role-Based Access Control (RBAC) in EV Charging Infrastructure

**Version 0.1, Draft**, 2026-12-12
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [OpenChargingCloud/WWCP_Core](https://github.com/OpenChargingCloud/WWCP_Core) (signature policies, policy table, signer roles), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (unified roles, permissions, logins, peers, rights profiles), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 1.6 and 2.x RBAC catalogues, Device Model RBAC, provisioning RPCs), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation), [OpenChargingCloud/LocalController](https://github.com/OpenChargingCloud/LocalController), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS)

Traditional EV charging protocols assume a single, monolithic trust boundary: once a transport connection (TLS or HTTP Basic Auth) is established between a Charging Station and a Charging Station Management System (CSMS), the peer is implicitly trusted with **every** operation — from reading status or starting a charging session down to changing grid power limits, updating firmware, rotating root certificates, or altering metering parameters.

Modern charging infrastructure violates every part of that assumption:

1. **Multi-hop topologies:** Messages routinely traverse Local Controllers, load balancers, protocol gateways, or roaming hubs that terminate TLS/SSH hop-by-hop and could inspect, forge, replay, or suppress frames.
2. **Multiple concurrent actors:** A single Charging Station or Local Controller interacts simultaneously with a primary CSMS, a migrating successor CSMS, local energy management systems (EMS / DSO), field installers, telephone support agents, and local Web/SSH administrators.
3. **Internal separation of duties:** Even inside one operator's organization, the everyday CSMS application runtime must not hold the authority to overwrite its own trust anchors, weaken metrological parameters, or rewrite the station's access-control policy.

This directory specifies the **EVQI Role-Based Access Control (RBAC)** architecture: one unified role and permission model shared across local administrative interfaces, transport connections, and **end-to-end cryptographically signed protocol messages** (requests *and* responses).


## Contents

1. [One Unified Role and Permission Model](#1-one-unified-role-and-permission-model)
2. [Defense in Depth: Intersecting Transport and End-to-End Signer Privileges](#2-defense-in-depth-intersecting-transport-and-end-to-end-signer-privileges)
3. [RBAC Across Protocols and Specifications](#3-rbac-across-protocols-and-specifications)
4. [European Regulatory Compliance (EU CRA, NIS2, RED / EN 18031, EU MID)](#4-european-regulatory-compliance-eu-cra-nis2-red--en-18031-eu-mid)
5. [License](#5-license)

---

## 1. One Unified Role and Permission Model

Rather than maintaining separate, drifting privilege vocabularies for Web UI users, SSH logins, connection profiles, and signed OCPP messages, every EVQI / `WWCP_Node` endpoint evaluates authorization against **one data-driven permission grammar**.

### 1.1 Permissions (`<resource>:<operation>`)

Every permission is a pair **`<resource>:<operation>`**:

- **`<resource>`** names a functional domain of the node in lowercase (e.g., `dns`, `nts`, `certificates`, `signatures`, `firmware`, `connections`, `ssh`, `log`, `state`, `reset`, `reset-immediate`, `unlock`, `session`, `power`, `calibration`, `meters`, `monitoring`, `authorization`, `tickets`, `configuration`), or `*` for all resources of the node.
- **`<operation>`** is one of three closed verbs:
  - **`read`** — inspect status, configuration, reports, or inventories without side effects;
  - **`edit`** — create, modify, or delete configuration, trust material, policies, or variable monitors;
  - **`run`** — trigger an operational command or protocol action (e.g., reset, unlock connector, start/stop session, synchronize time, issue/verify authorization).

A held permission covers a required permission if and only if the operations are identical and the held resource is either `*` or equal to the required resource (`*:read` covers `dns:read`, never `dns:edit` or `reset:run`).

### 1.2 Human, Organizational, and Device Roles

A **Role** binds a stable role identifier to a set of `resource:operation` permissions (plus optional subject/origin constraints for machine identities):

| Role Category | Built-In / Standard Roles | Purpose and Privilege Boundary |
|---|---|---|
| **Security Owner** | `systemadmin` | Unnarrowable root role (`*:read`, `*:edit`, `*:run`). Exclusive holder of `signatures:edit` (role & policy provisioning) and root trust-anchor administration; local/dual-control secret recovery. **Not** assigned to the everyday CSMS key by default. |
| **Field & Metrology Authority** | `installer` | Physical commissioning (`power:edit`, `meters:edit/run`, `calibration:edit`, `commissioning:edit/run`) in addition to operational settings. Cannot modify `signatures:edit`, trust roots, or hardware nameplate claims. |
| **Everyday Operator** | `cpo` | Routine CSMS operations (`*:read`, `session:run`, `availability:edit`, `dns:edit`, `nts:edit`, `connections:edit`, `firmware:edit` on non-metrological stations, `authorization:edit`, `tickets:edit`, `monitoring:edit`). |
| **First-Line Operations** | `support` | Minimal blast-radius role for helpdesk teams: `state:read`, `state:run` (re-trigger status), `reset:run` (idle reset only), and `unlock:run` (release stuck connector). No configuration read/write, no logs, no immediate reset. |
| **Read-Only Auditor** | `viewer` | `*:read` across non-secret state and configuration; cannot mutate state or attach monitors. |
| **Orthogonal Capability** | `ReadSecrets` | Grants no resource access alone; when combined (co-signed or multi-role) with `<resource>:read`, unlocks explicit `GetVariables` reads of `IsSecret` credentials (four-eyes principle). |
| **External Stakeholders** | `energy-manager`, `emsp-clearing`, `pki-responder`, `release-manager` | Scoped third-party or specialist roles for DSO/EMS external power constraints, roaming authorization/tariff responses, OCSP/certificate signing, or M-of-N firmware release quorums. |
| **Subject-Bound Devices** | `station`, `local-controller`, `meter` | Machine identities bound to a specific node or EVSE (`OCPPSource` / `stationId`), authenticating device-originated requests and command responses towards a CSMS or peer. |

### 1.3 Least Privilege, Separation of Duties, and Quorums

Because roles and policies are declarative data evaluated before any message handler runs, operators can enforce:

- **Strict separation of duties:** Compromising the operational `cpo` signing key of a CSMS does not grant `signatures:edit` (rewriting roles/policies), `calibration:edit` (tampering with legally relevant metering firmware), or `power:edit` (exceeding electrical installation limits).
- **M-of-N quorums (`anyOf` + `count`):** High-impact commands such as fleet firmware rollouts (`UpdateFirmware`) or owner-key rotation can require signatures from $k$ distinct keys (e.g., 2 of 5 `release-manager` keys) on the exact same message.
- **Cross-role co-signing (`allOf`):** Operations crossing organizational boundaries (such as metrological firmware updates requiring both `cpo`/`firmware` and `installer`/`calibration`, or dual-control secret reads requiring `cpo` and `ReadSecrets`) require valid signatures from every listed role simultaneously.

---

## 2. Defense in Depth: Intersecting Transport and End-to-End Signer Privileges

Transport authentication answers **which hop** delivered a frame; message signatures answer **who authored and authorized** the request or response. EVQI enforces both layers and takes their intersection:

```mermaid
flowchart LR
    M["Incoming Request or Response"] --> G1["1. Transport & Peer/Login Gate<br/>(Login ∩ Group, or Peer Role + Primary-Only)"]
    G1 -- denied --> X["Refuse & Audit<br/>(CALLERROR SecurityError / Discard Response)"]
    G1 -- allowed --> G2["2. Connection Role Gate<br/>(TLS X.509 Role OID / Pin Profile)"]
    G2 -- denied --> X
    G2 -- allowed --> G3["3. Cryptographic Frame Verification<br/>(JWS / COSE Header, Freshness, RequestHash)"]
    G3 -- invalid --> X
    G3 -- verified --> G4["4. End-to-End Signer RBAC<br/>(Policy Table Quorum / Action & Variable Catalogue / Subject Binding)"]
    G4 -- denied --> X
    G4 -- authorized --> H["Execute Handler / Accept Response"]
```

Four distinct authorization dimensions meet in this pipeline:

| Dimension | Scope | Bound To | Typical Examples | Specification |
|---|---|---|---|---|
| **1. Login & Group Profile** | Single hop (inbound port) | WebSocket Basic/TOTP login or SSH user + group (`websocket-logins.json`) | `full`, `readOnly`, `support` | [ConnectionRolesAndRights](../SecureConnections/ConnectionRolesAndRights.md) §4 |
| **2. Peer Role** | Single hop (multi-homed backend) | Configured backend peer (`peers.json`) | `Primary`, `Successor`, `Observer`, `EnergyManager`, `Service` | [ConnectionRolesAndRights](../SecureConnections/ConnectionRolesAndRights.md) §5, [Multi-Channel Communication](../SecureConnections/Multi-Channel%20Communication.md) §11 |
| **3. Connection Role** | Single hop (TLS channel class) | X.509 role extension OID `1.3.6.1.4.1.60483.42.1` | `evqi:operational`, `evqi:diagnostics`, `evqi:security-admin`, `evqi:firmware`, `evqi:metrology` | [Multi-Channel Communication](../SecureConnections/Multi-Channel%20Communication.md) §6 |
| **4. Signer Role(s)** | **End-to-end across all hops** | Detached JWS (RFC 8785) or `COSE_Sign1` signatures in `signatures[]` | `systemadmin`, `installer`, `cpo`, `support`, `energy-manager`, `station[CS01]`, `meter[EVSE1]` | **[OCPPRoleBasedAccess](OCPPRoleBasedAccess.md)** |

The fundamental security invariant is monotonic narrowing:

$$\text{Effective Permission} = \text{Transport Gate (Login/Group, Peer Role, Connection Role)} \cap \text{End-to-End Signer Role(s)}$$

- **Channel caps signer:** A `systemadmin`-signed command arriving over a read-only `Observer` connection or `readOnly` login is rejected at the transport gate (*"what the connection may not carry, nobody's signature brings over it"*).
- **Signer caps channel:** Over a `Primary` connection or an untrusted Local Controller with `full` transport forwarding rights, the station executes only what the verified end-to-end message signer's role permits.

---

## 3. RBAC Across Protocols and Specifications

| Specification | Scope and Focus |
|---|---|
| **[OCPP Role-Based Access Control from Signed Requests and Responses](OCPPRoleBasedAccess.md)** *(this directory)* | Full end-to-end RBAC specification for OCPP v1.6 and v2.x: deriving roles and permissions from JWS/COSE-signed **requests and responses** in both directions (`CSMS ↔ CS` and via Local Controllers), subject-bound station/meter roles, policy table & quorums, action/response permission catalogues, Device Model controllers (`MessageSignatureController`, `SignerRoleController`), and signed role provisioning (`AddSignerRole`, `SetSignaturePolicy`, X.509 role certificates). |
| **[RBAC for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)** | Fine-grained variable/component RBAC across `GetVariables`, `SetVariables` (`IndependentRequests`, `BASE`, `ACID`), `GetBaseReport`/`GetReport` filtering, `SetVariableMonitoring`, `IsSecret` dual-control secret reading (`ReadSecrets`), and oracle-free Compare-and-Swap ordering. |
| **[Signed OCPP Messages](../SignedMessages/README.md)** | Cryptographic foundation: protected OCPP JWS/COSE headers, RFC 8785 JCS and RFC 8949 deterministic CBOR canonicalization, frame/time/nonce/`OCPPRequestHash` binding, signed data objects, and test vectors. |
| **[Roles and Rights of Connections: Signatures, Logins and Peers](../SecureConnections/ConnectionRolesAndRights.md)** | Side-by-side analysis of inbound login groups, outbound multi-homing peer roles, connection roles, and protocol gates across OCPP and OCPI. |
| **[Multi-Channel Communication (EVQI Transport) §6 & §11](../SecureConnections/Multi-Channel%20Communication.md)** | X.509 role certificates (`1.3.6.1.4.1.60483.42.1`), privileged channels, and multi-homed CSMS peer roles. |
| **[Modbus/TLS](../SecureModbus/ModbusTLS.md) & [Modbus over SSH](../SecureModbus/ModbusSSH.md)** | Hardware meter RBAC between Charging Stations / Local Controllers and energy meters using SunSpec certificate roles (`1.3.6.1.4.1.50316.802.1`: `ReadOnlySunSpec`, `GridServiceSunSpec`, `NetworkAdministratorSunSpec`, `SuperAdministratorSunSpec`) and SSH login groups. |

---

## 4. European Regulatory Compliance (EU CRA, NIS2, RED / EN 18031, EU MID)

Deriving enforceable RBAC permissions from end-to-end signed messages directly addresses core legal obligations for manufacturers (EU CRA, EU RED, EU MID) and charging infrastructure operators (EU NIS2):

| Regulation / Standard | Requirement | How EVQI End-to-End RBAC Satisfies It |
|---|---|---|
| **EU Cyber Resilience Act (CRA)**<br/>*Reg. (EU) 2024/2847, Annex I Part I* & **[EN 40000](../RegulationsAndStandards/EN40000.md)** | **Protection from unauthorized access** via appropriate access-control mechanisms; **secure by default**; **confidentiality & integrity** of data, commands, programs, and configuration; **attack-surface & incident-impact minimization**; **security monitoring**. | • Fine-grained `resource:operation` RBAC evaluated fail-closed before every handler.<br/>• Cryptographic binding of action, frame ID, source, destination, time, and `OCPPRequestHash` prevents replay, cross-station injection, and response spoofing.<br/>• Non-owner CSMS default (`U5`) contains the blast radius of a backend compromise: an attacker controlling the CSMS cannot alter trust roots or `signatures:edit` policies.<br/>• Anti-lockout rules (`WouldLockOut`) prevent denial-of-control.<br/>• `IsSecret` variables require dual-control / `systemadmin` and prevent CAS oracle probing. |
| **EU NIS2 Directive**<br/>*Dir. (EU) 2022/2555, Art. 21(2)(b), (d), (i), (j)* | **Supply-chain & intermediary security** `(d)`; **access-control policies & asset management** `(i)`; **multi-factor / strong cryptographic authentication** `(j)`; **incident handling & detection** `(b)`. | • **Zero-trust intermediary containment `(d)`:** Untrusted or compromised Local Controllers, site gateways, and roaming relays cannot forge commands *or* spoof station/CSMS responses.<br/>• **Separation of duties `(i)`:** Distinct cryptographic roles for CPO operations, field installers, helpdesk support, DSO/EMS grid operators, and security administrators.<br/>• **Multi-party quorums `(j)`:** M-of-N (`anyOf` + `count`) and dual-role (`allOf`) signatures enforce four-eyes authorization on critical infrastructure changes.<br/>• **Real-time SIEM telemetry `(b)`:** Every missing, invalid, expired, replayed, or unauthorized signature triggers typed `SecurityEventNotification` events and signed audit-log entries. |
| **EU Radio Equipment Directive (RED)**<br/>*Del. Reg. (EU) 2022/30* & **[EN 18031-1/-2/-3](../RegulationsAndStandards/EN18031.md)** | **`ACM`** (Access Control Mechanism), **`AUM`** (Authentication Mechanism), **`SUM`** (Secure Update Mechanism), **`CCK`/`SSM`** (Confidential Cryptographic Keys), **`LGM`** (Logging Mechanism). | • **`ACM` + `AUM`:** Unified role model across Web, SSH, and OCPP with asymmetric public-key verification (no shared signing secrets on the wire).<br/>• **`SUM`:** Firmware update triggers require `firmware:edit` (plus M-of-N release-manager quorums and `calibration:edit` where applicable), complementing firmware image signatures.<br/>• **`CCK`:** Role assignments never carry private keys (`InvalidKey` refusal); dedicated station signing keys separated from TLS transport keys.<br/>• **`LGM`:** Signed commands and role assignments are stored verbatim as non-repudiable evidence. |
| **EU Measuring Instruments Directive (MID)**<br/>*Dir. 2014/32/EU* & National Calibration Law (*MessEG/MessEV*) | Protection of legally relevant software, parameters, time sources, and measurement data against remote operator tampering. | • Station autonomously derives `IsMetrologicallyRelevant` from calibration certificates and configured meters; `UpdateFirmware` then mandates `calibration:edit` (`installer`), which `cpo` cannot hold or downgrade.<br/>• Metering configuration (`SampledDataCtrlr` → `meters:edit`) is read-only for `cpo`.<br/>• Subject-bound `meter` and `nts-authority` signatures protect measurement records and legal time synchronization end-to-end. |

---

## 5. License

© 2026 GraphDefined GmbH

This document is published under the
[Creative Commons Attribution Share Alike 4.0 International (CC-BY-SA 4.0)](https://creativecommons.org/licenses/by-sa/4.0/).
You are free to share, adapt, and build upon it, even for commercial purposes, as long as you give
appropriate credit and distribute your work and contributions under the same license.
