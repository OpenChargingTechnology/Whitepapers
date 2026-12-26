# Signed OCPP Messages

**Version 0.5**, 2026-12-26
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · companion specifications: [EVQI Role-Based Access Control](../RBAC/README.md), [OCPP Role-Based Access Control from Signed Requests and Responses](../RBAC/OCPPRoleBasedAccess.md), [RBAC for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md) · reference implementations: [OpenChargingCloud/WWCP_Core](https://github.com/OpenChargingCloud/WWCP_Core) (JWS/COSE signatures, protected header, signed data objects), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (the signed OCPP messages), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (station)

TLS authenticates a hop, not an author. A Local Controller, a load balancer, a protocol gateway
or a CSMS that relays a command for somebody else ends the TLS connection and can read and change
every message it passes on. Even where no intermediary is involved, TLS only says that a message
came over a connection the CSMS holds. It does not say who in the operator's organisation
authorized a firmware update. Nor can a station tell the everyday operation of a CSMS apart from a
change of its own security configuration.

For several years the WWCP_OCPP reference implementation has carried an answer to this, the
*OCPP End-to-End Security Extensions*:

- Every OCPP request and response may carry a `signatures` array.
- A *signature policy* decides which messages a node signs with which key, and how it verifies
  what it receives.
- *Signer roles* bind public keys to roles, so that a node can make the execution of a request —
  or the acceptance of a response — depend on who signed it.

This paper specifies the **cryptographic wire and verification layer** of signed OCPP messages
and signed data objects:

- Chapter 1 documents the starting point in `WWCP_OCPP` and how it relates to the signed messages
  of OCPP 2.1 (Part 4, chapter 7).
- Chapter 2 lists the audit findings on the original Format-0 implementation.
- Chapter 3 states the cryptographic requirements and non-goals.
- Chapter 4 specifies **what a signature covers**: the protected OCPP header, detached General JWS
  over RFC 8785 (JCS) canonical JSON, `COSE_Sign1` over RFC 8949 deterministic CBOR across
  JSON/CBOR hops, relayed requests, and `SignedDataObject`.
- Chapter 5 defines the handoff from verified signatures to **[Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md)**, where the policy table, unified node roles, bidirectional request/response RBAC, and role/key provisioning (formerly Chapters 5 and 6 of v0.2) are now consolidated.

[EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), chapter 7, sets the same
cryptographic direction for CBOR channels: COSE signatures with the OCPP context in the protected
header, messages signed by default, and effective permissions formed by intersecting transport and
end-to-end signer roles ([RBAC Overview](../RBAC/README.md)).

---

## Contents

0. [Summary](#0-summary)
1. [Starting point](#1-starting-point)
2. [Findings](#2-findings)
3. [Requirements and non-goals](#3-requirements-and-non-goals)
4. [What a signature covers](#4-what-a-signature-covers)
5. [Authorization, signer roles, and provisioning (moved to `RBAC/`)](#5-authorization-signer-roles-and-provisioning-moved-to-rbac)
6. [Implementation plan](#6-implementation-plan)
7. [Questions and decisions](#7-questions-and-decisions)
8. [References](#8-references)

---

## 0. Summary

**What existed at the start.** WWCP_OCPP signed and verified the payload of every OCPP 1.6 and 2.1
request and response, and of every OCPP 2.1 SEND message:

- The signature was ECDSA over secp256r1, secp384r1 or secp521r1.
- It was carried in a `signatures` array inside the payload.
- Signature policies of signing and verification rules selected keys and actions by the message's
  JSON-LD context, matched by prefix.
- A user role was an id with a set of public keys; one handler (`SetVariables` of the test station
  node) checked for `admin`.

**What was wrong (Chapter 2).**

1. **The action was protected; the frame was not.** Not covered: message ID, destination, source,
   signing time, expiry, nonce, response-to-request hash, and signer metadata.
2. **A valid signature only said "signed by the key it carries".** Trust only began with a role
   check.
3. **Stripping the signatures was enough** under the old `VerifyAll` fallback (`F1`–`F3`).
4. **Verification ran on re-serialized models rather than received bytes**, and violated strict
   OCPP 2.1 `additionalProperties: false` schemas.
5. **Management messages for roles and policies were incomplete.**

**What is specified and built.**

1. **A protected header in every signature, carrying the OCPP context** (Chapter 4): protocol
   version, message type, action, message ID, source, destination, signing time and expiry,
   optional nonce, key id and algorithm, and — for a response — `OCPPRequestHash` over the
   signatures of the request it answers.
   - The same field set serves two encodings:
     - the embedded `signatures` array, as a detached General JWS over the RFC 8785 (JCS)
       canonicalization of the received payload;
     - `COSE_Sign1` over deterministic CBOR in EVQI's CBOR messages,
       surviving JSON ↔ CBOR translation hops.
   - The OCPP 2.1 `<Action>-Signed` wrapper is not used; a standard peer is sent no signature (Q9).
2. **Role-based access control and provisioning** — consolidated in **[OCPP Role-Based Access Control from Signed Requests and Responses](../RBAC/OCPPRoleBasedAccess.md)** and **[RBAC for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)**:
   - Declarative policy table with M-of-N quorums, payload field conditions, and per-variable Device Model delegation;
   - Unified `WWCP_Node` role model (`resource:operation`) across Web UI, SSH console, and bidirectional OCPP requests *and* responses;
   - Out-of-band `systemadmin` root of trust, versioned `SignedDataObject` role assignments (`AddSignerRole` / `UpdateSignerRole` / `DeleteSignerRole` / `GetSignerRoles` / `SetSignaturePolicy` / `GetSignaturePolicy`), X.509 role certificates, and `MessageSignatureController` / `SignerRoleController[<role>]`.
3. **Verification semantics fixed first** (Chapter 6, Phase 1 & Phase 2), backed by cross-language test vectors ([test-vectors/](test-vectors/README.md)).

---

## 1. Starting point

### 1.1 Why sign OCPP messages

| No. | Use case |
|---|---|
| U1 | **Local Controller.** TLS ends at the Local Controller, which can read and alter everything. OCPP 2.1 recommends signing critical commands and replies for exactly this case (Part 4, §6). |
| U2 | **Separation of duties within an operator.** A firmware update, a new trust anchor or a change of the security profile is authorized by a security officer or a release manager. It is not authorized merely by whoever controls the CSMS application. |
| U3 | **Third parties through the CSMS.** A service company, an e-mobility provider (remote start, reservation) or a DSO and energy manager (charging limits) sends commands that the CSMS relays but cannot forge. |
| U4 | **Evidence.** Some messages matter later: tariffs, transaction events, meter values under calibration law. They stay verifiable after the fact, by a party that was not on the connection. |
| U5 | **Containment of a compromised CSMS.** A CSMS that is taken over can do what the operator does every day, but it cannot change trust anchors, firmware or the station's role table. |

### 1.2 Signed messages in OCPP 2.1

OCPP 2.1 Edition 2, Part 4, chapter 7, defines a signed variant of every OCPP-J message:

- **Format.** The action is replaced by `<Action>-Signed`, e.g. `BootNotification-Signed`.
- **Encoding.** The payload is replaced by a JWS in the Flattened JSON Serialization (RFC 7515)
  whose JWS payload is the original payload.
- **Protected header.** It SHALL contain `OCPPAction` and a field named `OCPPMessageTypedId`. It
  SHOULD contain `x5t#S256`, the SHA-256 hash of the DER encoding of the signing certificate.
- **Algorithms.** ES256, RS256 and RS384, the algorithms of the TLS connection.
- **Handling.** A receiver SHALL extract the encapsulated message and process it normally. It MAY
  use the signature. A charging station that supports signing and receives a signed request SHALL
  answer with a signed reply.
- **Keys.** The specification prescribes none. TLS keys MAY be used. How a certificate is found
  from its hash is out of scope.

What this leaves open:

- **What the second header field binds is ambiguous.** Its name says *message type*, and the text
  says it contains "the message ID (<MessageTypeId>)". Binding the message type (2 to 6) protects
  little, while binding the message ID would bind the frame. Two implementations can read this
  differently and fail to verify each other.
- **Not bound:** destination, source, time, and which request a response answers.
- **Verification is optional.** A receiver is never required to refuse anything.
- **No authorization model.** Nothing says who may sign what.
- **No raw keys.** Keys are identified only through certificates.
- **No implementation in WWCP_OCPP, and none planned.** There is no `-Signed` action, and
  there will be none (Q9, decided anew on 2026-11-13): a message whose action ends in `-Signed`
  is an action the node does not know, and is answered as one.

### 1.3 The End-to-End Security Extensions in WWCP_OCPP

The state described here is that of WWCP_Core 4920c0b9, WWCP_OCPP a06dc241, Styx 21d00134 and
ChargingStation 0ba7c990.

#### 1.3.1 Where the code lives

| Part | Code |
|---|---|
| Signing, verification, rules | [`SignaturePolicy`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs), [`SigningRule`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/SigningRule.cs), [`VerificationRule`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/VerificationRule.cs) in WWCP_Core. A second, older copy lives in `WWCP_OverlayNetworking`, which WWCP_OCPP does not reference. |
| Signature, key pair | [`Signature`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/Signature.cs), [`KeyPair`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/KeyPair.cs), [`SignInfo`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/SignInfo.cs) |
| User roles | [`UserRole`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/UserRole.cs). The role lookup is [`ANetworkingNode.GetValidUserRolesFor`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/NetworkingNode/ANetworkingNode.cs#L1181-L1202). |
| Pattern matching | [`JSONLDContext.Matches`](https://github.com/Vanaheimr/Styx/blob/21d00134/Styx/Entities/JSONLDContext.cs#L157-L171) in Styx |
| Messages | `WWCP_OCPPv2.1/Messages/Common/E2ESecurityExtensions` in WWCP_OCPP. The OCPP 1.6 copies are mostly commented out. |
| Signing and verifying in the adapters | every file under `WWCP_OCPPv2.1/OCPPAdapter/Outgoing` and `…/Incoming`, e.g. [outgoing `Reset`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1/OCPPAdapter/Outgoing/Firmware/Reset.cs#L156-L194) and [incoming `Reset`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1/OCPPAdapter/Incoming/Firmware/Reset.cs#L186-L200). The OCPP 1.6 adapters sign and verify in the same way. |
| The only role check | [`TestChargingStationNode`, `OnSetVariables`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1_ChargingStation/TestChargingStationNode.cs#L2394-L2420), and its copy in `TestBatterySwapStationNode` |

#### 1.3.2 Wire format

A signed `Reset` request in the standard OCPP-J frame looks like this:

```json
[2, "19223201", "Reset", {
    "type":        "Immediate",
    "signatures":  [{
        "keyId":       "BHx1…",
        "value":       "MEUCIQ…",
        "name":        "ahzf",
        "timestamp":   "2026-11-10T12:00:00.000Z"
    }]
}]
```

| Field | Content | Written |
|---|---|---|
| `keyId` | the signer's **public key** itself, as an EC point, base64 | always |
| `value` | the ECDSA signature, DER encoded, base64 | always |
| `algorithm` | `secp384r1` or `secp521r1` | only when not `secp256r1` |
| `encodingMethod` | the encoding of `keyId` and `value` | only when not base64 |
| `signingMethod` | the signing method | only when not `JSON` |
| `name`, `description`, `timestamp` | who signed, why, and when, as the signer states it | when set |
| `customData` | as in OCPP | when set |

*Source:* [`Signature.ToJSON`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/Signature.cs#L479-L515).

#### 1.3.3 Signing

[`SignaturePolicy.SignMessage`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L672-L813)
works in five steps:

1. **Serialize.** The message model is serialized together with its JSON-LD context (`ToJSON(true, …)`),
   e.g. `"@context": "https://open.charging.cloud/context/ocpp/v2.1/csms/ResetRequest"`
   ([`ResetRequest`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1/Messages/Firmware/ResetRequest.cs#L47)).
2. **Text.** That object is written as compact text by Newtonsoft.Json and encoded as UTF-8.
3. **Hash.** SHA-256 for secp256r1, and SHA-512 for secp384r1 and secp521r1.
4. **Sign.** ECDSA over the hash (BouncyCastle `NONEwithECDSA`), DER encoded.
5. **Send.** The signature is added to the message, and the message is sent as
   `ToJSON(false, …)`: without `@context`, with `signatures`.

The keys come from three sources, and every one of them signs, so a message may carry several
signatures:

- the call's own `SignInfos`;
- the message's `SignKeys` and `SignInfos`;
- **every** signing rule whose context matches the message's context.

#### 1.3.4 Verification

[`SignaturePolicy.VerifySendMessage`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L1248-L1341),
which `VerifyRequestMessage` and `VerifyResponseMessage` call, works as follows:

1. **Parse.** The adapter parses the payload into the message model that the frame's action
   selects.
2. **Rebuild.** It serializes the model again with `@context` and removes `signatures`.
3. **Pick a rule.** The verification rule of highest priority whose context matches is chosen.
   Without one, the default action applies.
4. **No signatures.** When the message carries no signature, the policy's *default* action alone
   decides, not the matching rule: `AcceptUnverified` accepts, anything else refuses.
5. **Apply the action:**
   - `AcceptUnverified`: every signature is marked `Unverified`, and the message is accepted.
   - `Drop` and `Reject`: the signatures are marked `DropMessage` and `RejectMessage`, and the
     method returns `true`, so the message is accepted.
   - `VerifyAny` and `VerifyAll`: each signature is checked against the public key in its own
     `keyId`, on the curve its `algorithm` names (secp256r1 when none is named).
6. **Refusal.** When the result is `false`, the adapter does not call the handler. Since
   WWCP_OCPP 9cecf85a it answers with a CALLERROR `SecurityError` whose description gives the
   reason, and signs nothing; whoever sent the request gets the result `SecurityError`. Before,
   it answered with the action's own response, with status `Rejected`, and no CALLERROR was sent.
   - A refused response is handed to the code that sent the request, also with the result
     `SignatureError`.
   - Since WWCP_OCPP 1431cde5, a 2.1 node answers a response it cannot read with a
     CALLRESULTERROR `FormationViolation` (Part 4 §4.2.3). A signature that does not hold draws
     none.

#### 1.3.5 Signature policies and the rule engine

A
[`SignaturePolicy`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L41-L240)
has:

- an id, a priority, `notBefore` and `notAfter`;
- a set of signing rules and a set of verification rules;
- a default signing action (`ForwardUnsigned`) with an optional key;
- a default verification action (`AcceptUnverified`) with an optional key.

| Rule | Fields | Actions |
|---|---|---|
| `SigningRule` | context pattern, priority, action, key pair, generators for signer name, description and timestamp | `ForwardUnsigned`, `Drop`, `Reject`, `Sign` |
| `VerificationRule` | context pattern, priority, action, key pair | `AcceptUnverified`, `Drop`, `Reject`, `VerifyAny`, `VerifyAll` |

**This is the "mapper" of the second open question.** It maps messages to keys and actions by
their JSON-LD context:

- **Matching.** A pattern matches exactly, or as a prefix when it ends in `...`. Matching is
  case-sensitive. For example, `https://open.charging.cloud/context/ocpp/v2.1/csms/...` matches
  every OCPP 2.1 message the CSMS sends.
- **Context names.** The contexts follow the scheme `…/ocpp/<version>/<sender>/<Message>`. The
  sender is `cs` for the charging station and `csms` for the CSMS in 2.1, and `cp` and `cs`
  (central system) in 1.6.
  - 25 extension messages have no version in their context, e.g.
    `…/ocpp/csms/addUserRoleRequest`.
  - `UpdateSignaturePolicyRequest` and `DeleteSignaturePolicyRequest` are filed under `cs/`,
    although the CSMS sends them.
- **Which policy applies.** Each adapter applies the first of its policies
  ([`SignaturePolicies.First()`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1/OCPPAdapter/OCPPAdapter.cs#L153-L154)).
- **Forwarding nodes.** A forwarding node holds a `ForwardingSignaturePolicy`
  ([`OCPPWebSocketAdapterFORWARD`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1/OCPPAdapter/Forwarding/OCPPWebSocketAdapterFORWARD.cs#L329-L345)),
  but the forwarding code never signs or verifies with it.

#### 1.3.6 User roles

- **The role.** A [`UserRole`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/UserRole.cs)
  is an id, a description and a set of key pairs.
- **Where roles live.** A node keeps them in a public, in-memory list, `ANetworkingNode.UserRoles`.
- **The lookup.** `GetValidUserRolesFor(message)` returns every role that has a key whose public
  key bytes equal the `keyId` of a signature with status `ValidSignature`.
- **Predefined ids.** `vendor`, `admin` and `user`
  ([`ChargingStationSettings.UserRoles`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1_ChargingStation/AChargingStationNode.cs#L57-L73)).
- **The only check.** It is the one in `OnSetVariables` of the test station node:
  - once any role is configured, a `SetVariables` request without a valid signature of an
    `admin` key gets `Rejected` for each of its entries, with "Access denied!";
  - without roles, every request passes, so a standard CSMS keeps working.
- **Unused access rights.** `ComponentAccessRights` maps a device model component to
  `ReadOnly`, `ReadWrite` or `AppendOnly`. It exists in the 2.1 messages, but its field in
  `UserRole` is commented out and nothing reads it.

#### 1.3.7 Management messages

| Message (CSMS → station) | Payload as implemented | Station (test node) |
|---|---|---|
| `AddSignaturePolicy` | `signaturePolicy`: id, priority, `notBefore`, `notAfter`, but **no rules, keys or default actions** (`SignaturePolicy.ToJSON`) | `Accepted`, nothing stored |
| `UpdateSignaturePolicy` | only `signatures` and `customData` | `Accepted`, nothing stored |
| `DeleteSignaturePolicy` | `signaturePolicyId` | `Accepted`, nothing stored |
| `AddUserRole` | the role under the key **`signaturePolicy`**, serialized by `UserRole.ToJSON`, which writes **neither `id` nor keys**. [`UserRole.TryParse` requires `id`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/UserRole.cs#L397), so the receiver's parser refuses what the sender's serializer writes | `Accepted`, nothing stored |
| `UpdateUserRole`, `DeleteUserRole` | only `signatures` and `customData`: no role, no id | `Accepted`, nothing stored |
| `SecureDataTransfer` | AES-CTR encrypted data with key id, nonce and counter | decrypts and answers (section 2.6) |

*Since WWCP_Core d082f10a and WWCP_OCPP bc018f17 (2026-11-13)* two rows of this table read
differently, in JSON and in the CBOR form of the messages alike:

- **`AddUserRole`** carries the role under the key `userRole`: its `id`, its `description` and
  its `keyPairs`. The receiver's parser reads what the sender's serializer writes.
- **`AddSignaturePolicy`** carries the `signingRules` and the `verificationRules` of the
  policy. A rule says the message it is for (`context`), its priority, its action and its key
  pair. Since WWCP_Core 9c9f32c5 and WWCP_OCPP 9c153121 the policy also says what it does
  with a message no rule is for: its default signing and verification action, where they
  are not `ForwardUnsigned` and `AcceptUnverified`, and the key pair of each. A policy
  that is to sign or to verify by default and names no key is refused.
- **A key pair on the wire is its public key**, with its algorithm, serialization and encoding
  where they are not the defaults. No serializer of a rule, a role or a policy writes a private
  key, so none is in what a node says about its own policy either.
  - The parser still takes a private key that somebody sends. Section 6.2 has such an object
    refused; that belongs to the messages of section 6.4, which are not built.
  - Until then no key pair was read at all: the parser asked for the private key and handed
    public and private key to the constructor the wrong way round.
- `UpdateSignaturePolicy`, `UpdateUserRole` and `DeleteUserRole` carry what they carried, and
  the station still answers `Accepted` and stores nothing. What section 2.4 says about a
  working `AddUserRole` therefore holds as it stands: the message is under no role check.

*Station handlers:*
[`TestChargingStationNode`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1_ChargingStation/TestChargingStationNode.cs#L1545-L1620).

#### 1.3.8 The station program

The station ([ChargingStation](https://github.com/OpenChargingCloud/ChargingStation/blob/0ba7c990/ChargingStation/ChargingStation.Configuration.cs#L1898-L1922))
builds its OCPP 2.1 side on `TestChargingStationNode`:

- It passes `SignaturePolicy: null`, so the defaults apply: sign nothing, accept unverified.
- It configures no roles, so the `SetVariables` gate stays open.
- A signature it receives is checked against its own `keyId` and otherwise ignored.

The station therefore behaves like a standard OCPP station. The extensions are dormant.

#### 1.3.9 Tests

Tests exist for both directions (`CS_SignedMessages_Tests`, `CS_WithSignaturePolicy_Tests`,
`CSMS_SignedMessages_Tests`, `CSMS_WithSignaturePolicy_Tests`), for signed charging tariffs, for
the overlay network with a Local Controller, and for the `admin` gate (`SetVariablesUserRoleTests`).
All keys are fresh secp256r1 keys. What the tests leave out:

- **Only one status is ever asserted:** `ValidSignature`.
- **No negative tests.** No test strips signatures, tampers with a payload, replays a message,
  moves a signature to another action, or expects `InvalidSignature` or `UnknownSigner`.
- **Stripping only shows indirectly.** An unsigned `SetVariables` against a `VerifyAll` rule gets
  through verification with `ResultCode.OK`. Only the role gate then turns it into `Rejected`
  ([`SetVariablesUserRoleTests`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/a06dc241/WWCP_OCPPv2.1_Tests/CSMS/SetVariablesUserRoleTests.cs#L137-L143)).
- **Empty or disabled tests:**
  - `CSMS_WithSignaturePolicy_Tests.AddSignaturePolicy_Test` sends nothing.
  - The signature assertions on `BinaryDataTransfer` are commented out.
  - No test sample of a role or policy message carries a role or a policy.
- **Wrong keys in tests:**
  - Three tests sign the station's responses with the CSMS's key.
  - The overlay network test signs the station's messages with the Local Controller's key.

---

## 2. Findings

Found by reading the code at the commits named in section 1.3; none of them is reproduced by a test yet.

| No. | Severity | Finding | Where |
|---|---|---|---|
| F1 | high | A message whose signatures were stripped passes a `VerifyAll` rule: with no signature, the default action decides, not the rule. | [`SignaturePolicy.cs` L1257–1266](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L1257-L1266) |
| F2 | high | "Valid" means "valid for the key in `keyId`", which the sender chooses. `VerificationRule.KeyPair` and `DefaultVerificationKeyPair` are never used, so any self-made key yields `ValidSignature`. Trust exists only where a handler asks for a role. | [L1308](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L1308) |
| F3 | high | The verification actions `Drop` and `Reject` set a status and return `true`; nothing reads that status, so the message is processed. | [L1287–1295](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L1287-L1295) |
| F4 | high | Not covered by a signature: message ID, destination, source (overlay network path), time, nonce. Requests can be replayed later and to other stations that trust the same key; a signed response can answer another request of the same action. | section 2.1 |
| F5 | high | Roles cannot be provisioned: `AddUserRole` does not round-trip, `UpdateUserRole`/`DeleteUserRole` carry nothing, a policy loses its rules on the wire, and the station stores none of it. Since WWCP_Core d082f10a and WWCP_OCPP bc018f17 `AddUserRole` does round-trip and a policy keeps its rules, with public keys alone; the rest stands. | section 1.3.7 |
| F6 | medium | Signer name, description, timestamp, algorithm and encoding are outside the signature. The timestamp can be changed freely; `algorithm` chooses the curve the verifier uses. | [L772–795](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L772-L795) |
| F7 | medium | What is verified is the re-serialization of the parsed model, not the bytes received. Fields the parser does not know are not covered; another implementation cannot reproduce the bytes; a change of a serializer in the library (a new optional field with a default, another number or date format) invalidates old signatures. | section 2.5 |
| F8 | medium | The embedded `signatures` field violates every OCPP 2.1 JSON schema (`additionalProperties: false` in all 181), so a strictly validating standard peer refuses signed messages. | section 2.5 |
| F9 | medium | Signing rule actions are ignored: every matching rule that has a key signs, whatever its action. `ForwardUnsigned`, `Drop` and `Reject` have no effect, the default signing action and its key are never used, and `GetSigningRules` matches exactly where `HasSigningRules` matches prefixes. | [`SignInfo.ToSignInfo`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/Complex/SignInfo.cs#L95-L116), [L595–640](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L595-L640) |
| F10 | medium | Authorization is hand-written per handler, and only one handler has it. A role is matched by comparing raw EC point bytes, so the same key in compressed and uncompressed form are two keys. Roles live only in memory. | section 2.3 |
| F11 | medium | `SecureDataTransfer` encrypts with AES-CTR, and the node's nonce and counter are the constant 1 for every message; one key therefore yields the same key stream for every message. The ciphertext is not authenticated unless the message is also signed. | [`GetEncryptionNonce`/`GetEncryptionCounter`](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/NetworkingNode/ANetworkingNode.cs#L1160-L1170) |
| F12 | low | The policy's `notBefore`, `notAfter` and `priority` are never consulted, and only the first policy is applied. | section 1.3.5 |
| F13 | low | P-384 is hashed with SHA-512 (JOSE `ES384` uses SHA-384), and signatures are DER where JOSE and COSE use the raw `r‖s` form: the signatures cannot be re-expressed as JWS or COSE without re-signing. | [L774–778](https://github.com/OpenChargingCloud/WWCP_Core/blob/4920c0b9/WWCP_CoreData/DataStructures/SignaturePolicy.cs#L774-L778) |
| F14 | low | Forwarding nodes neither verify nor countersign. A countersignature cannot be expressed: a signature added to a message that already carries one covers the earlier signatures, but the verifier removes all of them before checking. | section 1.3.5 |
| F15 | low | JSON-LD contexts of the extension messages carry no version and partly name the wrong sender (section 1.3.5). Because the context is part of what is signed, renaming one later breaks every signature made under the old name. | section 1.3.5 |
| F16 | low | No negative tests (section 1.3.9). | section 1.3.9 |
| F17 | medium | Binary messages cannot carry a verifiable signature: the binary parser of `BinaryDataTransferResponse` drops the signatures it receives, the response is verified with its own signatures inside the signed bytes, and the binary TLV format writes a signature count but no signatures. The overlay network test's signature assertions for `BinaryDataTransfer` are commented out for this reason. | `WWCP_OCPPv2.1/Messages/Common/BinaryStreamsExtensions/Messages/BinaryDataTransferResponse.cs`, incoming `BinaryDataTransfer` adapter |

### 2.1 What a signature covers today (open question 1)

The fear was that only the parameters of a message are signed, not the OCPP-J array with its
action. The answer has two parts.

**The action is bound.** The signed text is the payload plus `@context`, and the context names
the message: `…/v2.1/csms/ResetRequest`. The context does not travel on the wire. The receiver
derives it from the class it parsed the payload into, and the frame's action chose that class.

- **Another action.** Moving the payload of a signed `Reset` request into a `ChangeAvailability`
  frame makes the receiver compute `…/v2.1/csms/ChangeAvailabilityRequest`, and the signature no
  longer verifies.
- **Another direction or version.** The same holds for request versus response and, for the core
  messages, for OCPP 1.6 versus 2.1.
- **Message type.** The message type is bound indirectly: a CALL carries a `…Request` context, and
  a CALLRESULT a `…Response` context.

**The frame is not bound.** Everything else in the frame, and everything about the circumstances
of the message, is outside the signature:

| Not covered | Attack it allows |
|---|---|
| message ID | Replay of a signed request under a new ID; a signed CALLRESULT can be attached to another CALL of the same action, e.g. an old `Accepted`. |
| destination (overlay network: `destination` or source route) | A request signed for station A is executed by station B when both trust the key. This is the normal case for an operator-wide `admin` key. |
| source / network path | A message can be presented as coming from another node. |
| time, expiry | A `Reset`, `UnlockConnector` or `RequestStartTransaction` signed once stays valid forever. The `timestamp` in the signature is outside the signature, so it is no defence. |
| nonce | Two identical requests cannot be told apart. |
| the request a response answers | A response cannot prove that it answers *this* request. |
| unknown payload fields | Not part of the verified text (F7). |
| signer metadata | Name, description, timestamp, algorithm (F6). |

**OCPP 2.1 §7 has the same gap.** It binds `OCPPAction` and possibly the message ID (section
1.2), but nothing else.

TLS does mitigate all this on a direct connection: an attacker on the path cannot inject anything.
But the point of message signatures is the case where the path is *not* trusted (U1, U3). There, a
Local Controller that has seen one signed `UpdateFirmware` or `Reset` can send it again whenever
it likes, to every station behind it.

### 2.2 Verification and trust

Three separate questions are mixed up in today's code:

1. **Is the signature mathematically valid?** It is checked against the key the message brings
   along (F2).
2. **Is the key trusted?** Nowhere, except implicitly through question 3.
3. **May the holder of this key do this?** In one handler only, by role (F10).

**Combined with F1, the protection disappears.**

- A `VerifyAll` rule refuses a message signed by a stranger's key only when the signature is
  broken. A stranger's valid signature passes.
- A stranger can also simply leave the signatures out, and the message passes as well.
- Only a role check stops either of them. Every action without one, which is every action except
  `SetVariables` in the test node, runs for anybody who can deliver the message.

### 2.3 What the rule engine can and cannot express (open question 2)

**What it can do:**

- One rule per message type, for a direction and protocol version, or for a whole family by
  prefix: everything the CSMS sends in 2.1, every extension message.
- Priorities between overlapping verification rules.
- Several signatures on one outgoing message, from several matching signing rules.
- Generated signer name, description and timestamp per rule.

**What it cannot do:**

| Missing | Why it matters |
|---|---|
| Naming **who** must have signed (role, key, quorum) | A rule can demand "signed", but not "signed by the security officer" or "signed by two of the release managers". The role is checked elsewhere, by hand. |
| Conditions on the content | `Reset` `OnIdle` versus `Immediate`, `SetVariables` on `SecurityCtrlr` versus `DisplayMessageCtrlr`, `ChangeAvailability` of one EVSE versus the whole station, `SetChargingProfile` by purpose (`ChargingStationExternalConstraints` for an energy manager). |
| Device model granularity | `ComponentAccessRights` exists but is not wired; a rule cannot say "this role may write `DNSClientController` but not `SecurityCtrlr`". |
| Mixed requests | A `SetVariables` with entries of different sensitivity is one request; there is no per-entry decision. |
| An explicit default for the unknown | A new action or a vendor extension falls to the default, which today is `AcceptUnverified`. |
| A way to transport and inspect a policy | The policy cannot be read or written over OCPP (F5) and is not part of the device model. |
| Validity and selection | `notBefore`, `notAfter`, `priority` of a policy are inert; only the first policy counts (F12). |

**Context patterns are the wrong key.**

- **Not stable.** A context URL is a library-internal name. It is case-sensitive and partly
  inconsistent (F15).
- **Different per encoding.** A COSE or JWS message has no such context.
- **Policies belong to people.** A policy written by an operator should name the OCPP action as
  it appears in the frame (`Reset`, `SetVariables`), its direction and its version.

### 2.4 Provisioning (open question 3)

Today roles can only be set in code, by adding to `ANetworkingNode.UserRoles`.

- **No transport.** The management messages exist but cannot carry a role (F5). `AddUserRole`
  can since WWCP_OCPP bc018f17 (section 1.3.7); nothing takes it in.
- **No persistence.** The station stores nothing.
- **No device model view.** No component shows the roles.
- **No root of trust.** Nothing says who may change the roles at all.

As written, a working `AddUserRole` would let anyone who can send it to the station make
themselves `admin`: it is not itself subject to a role check. Chapter 6 proposes the missing
pieces.

### 2.5 Interoperability

**Only WWCP_OCPP can verify.** The signed text is defined by the library's own serializers:

- their property order and their date format (`yyyy-MM-ddTHH:mm:ss.fffZ`);
- their number formatting;
- the JSON-LD context names, which are not published anywhere.

An implementation in another language cannot reproduce it without reimplementing every
`ToJSON` method, and it then has to follow every change made to them.

**The embedded field breaks the schemas.** All 181 OCPP 2.1 schemas forbid additional properties
at the top level, so a strictly validating peer answers a signed message with `FormatViolation`.
Only `customData` allows extra properties, and it requires a `vendorId`.

### 2.6 Side finding: `SecureDataTransfer`

`SecureDataTransfer` is outside the scope of this paper, but F11 should be fixed before anybody
relies on it. Following EVQI (its section 7.2), message-level encryption without authentication
should not be used. An AEAD (AES-GCM or ChaCha20-Poly1305) with a fresh nonce per message, or
COSE_Encrypt with ECDH-ES, replaces it.

**Decided (Q20):** AES-CTR stays as it is, and AES-GCM is added as a second method.

- Phase 1 already gave every message a nonce of its own.
- The binary request and response carry `Parameter` (UInt16), `KeyId` (UInt16), `Nonce` (UInt64),
  `Counter` (UInt64) and `Ciphertext`, written big-endian. `Parameter` has always been 0 so far.
  It now selects the method:

| `Parameter` | Method | IV | `Ciphertext` |
|---|---|---|---|
| 0 | AES-CTR, as before | the 8 bytes of `Nonce` and the 8 bytes of `Counter`, each in the machine's byte order (little-endian on every platform the library runs on); kept for compatibility | the ciphertext |
| 1 | AES-GCM | 96 bits: the 8 bytes of `Nonce` and the last 4 bytes of `Counter`, as they are on the wire (big-endian) | the ciphertext followed by the 16-byte tag |

AES-GCM in detail:

- **Key.** The key of `KeyId`, as for AES-CTR. Its length (16, 24 or 32 bytes) gives AES-128,
  AES-192 or AES-256.
- **Additional authenticated data.** The first 20 bytes on the wire (`Parameter`, `KeyId`,
  `Nonce`, `Counter`), so that changing any of them breaks the tag.
- **Nonce.** It must never repeat under one key. The sender draws a random `Nonce` per message
  and counts `Counter` up.
- **The response** uses the method of its request.
- **Refusals.**
  - A receiver that does not know the `Parameter` answers `Rejected`.
  - A tag that does not verify is refused, and no plaintext is handed on.
- **Signatures.** AES-CTR stays without authentication, unless the message is signed as well.

---

## 3. Requirements and non-goals

### 3.1 Requirements

| ID | Requirement |
|---|---|
| R1 | A signature binds the payload **and** its OCPP context: protocol version, message type, action, message ID, source, destination, signing time and validity; a response binds the request it answers. |
| R2 | A message without the signatures its policy requires is refused, as is a message with an invalid signature or an unknown signer. Refusal is an explicit, logged result, never a silent pass. |
| R3 | A key is trusted only through a role assignment or a certificate chain the station holds; a key that the message brings along is never trusted by itself. |
| R4 | Authorization is data: a policy table maps actions (and device model components and variables) to required signer roles, with a quorum, evaluated before any handler runs. |
| R5 | One role model for every way into a node: web interface, SSH console, OCPP. |
| R6 | Roles and keys can be provisioned remotely and locally, are stored persistently, and can be read back. Changes to them are themselves signed by a role entitled to make them and are protected against replay and rollback. |
| R7 | A station cannot be locked out by its own role table: removing the last owner key is refused, and a local recovery path exists. |
| R8 | Interoperable encodings: the embedded JWS for JSON, COSE for EVQI CBOR channels; one semantic header for both. A standard peer, which knows neither, is sent no signature (Q9). |
| R9 | Signatures are verifiable after the fact by third parties (U4): the signed object can be stored as received. |
| R10 | Backward compatibility: a station without configured roles behaves like a standard station; old-format signatures can be accepted during a migration window, by explicit configuration. |
| R11 | Countersignatures by intermediaries (Local Controller, a CSMS forwarding to third parties) without invalidating the original signature. |

### 3.2 Non-goals

- Message-level encryption (see EVQI 7.2; section 2.6 only flags the existing extension).
- Firmware image signatures: the firmware signing PKI of OCPP stays the authenticity anchor of the
  image; this paper governs who may *trigger* an update.
- Replacing TLS: signatures are on top of an authenticated connection, not instead of it.
- Signed data structures inside messages (charging tariffs, signed meter values) — they keep their
  own signatures; section 4.4 only aligns their format.

---

## 4. What a signature covers

### 4.1 The protected header

Every signature carries a protected header. Its fields are signed together with the payload:

| Field | Content | CALL | CALLRESULT / CALLRESULTERROR | SEND |
|---|---|---|---|---|
| `alg` | `ES256`, `ES384`, `ES512`, `EdDSA`, `ESB256` (brainpool, where metrology demands it), later ML-DSA (EVQI 7.2) | M | M | M |
| `kid` | key id: the RFC 7638 JWK thumbprint (SHA-256, base64url) of the public key, or the RFC 9679 COSE key thumbprint for COSE | M¹ | M¹ | M¹ |
| `x5t#S256` | SHA-256 of the DER signing certificate, when the key is certified (OCPP 2.1 §7.4) | O¹ | O¹ | O¹ |
| `OCPPVersion` | the version of the action³: `ocpp1.6`, `ocpp2.0.1`, `ocpp2.1` | M | M | M |
| `OCPPMessageTypeId` | 2, 3, 5 or 6 | M | M | M |
| `OCPPAction` | the action (for a response: the action of the request), as in OCPP 2.1 §7 | M | M | M |
| `OCPPMessageId` | the message ID of the frame (a response: that of the request) | M | M | M |
| `OCPPSource` | the identity of the signer's node (station identity, `CSMS`, a Local Controller's id) | M | M | M |
| `OCPPDestination` | the identity of the node that shall execute or receive it; for a multicast/broadcast the group name | M | M | M |
| `iat` | signing time, NumericDate (RFC 7519 §5.3 permits replicating claims as header parameters) | M | M | M |
| `exp` | end of validity; default `iat` + `MessageSignatureController.MaxSignatureAge` | O | O | O |
| `OCPPNonce` | a nonce chosen by the signer, unique per `kid` within the validity window | O² | – | O |
| `OCPPRequestHash` | SHA-256 (base64url) over the concatenated signature values of the request, when the request was signed | – | M | – |
| `OCPPSignerName`, `OCPPSignerDescription` | today's `name` and `description`, now protected | O | O | O |
| `crit` | the `OCPP…` fields the verifier must understand (RFC 7515 §4.1.11) | M | M | M |

¹ At least one of `kid` and `x5t#S256`.
² Mandatory when the signer is not the sender of the frame (section 4.3).
³ The resolved name counts, not the text in the frame and not the subprotocol of the connection
([OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), section 2.6). `BootNotification` on an `ocpp2.0.1`
connection and `BootNotification.v2.0.1` on any other are both `OCPPAction` = `BootNotification` and
`OCPPVersion` = `ocpp2.0.1`, so a signature survives a hop with another default version. An action of
another namespace keeps it, and has the version alone: `vendorXYZ.BootNotification` and `2.0.1`. A signed
request MUST have a version, from its name or from the subprotocol.

**Verification rules** (in addition to the signature itself):

- **Header against frame.** `OCPPVersion`, `OCPPMessageTypeId`, `OCPPAction` and
  `OCPPMessageId` equal the frame, its action resolved as in note 3.
- **Destination.** For a request or SEND, `OCPPDestination` is the verifying node itself, or a
  group it belongs to. A response is not checked for it. A node is known to its peers under
  aliases (`CSMS`, `CentralSystem`), and the response binding below ties a response to its
  requester more tightly than a name does.
- **Time.** `iat` lies no further in the future than `MaxClockSkew`, and `exp` (or the default)
  has not passed.
- **Freshness.** The pair (`kid`, `OCPPNonce`), or the pair (`kid`, `OCPPMessageId`) when there is
  no nonce, has not been seen within the validity window. The station keeps a replay cache for
  the window, which is minutes, so it stays small.
- **Response binding.** For a response, `OCPPRequestHash` matches the request that was sent under
  that message ID.

Trustworthy time is a precondition, see
[Secure Time Synchronization](../SecureTimeSync/README.md). A station whose clock is not
synchronized accepts only messages whose `OCPPNonce` it has asked for, or none (Q8).

### 4.2 Two encodings, one header

The OCPP 2.1 `<Action>-Signed` wrapper of section 1.2 is not an encoding of this document. It
was the first of three until 2026-11-13 (Q9). Section 1.2 says what it leaves open. Towards a
standard peer a node signs nothing.

1. **Embedded `signatures`** (WWCP peers, JSON; also signed data objects, section 4.4).
   - The `signatures` array becomes the `signatures` member of a *General JWS JSON Serialization*
     (RFC 7515 §7.2.1) with a **detached payload** (RFC 7515 Appendix F).
   - Each element is `{ "protected": …, "header": …, "signature": … }`.
   - The detached payload is the RFC 8785 (JCS) canonicalization of the payload **as received**,
     without `signatures`.
   - Unknown fields are covered, and any implementation can reproduce the bytes.
   - Towards a peer that validates the 2.1 schemas, the array would have to travel inside
     `customData` (`"vendorId": "org.openchargingcloud.signatures"`), which the schemas allow.
     This is not built, and such a peer is sent no signature (Q9).
2. **COSE** (messages in CBOR, and those in JSON where the signer chooses it).
   - A `COSE_Sign1` (RFC 9052, tag 18) with a **detached payload**. `alg` is the COSE
     algorithm under label 1, `kid` under label 4 and `crit` under label 2; every other field
     of section 4.1 keeps its name, as a text label in the protected header (EVQI 7.2).
   - `kid` is the RFC 9679 COSE Key Thumbprint (SHA-256) of the signer's public key.
   - The signer's public key may travel with the signature: as a `COSE_Key` in the
     unprotected header, under the text label `OCPPSignerKey`. It is what `jwk` is to the JWS;
     COSE has no header parameter of its own for a bare public key, and `x5chain` carries
     certificates (Q22).
   - The detached payload is the CBOR of the message without `signatures`, in the
     deterministic encoding of RFC 8949 §4.2.1 - of the message as it is read from its JSON
     form. A point in time is whole milliseconds there, so a signer whose CBOR could carry
     more signs what the JSON form says, and every receiver builds the same bytes (Q24).
   - The signature is an element of `signatures` like the others: in a CBOR message the
     `COSE_Sign1` itself, in a JSON message `{ "cose": "<base64url of its bytes>" }`. It signs
     the same bytes wherever the message is read, so it crosses a node that translates
     between a CBOR and a JSON connection and is verified behind either. A node that does
     not know the message carries the signature along and cannot verify it (Q23).
   - Written are `ES256`, `ES384` and `ES512` (-7, -35, -36), as for the JWS; the
     fully-specified `ESP256`, `ESP384` and `ESP512` of RFC 9864 (-9, -51, -52) are read as
     well (Q26).
   - Several signers are several `COSE_Sign1` next to each other. `COSE_Sign` with several
     signers in one structure, and countersignatures (RFC 9338) of a forwarding node, are
     not built.

**Which one: COSE is recommended** (Q28), also for a message that is sent as JSON. Both can be computed
for JSON, as both sign a canonical form: JCS for the JWS, deterministic CBOR for COSE. But the CBOR
says more:

- A quantity carries its unit, and the signature covers it. In JSON the unit is often only in the
  text of the specification.
- Decimals are exact. JCS writes a number as a binary floating-point number would have it.
- A point in time has one form. JCS signs its text, so a node that reads a time and writes it again
  (`…:00Z`, `…:00.000Z`) breaks the signature.
- The signature holds on every hop, whichever encoding that hop has.

The JWS stays for signers and verifiers that have JSON and nothing else. Both can be in one message,
and each role signs with its own key in either form
([OCPP Role-Based Access Control](../RBAC/OCPPRoleBasedAccess.md)). What a node writes where nothing is
said is a different question (Q25).

The verifier builds the same decision input from both: header fields, key, payload and
validity. Policy and roles (chapter 5) see no difference.

The current format (`keyId`, `value`, …) becomes *format 0*:

- It is accepted only while `MessageSignatureController.AcceptFormat0` is `true`.
- It counts at most as `Unverified` for the policy, because it does not bind the frame.
- It is never produced again.

### 4.3 Signer and sender are not always the same

In U3 a third party signs a request that the CSMS sends. The CSMS assigns the OCPP message ID, so
the signer cannot know it in advance. Two ways solve this:

- **The signer chooses the ID.** The signer chooses `OCPPMessageId`, and the CSMS sends the frame
  under exactly this ID. Message IDs only need to be unique per station identity (Part 4 §4.1.4),
  and a UUID chosen by the signer is unique enough.
- **A nonce instead of the ID.** The signer leaves the ID open (`OCPPMessageId: "*"`) and sets
  `OCPPNonce`. The verifier then checks freshness by the nonce.

The first way is simpler and keeps response binding intact. The second is needed where a relay
cannot choose IDs freely (Q3).

### 4.4 Signed data objects

Charging tariffs, role assignments (chapter 6) and other data that is stored and verified later
use the embedded form (section 4.2, encoding 2) on the object itself:

- The OCPP fields of the header are replaced by `typ` (the object type, e.g. `ocpp-user-role`),
  `iat` and `exp`.
- Version and object id are in the payload.

This keeps one signature format in the library, and it allows a countersignature by the CSMS or a
Local Controller without touching the original.

**Until phase 4: key pin sets.** Signed data objects are verified only from phase 4 on. Until
then, the key pin sets of
[Key Pins and TLS 1.3 Raw Public Keys](../SecureConnections/RawPublicKeys.md) (section 5.7, work
package K4) are protected by a message signature, as on the SSH path (a signed `SetVariables`):

- The station's verification rule for pin sets opts out of the `iat`/`exp` check, so that a
  station without synchronized time can take them.
- The opt-in belongs to that one rule, not to the policy. Every other check stays, and so does
  `OutOfTime` for every other message. Q8 is unaffected.
- Through a Local Controller, the signer uses `NonceInsteadOfMessageId`.
- The pin set's version replaces freshness. The station accepts only a greater version, and it
  compares and stores the version atomically. The replay cache gives no protection without a
  time window.
- Once phase 4 verifies signed data objects, pin sets become one.

---

## 5. Authorization, signer roles, and provisioning (moved to `RBAC/`)

Cryptographic verification (Chapter 4) proves **mathematical integrity, frame binding, freshness,
and request-response correlation (`OCPPRequestHash`)**, producing a set of verified signature records
(`VerificationStatus.ValidSignature`) identified by canonical key thumbprint (`kid`) or certificate
hash (`x5t#S256`), together with the verified frame claims (`OCPPAction`, `OCPPMessageTypeId`,
`OCPPSource`, `OCPPDestination`, `iat`).

How a Charging Station, Local Controller, or CSMS derives **roles** and **Role-Based Access Control
(RBAC) permissions** from those verified signatures — and how keys, role assignments, and signature
policies are provisioned — has been consolidated into the dedicated [`RBAC/`](../RBAC/README.md)
specification suite (replacing Chapters 5 and 6 of v0.2 of this document):

- **[Role-Based Access Control (RBAC) in EV Charging Infrastructure (`RBAC/README.md`)](../RBAC/README.md)** — Unified `resource:operation` permission vocabulary across Web UI, SSH CLI, transport connections, and signed protocol messages; the four-layer intersection formula (`Transport / Peer / Connection Cap ∩ Signer Role`); and regulatory mapping to **EU CRA (EN 40000)**, **EU NIS2**, **EU RED (EN 18031)**, and **EU MID**.
- **[Role-Based Access Control from Signed OCPP Requests and Responses (`RBAC/OCPPRoleBasedAccess.md`)](../RBAC/OCPPRoleBasedAccess.md)**:
  - *Section 2 & 3:* Mapping verified `kid` / X.509 role certificates (`1.3.6.1.4.1.60483.42.1`) to roles (including subject-bound `station` and `meter` roles) and evaluating the declarative policy table (`MessagePolicyEntry`, M-of-N quorums `anyOf`/`count`, co-signing `allOf`, `where` field conditions, and unoverrideable `signatures:edit` self-protection);
  - *Section 4:* Request & `SEND` authorization catalogues across `CSMS → CS` (OCPP 2.1 and 1.6), `CSMS → LC`, and `CS → CSMS`;
  - *Section 5:* Bidirectional Response (`CALLRESULT`) RBAC (`DecideResponse`), combining `OCPPRequestHash` with responder role and subject verification;
  - *Section 6 & 7:* Out-of-band `systemadmin` root of trust, `SignerRoleAssignment` signed data objects, `MessageSignatureController` and `SignerRoleController[<role>]`, OCPP 1.6 `signatures.*` keys, management messages (`AddSignerRole`, `UpdateSignerRole`, `DeleteSignerRole`, `GetSignerRoles`, `SetSignaturePolicy`, `GetSignaturePolicy`), security events, and audit logging.
- **[Role-Based Access Control (RBAC) for the OCPP v2.x Device Model (`AdvancedDeviceModel/RoleBasedDeviceModelAccess.md`)](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)** — Per-entry authorization across `GetVariables`, `SetVariables` (`IndependentRequests`, `BASE`, `ACID`), `GetBaseReport` / `GetReport` filtering, `SetVariableMonitoring`, and dual-control `IsSecret` reading (`ReadSecrets`).

---

## 6. Implementation plan

Each phase is one commit series that stays green; tests first, as negative tests where possible.

### Phase 1: correct verification semantics (no format change)

1. **F1.** A rule that requires signatures refuses a message without them; the rule's action
   decides, not the default.
2. **F3.** `Drop` and `Reject` refuse. The adapter answers both with the action's response and
   status `Rejected`; a silent drop needs the adapter and comes with phase 3.
3. **F9.** The matching signing rule of highest priority decides: `Sign` signs with every matching
   `Sign` rule, `ForwardUnsigned` adds no key, `Drop` and `Reject` refuse to send. The default
   action and key apply when no rule matches.
4. **F2.** A rule that names a key pair, and the default rule with `DefaultVerificationKeyPair`,
   accept signatures by that key only; any other signer is `UnknownSigner`. A rule without a key
   pair keeps checking the mathematics only and leaves the signer to the user roles until
   phase 3.
5. **F11.** `SecureDataTransfer` gets a random nonce per message.
6. **Negative tests.** Stripped, tampered, moved to another action, unknown key, `Drop`/`Reject`,
   signing actions, nonces, and a replay test that asserts today's gap and is turned around in
   phase 2.

*Status:* built on 2026-11-10 in WWCP_Core f6d9d100 and WWCP_OCPP 66ddb043 (the tests), both on
master and pushed, and pinned in the ChargingStationCLI superproject since cb4ee69.

Phase 1 leaves the binary path (F17) as it is. Because a rule that wants signatures now refuses
a message without them, a set-up that wants every message signed has to exempt
`BinaryDataTransfer` explicitly until the binary serialization carries signatures; the overlay
network test does so.

### Phase 2: protected header and JCS

1. The header of section 4.1 is implemented in the embedded form of section 4.2.
2. The JCS canonicalization of the received payload is verified.
3. The replay cache is added.
4. Format 0 is accepted behind `AcceptFormat0`.
5. Test vectors are published next to the paper, as for TOTP.

*Status:* built on 2026-11-11, on .NET 11, in four commits:

- WWCP_Core 76b2c24d: RFC 8785 and JWS.
- WWCP_Core 257d1ad6: the protected header.
- WWCP_Core 83894c48: decimals in the canonical form on .NET 11.
- WWCP_OCPP 34b7e7a8: the adapters and tests, on 7596db59.

All four are on master and pushed, and pinned in the ChargingStationCLI superproject since 9e5f622.
What the implementation does:

- **Signing.** Every JSON message a signature policy signs gets a JWS signature in the embedded
  form.
  - The payload is the RFC 8785 form of the JSON that goes on the wire, without `signatures`.
  - The protected header holds `alg` (ES256, ES384, ES512 as r‖s, which also fixes F13), `kid`,
    `OCPPVersion`, `OCPPMessageTypeId`, `OCPPAction`, `OCPPMessageId`, `OCPPSource` where it is
    known, `OCPPDestination` (requests and SEND), `iat`, `OCPPRequestHash` (responses to signed
    requests), `OCPPSignerName`, `OCPPSignerDescription` and `crit`.
  - The unprotected header carries the signer's public key as `jwk`, so that a rule without a key
    can still check the mathematics.
  - Signing is deterministic (RFC 6979).
  - `exp` and `OCPPNonce` are read, but not written yet.
- **Binding.** The node's OCPP adapter binds its policy to the node.
  - `OCPPSource` is the node's identity.
  - `OCPPVersion` is the WebSocket subprotocol of the library (`ocpp2.1`, `ocpp1.6`), not yet the
    version of each action.
  - A policy refuses to be bound to a second node.
- **Verifying.** The adapters hand the payload as received to the policy, so that unknown fields
  are covered (F7).
  - The checks of section 4.1 run in this order: critical fields, key, mathematics, header against
    frame, time, freshness.
  - A failure is told apart as `InvalidSignature`, `WrongFrame`, `OutOfTime`, `Replayed`,
    `UnknownSigner` or `BrokenSignature`.
  - A signature of format 0 is `Format0NotAccepted` by default. With `AcceptFormat0` it is checked,
    and counts as `Unverified` even when it is valid.
- **Relays.** WWCP_OCPP's Local Controller sends what it forwards under request ids of its own,
  so that the requests of the stations behind it do not collide (WWCP_OCPP ef49eba6).
  - A signature bound to the message id cannot pass it, and neither can the response.
  - Nodes whose messages pass such a relay set `SignaturePolicy.NonceInsteadOfMessageId`. Their
    signatures then carry `OCPPMessageId: "*"` and an `OCPPNonce` of their own (section 4.3, Q3).
  - A response is then bound to its request by `OCPPRequestHash` alone.
  - The overlay network tests run this way.
- **Binary messages** keep format 0, and a valid binary signature counts as before phase 2. They
  have no form yet that binds the frame (F17), and counting them as unverified would make every
  rule that wants binary messages signed unsatisfiable. They get one with phase 5 (Q19).
- **Not yet.**
  - Signed data objects (charging tariffs, section 4.4) keep format 0 until phase 4 (Q21).
  - The `customData` envelope towards peers that validate the 2.1 schemas is not built. Q9 sends
    them no signature.
- **Tests.**
  - RFC 8785 and JWS are checked against the RFCs' examples and against V8 and OpenSSL, through
    97 numbers and three signatures made by Node.js.
  - The protected header is checked by negative tests for every check above.
  - [test-vectors/](test-vectors/README.md) holds 15 vectors made by an independent JavaScript
    implementation. The reference implementation passes them: the same RFC 8785 form, the same
    signing input and the same decision for every frame.
  - Tests that signed messages an hour in the past, or compared signing times to the millisecond,
    now sign at the current time and compare whole seconds (`iat` is a NumericDate).

### Phase 3 and Phase 4: RBAC policy table, roles, provisioning, and `SignedDataObject`

The RBAC policy engine, unified node roles, per-entry Device Model authorization, and role/policy
provisioning (Phases 3 and 4, all built and tested in `WWCP_Core`, `WWCP_Node`, `WWCP_OCPP`,
`ChargingStation`, and `LocalController`) are documented in
**[OCPP Role-Based Access Control §8](../RBAC/OCPPRoleBasedAccess.md#8-implementation-status-and-design-decisions)**
and **[RBAC for the OCPP v2.x Device Model §10](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md#10-implementation-status-and-test-criteria)**.

On the cryptographic side of Phase 4 (built on 2026-11-13 in `WWCP_Core` 627372c2 / 4c0087a6 /
9cf03087 and `WWCP_OCPP` d2550b5f / c355219e / 8cc6b5cd):

- **Signed data objects** (`SignedDataObject`, `WWCP_Core`) implement the embedded detached JWS of
  section 4.4 on the object itself:
  - The protected header carries `alg`, `kid`, `typ`, `iat` and optional `exp` (`typ` is
    `ocpp-signer-role` for a role assignment, `ocpp-signature-policy` for a policy table, and the
    JSON-LD context for charging tariffs and other `ACustomSignableData` objects).
  - One invalid signature refuses the object as a whole; stored objects do not expire by
    `MaxSignatureAge` (only explicit `exp` and future `iat` skew are checked).
  - `SignedDataObject.ParseAsReceived` preserves exact date/number formatting so canonical JCS
    verification holds across JSON and CBOR transports.
- **Charging tariffs** (`E2EChargingTariffs`, Q21) now sign and verify in the `SignedDataObject`
  JWS format; Format-0 signatures on data objects are no longer counted.
- **Open:** Key pin sets ([Key Pins and TLS 1.3 Raw Public Keys](../SecureConnections/RawPublicKeys.md))
  continue to travel as signed `SetVariables` requests until a standalone pin-set transport is
  finalized.

### Phase 5: standard and EVQI encodings

1. ~~OCPP 2.1 `<Action>-Signed` is added to WWCP_OCPP, both directions.~~ Not built: a standard
   peer is sent no signature (Q9, decided anew on 2026-11-13).
2. COSE is added on EVQI CBOR channels, with COSE.NET (originally Styx COSE). Built for OCPP 2.1 with its CBOR form
   (subprotocol `ocpp2.1cbor`): WWCP_Core 011c651d and WWCP_OCPP f88c44d8, and for OCPP 1.6
   (subprotocol `ocpp1.6cbor`): WWCP_OCPP 8536eb42 - in the form of
   section 4.2 and with the decisions Q22 to Q26. What a node writes is
   `SignaturePolicy.Formats` (`JWS`, `COSE` or both), and a connection may say otherwise for
   the messages that leave over it (`Formats` of section 6.3.1, Q27): WWCP_Core 0dbd2a66, WWCP_OCPP
   cc333ecb, and `signatureFormats` of a connection in ChargingStation 3574244.
3. Role certificates with the EVQI role extension follow.
4. Binary messages get COSE_Sign1 with the header of section 4.1 (F17, Q19).
5. `OCPPVersion` names the version of the action (section 4.1, note 3; Q17).

### Phase 6: intermediaries

1. The Local Controller verifies by its `ForwardingSignaturePolicy`.
2. It countersigns (RFC 9338 or a JWS countersignature).
3. It forwards signed objects unchanged.

### Beside the phases: `SecureDataTransfer` with AES-GCM

AES-GCM as the second method of section 2.6 (Q20), in the request and the response, with
negative tests: a changed header field, a changed ciphertext, a changed tag, an unknown
`Parameter`.

*Status:* built on 2026-11-11 in WWCP_OCPP b24cb1eb, on master and pushed.

- `SecureDataTransferMethods` holds both methods. The request and the response encrypt and
  decrypt through it, and `TryDecrypt` gives no plaintext for an unknown method or a tag that does
  not verify.
- WWCP_OCPP's test nodes answer by the method of the request, and `Rejected` when they cannot
  decrypt.
- The ciphertext for a fixed key, header and text is the one OpenSSL computes. Over the network,
  a local controller answers AES-GCM in AES-GCM, and an unknown `Parameter` with `Rejected`.

---

## 7. Questions and decisions

Cryptographic and wire-encoding decisions (RBAC policy and provisioning decisions Q1, Q2, Q4–Q6,
Q10–Q12 are maintained in [OCPP Role-Based Access Control §8.2](../RBAC/OCPPRoleBasedAccess.md#82-summary-of-architectural-decisions)):

| No. | Question | Decision |
|---|---|---|
| Q3 | Relayed requests: signer-chosen message ID, nonce, or both? | Both: signer-chosen `OCPPMessageId` when the relay can use it, `OCPPNonce` with `OCPPMessageId: "*"` otherwise (section 4.3). |
| Q7 | Format 0: how long is it accepted? | Behind `AcceptFormat0`, off by default from phase 2; removed one release after phase 5. |
| Q8 | A station without synchronized time: refuse all signed commands, or accept with station-issued nonces? | Accept only messages carrying an `OCPPNonce` the station handed out (a new `GetSigningNonce` exchange), otherwise refuse; time sync is a precondition of `Enforce`. |
| Q9 | Embedded `signatures` towards standard peers: inside `customData`, or only `-Signed`? | Neither: a standard peer is sent no signature, and `<Action>-Signed` is not built in either direction (decided anew on 2026-11-13). |
| Q13 | Remove the stale copy of the signature classes in `WWCP_OverlayNetworking`? | Done after phase 1 in `WWCP_Core` ba199945 (`WWCP_OverlayNetworking` uses `WWCP_CoreData`'s classes). |
| Q14 | Where do the papers live? | `SignedMessages/` for the cryptographic signature format; [`RBAC/`](../RBAC/README.md) for signer roles, policy evaluation, and provisioning. |
| Q15 | When do nodes whose messages pass a relay that renumbers them (`WWCP_OCPP`'s Local Controller) sign with `OCPPMessageId: "*"` and `OCPPNonce`? | When the operator sets it: `SignaturePolicy.NonceInsteadOfMessageId`, off by default. Signed messages through such a relay need it. |
| Q16 | Is `OCPPDestination` checked on responses too? | No (section 4.1). The message id and `OCPPRequestHash` bind a response more tightly than a name, and nodes are known under aliases (`CSMS`, `CentralSystem`). Responder identity is enforced by subject-bound RBAC ([OCPPRoleBasedAccess §5](../RBAC/OCPPRoleBasedAccess.md#5-response-callresult-authorization-in-both-directions)). |
| Q17 | Does `OCPPVersion` name the library's protocol, each connection's or the action's? | The action's, as one connection can carry several versions (section 4.1, note 3, decided on 2026-12-26). The implementation still writes the library's (`ocpp2.1`, `ocpp1.6`), which keeps 1.6 and 2.x apart. |
| Q18 | Does a signer write `exp` by default? | No. The verifier's `MaxSignatureAge` applies. `exp` is written only where a signer sets it explicitly, e.g. for a command signed in advance. |
| Q19 | When do binary messages get a form that binds the frame (F17)? | With phase 5: `COSE_Sign1` with the header of section 4.1. Until then they keep format 0, with the semantics of phase 1. |
| Q20 | What happens to `SecureDataTransfer` without authentication (F11)? | AES-CTR stays as it is. AES-GCM is added as a second method, selected by `Parameter` (section 2.6), and built. |
| Q21 | Do signed data objects such as charging tariffs move to the JWS form? | Yes, with phase 4, in the form of section 4.4, as role assignments do. |
| Q22 | How does a COSE signature carry the signer's public key, where it carries one? | As a `COSE_Key` in the unprotected header, under the text label `OCPPSignerKey` - what `jwk` is to the JWS. |
| Q23 | Does a COSE signature end where a node translates the message to JSON? | No. It signs the deterministic CBOR of the message, so it travels in a JSON message as `{ "cose": "<base64url>" }` and is verified behind a JSON connection as behind a CBOR one. |
| Q24 | Which precision has a point in time in what a COSE signature signs? | Whole milliseconds, as the JSON form of a message has them. |
| Q25 | Which signatures does a node write where nothing is said? | The embedded JWS alone. A node writes COSE, or both, only where it is set to (`Formats`); it verifies every signature it can read. |
| Q26 | Which COSE algorithm identifiers? | `ES256`, `ES384` and `ES512` are written, as for the JWS. The fully-specified `ESP256`, `ESP384` and `ESP512` of RFC 9864 are read as well. |
| Q27 | How is `Formats` "per connection" where a node signs before it sends? | The policy asks, for each message it signs, what the connection that message leaves over says (`signatureFormats`); where the connection says nothing, the policy's own `Formats` applies. |
| Q28 | Which of the two forms is recommended? | COSE over deterministic CBOR, also for messages sent as JSON (section 4.2, decided on 2026-12-26). The JWS over canonical JSON stays valid. The default of the implementation is still the JWS alone (Q25), until peers can be expected to read COSE. |

---

## 8. References

**OCPP** (Open Charge Alliance):

- OCPP 2.1 Edition 2, Part 4 (JSON over WebSockets): §4.1.4 message IDs, §4.2.3 CALLERROR and
  CALLRESULTERROR, §6 Local Controller, §7 Signed Messages
- OCPP 2.1 Edition 2, Part 2 (Specification: `SecurityEventNotification`, certificate management,
  device model) and Part 3 (JSON schemas)
- OCPP-J 1.6 Specification; OCPP 1.6 Security Whitepaper Edition 3

**IETF:**

- RFC 7515 JSON Web Signature (§4.1.11 `crit`, §7.2.1 General JSON Serialization, Appendix F
  detached content) · RFC 7518 JSON Web Algorithms · RFC 7519 JSON Web Token (§5.3 replicated
  claims) · RFC 7638 JWK Thumbprint
- RFC 8785 JSON Canonicalization Scheme (JCS)
- RFC 9052 and RFC 9053 COSE · RFC 9338 COSE Countersignatures · RFC 9679 COSE Key Thumbprint
- RFC 8949 CBOR (§4.2.1 deterministic encoding) · RFC 9864 Fully-Specified Algorithms for JOSE and COSE
- RFC 5280 X.509 PKI Certificate and CRL Profile · RFC 6960 OCSP

**Related white papers in this repository:**

- [Role-Based Access Control (RBAC) in EV Charging Infrastructure](../RBAC/README.md) and
  [Role-Based Access Control from Signed OCPP Requests and Responses](../RBAC/OCPPRoleBasedAccess.md)
- [Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](../AdvancedDeviceModel/RoleBasedDeviceModelAccess.md)
- [Safe & Secure OCPP v2.x Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md)
- [Roles and Rights of Connections: Signatures, Logins and Peers](../SecureConnections/ConnectionRolesAndRights.md)
- [EVQI Transport: Multi-Channel Communication between Charging Stations and CSMS](../SecureConnections/Multi-Channel%20Communication.md)
- [Secure Time Synchronization for OCPP v1.6 and v2.x](../SecureTimeSync/README.md)
- [Secure Name Resolution for OCPP v1.6 and v2.x](../SecureDNS/README.md)
- [Metrological CBOR (CBOR Tag 44252)](../MetrologicalCBOR/README.md) and [OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md)
- [OCPP 2.x Firmware Updates with Software Separation](../FirmwareUpdateSeparation/README.md)

---

## License

© 2026 GraphDefined GmbH

This document is published under the
[Creative Commons Attribution Share Alike 4.0 International (CC-BY-SA 4.0)](https://creativecommons.org/licenses/by-sa/4.0/).
You are free to share, adapt, and build upon it, even for commercial purposes, as long as you give
appropriate credit and distribute your work and contributions under the same license.

Verbatim quotations from the OCPP specifications remain © Open Charge Alliance and are subject to
their license (CC BY-ND 4.0).
