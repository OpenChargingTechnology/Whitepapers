# Certificate Enrollment over OCPP

**Version 0.4**, 2026-12-28
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (messages, OCPP 1.6 and 2.x), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (keys, signing requests, identities), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation), [OpenChargingCloud/LocalController](https://github.com/OpenChargingCloud/LocalController)

A CSMS that wants a charging station to have a new certificate cannot say so. It can only trigger
one of three messages the station would have sent anyway: `TriggerMessage` with
`SignChargingStationCertificate`, `SignV2GCertificate` or `SignV2G20Certificate`. The trigger
names a message, not a certificate. It cannot say which key algorithm, which subject, which names,
which root the certificate is to chain up to, or which certificate it replaces. And there are
certificates no trigger names at all:

- the client certificates a station shows to services other than its CSMS: a **SunSpec
  Modbus/TLS** meter ([Secure Modbus](../SecureModbus/README.md), section 9.4, G4), an MQTT
  server, an OpenADR server;
- the credentials a station shows to the **servers of its files**: the log file server it uploads
  diagnostics and security logs to (`GetLog`, `GetDiagnostics`), and the firmware server it
  downloads images from (`UpdateFirmware`, `SignedUpdateFirmware`, `PublishFirmware`) - a TLS
  client certificate over `https://` or `ftps://`, an SSH key over `sftp://`
  ([SFTP for Logfile Uploads and Firmware Downloads](../SFTP-FileTransfers/README.md), chapter 9);
- the **server certificates** of a node: the WebSocket server a **Local Controller** offers its
  stations, the OCPP server door of a station, its HTTPS pages;
- the **key-agreement certificate** of end-to-end confidentiality
  ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 6.8);
- the **SSH keys** of a station, asked for by `CustomTrigger` `SignSSHKey`
  ([OCPP over SSH](../SecureConnections/SSH-Transport.md), sections 9.3 and 10.3).

This paper specifies one request for all of them: **`EnrollCertificate`**, CSMS → node. It names
the kind of certificate and what it is for, the node makes a key that never leaves it and a signing
request, and the rest is the path OCPP already has: `SignCertificate`, `CertificateSigned`. Every
use case that needs more than the common fields says so in an **extension**, an object named by its
JSON-LD `@context` - or its CBOR-LD equivalent in the CBOR binding - so that
a new use case is a new context, not a new message.

*Status*: version 0.3, built in part (below). Written on 2026-12-06 from what Achim decided for G4 of
Secure Modbus: *a new, generic and extensible request that deprecates the old `TriggerMessage`
procedure, for the station's WebSocket client certificate, for client certificates of external
services such as Modbus/TLS, and for server certificates such as the Local Controller's WebSocket
server*. The questions of chapter 9 were decided by Achim on 2026-12-06.

*Built* (WWCP_OCPP 2ac82dcd612eb1aa166441c99d46dbd952f981fa, ChargingStation 58ebdde1ca9632ae606be5d4d4254a6bd6f284a5): the messages of chapters 3 and 4 in OCPP 2.1
and as a message of their own in OCPP 1.6 (section 7.1), the pending keys of section 8.3, the
Device Model and the keys of OCPP 1.6 of section 7.4, and at the station the certificate types
`ModbusTLSClientCertificate`, `ChargingStationCertificate` and `SSHKey`. `ServerCertificate`
at the station, for its OCPP server door and its pages (section 6.2), in WWCP_Node
a8446be0c16c247987712051aa03ade930c9af0c and ChargingStation 152ca447af044c4cce7f2145236f619cc89821d4. The four types of log
and firmware servers (section 6.3) at the station in WWCP_Node 7fa0f2efbdb617877d8631a7bc9b4a2d77b420b1, WWCP_OCPP
72d4b0f21a34441e46e63f1bee5eae3d4d6d7dad and ChargingStation 686be12a9fc44c89927b229ab91e47f371e06248, the client
certificates over `https://` only. `ServerCertificate` at the Local Controller, for the WebSocket
server its stations connect to (sections 6.2 and 7.2), in WWCP_OCPP
86b865d06d529a672f9be4f7a35d2d521df90c98 and LocalController 7182c0cba9356fdc5aa9c31f42565c27c242f8cd.
`ModbusTLSClientCertificate` at the Local Controller, for the meters it reads, named by their ids in
`meters` (sections 4.2 and 7.2), in LocalController f030bcbc36aea78f3159b2a1931d49a5bd88e135.
`DNSClientCertificate` at the station, for its name servers over TLS (section 6.4), in
[WWCP_OCPP f436876f](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/f436876f), [WWCP_Node 3ded2df](https://github.com/OpenChargingCloud/WWCP_Node/commit/3ded2df) and [ChargingStation 3437c17](https://github.com/OpenChargingCloud/ChargingStation/commit/3437c17).
`LocalControllerCertificate` and `DNSClientCertificate` at the Local Controller (sections 6.4 and
6.5), renewed by it and enrolled by its CSMS, in code a station runs as well, in
[WWCP_OCPP d1dbf5ebf](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/d1dbf5ebf),
[ChargingStation 935fe00](https://github.com/OpenChargingCloud/ChargingStation/commit/935fe00) and
[LocalController e6608dd](https://github.com/OpenChargingCloud/LocalController/commit/e6608dd).
*Not built yet*: the client certificates over `ftps://` (Hermod has no FTP client),
`ClientCertificate`, `KeyAgreementCertificate`, the other certificate types at the Local Controller
(section 7.2) and the mapping of the old trigger (section 7.3).

## Contents

1. [Motivation](#1-motivation)
2. [Design](#2-design)
3. [The messages](#3-the-messages)
4. [Extensions](#4-extensions)
5. [Certificate types](#5-certificate-types)
6. [On the node](#6-on-the-node)
7. [OCPP 1.6, Local Controllers, and the old trigger](#7-ocpp-16-local-controllers-and-the-old-trigger)
8. [Security considerations](#8-security-considerations)
9. [Decisions](#9-decisions)

## 1. Motivation

### 1.1 What the trigger cannot say

`TriggerMessage` asks a station to send a message *now* that it would send on its own at some
other time. For certificates that is a poor fit:

- **No parameters.** The station decides the key algorithm, the subject and the names. A CSMS that
  moves its stations from RSA to ECDSA, or to ML-DSA, has no way to ask for it. A server
  certificate needs the names the server is reachable as, which only the operator knows.
- **No correlation.** OCPP 2.1 gave `SignCertificateRequest` a `requestId`, but `TriggerMessage`
  has none to give it. A CSMS that triggers twice cannot tell which signing request answers which.
- **A closed list.** Every new kind of certificate needs a new `MessageTriggerEnumType` value, and
  the vendor escape `CustomTrigger` carries a string and nothing else.
- **No answer about the certificate.** `TriggerMessageResponse` says whether the message will be
  sent, not whether the station can make such a key, knows such a template, or has the meter the
  certificate is for.

### 1.2 What is already there

The second half of the path is sound and is kept unchanged: the station sends a PKCS#10 request in
`SignCertificateRequest`, the CSMS - as registration authority - has it signed, and
`CertificateSignedRequest` brings the chain back. OCPP 2.1 carries `certificateType`, `requestId`
and `hashRootCertificate` on the way out and `certificateType` and `requestId` on the way back. Only
the first step - *please make a key and ask for its certificate* - is missing.

### 1.3 Non-goals

- **Keys made elsewhere.** A key that is brought to the node, with its certificate, stays a matter
  of the node's own pages or of `InstallCertificate` for roots. A CSMS never sends a private key.
- **Choosing the CA.** Which CA signs is the CSMS's business behind `SignCertificate`, as today.
- **Revocation.** `DeleteCertificate`, `GetCertificateStatus` and the node's own checks are unchanged.

## 2. Design

```mermaid
sequenceDiagram
    autonumber
    participant CSMS
    participant N as Node (station or Local Controller)

    CSMS->>N: EnrollCertificateRequest (requestId, certificateType,<br/>keyAlgorithm, subject, names, replaces, extensions)
    N->>N: check: type known, key algorithm supported,<br/>every critical extension understood, target exists
    N-->>CSMS: EnrollCertificateResponse (Accepted)
    N->>N: make the key (secure element where there is one), build the CSR
    N->>CSMS: SignCertificateRequest (requestId, certificateType, csr, hashRootCertificate)
    CSMS-->>N: SignCertificateResponse (Accepted)
    CSMS->>N: CertificateSignedRequest (requestId, certificateType, certificateChain)
    N->>N: check the chain against the pending key and what was asked
    N-->>CSMS: CertificateSignedResponse (Accepted)
    N->>N: put the new identity to use (chapter 6)
```

Decisions (chapter 9):

1. **A request, answered at once; the CSR follows.** The response says only whether the node will
   do it. The key is made afterwards and the CSR goes out in `SignCertificateRequest`, as today.
   Key generation in a secure element, an RSA-4096 key or a slow ML-DSA or SLH-DSA signature on an
   embedded processor may well take longer than an OCPP response may, and the CSMS's path from a
   `SignCertificateRequest` to its CA stays as it is.
2. **`requestId` ties the three together.** The node copies it into `SignCertificateRequest`, the
   CSMS into `CertificateSignedRequest`. A `CertificateSigned` for a `requestId` the node has no
   pending key for is `Rejected`.
3. **One message for every kind of certificate**, told apart by `certificateType`, which extends
   OCPP 2.1's `CertificateSigningUseEnumType` (chapter 5).
4. **The common fields are few** - key algorithm, subject, names, the certificate replaced, the
   root to chain up to. **Everything else is an extension** with a JSON-LD `@context` (chapter 4).
   An extension can be **critical**: a node that does not understand a critical extension answers
   `Rejected` with `UnknownExtension`, as X.509 treats a critical extension it does not know. One
   that is not critical may be ignored.
5. **The node decides what it can do.** It refuses a key algorithm it cannot make, a subject it
   must not claim (section 8.2), or a target it does not have - in the response, before a key is
   made.
6. **`TriggerMessage` with the `Sign…Certificate` triggers is deprecated, not removed.** A node
   keeps answering it, as `EnrollCertificate` with the defaults of its type (section 7.3).

## 3. The messages

### 3.1 `EnrollCertificateRequest`, CSMS → node

| Field | Type | Card. | Description |
|---|---|---|---|
| `requestId` | integer | 1..1 | Chosen by the CSMS; copied into `SignCertificateRequest` and expected in `CertificateSignedRequest`. |
| `certificateType` | `CertificateSigningUseEnumType` (chapter 5) | 1..1 | Which kind of certificate. |
| `keyAlgorithm` | string[0..50] | 0..1 | The kind of key, from the registry of section 3.4. Left out: the kind of the certificate replaced, or else the node's default for this type. |
| `subject` | `CertificateSubjectType` | 0..1 | Attributes of the subject: `commonName`, `organizationName`, `organizationalUnitName`, `countryName`, `serialNumber`. Section 8.2 says which the node keeps to itself. |
| `subjectAltNames` | `SubjectAltNameType` | 0..1 | `dnsNames` and `ipAddresses`, each 0..*; mandatory for a `ServerCertificate`. |
| `replaces` | `CertificateHashDataType` | 0..1 | The certificate the new one replaces: its key's place, its users, and - where nothing else is said - its key algorithm and subject. |
| `hashRootCertificate` | `CertificateHashDataType` | 0..1 | The root the certificate is to chain up to; copied into `SignCertificateRequest` (OCPP 2.1). |
| `extensions` | `ExtensionType` | 0..* | One object per use case, chapter 4. |
| `customData` | `CustomDataType` | 0..1 | As everywhere in OCPP 2.x. |

### 3.2 `EnrollCertificateResponse`, node → CSMS

| Field | Type | Card. | Description |
|---|---|---|---|
| `status` | `GenericStatusEnumType`: `Accepted`, `Rejected` | 1..1 | `Accepted`: the node will send `SignCertificateRequest` with this `requestId`. |
| `statusInfo` | `StatusInfoType` | 0..1 | For `Rejected`, a reason code of section 3.3. |
| `identityId` | string[0..36] | 0..1 | The id the new identity will have on the node, where the node names its identities - the `Identities` of `ModbusTLSClientController` list it (Secure Modbus, section 9.4). |

### 3.3 Reason codes

| Reason code | When |
|---|---|
| `UnknownCertificateType` | The node does not enroll certificates of this type. |
| `KeyAlgorithmNotSupported` | The node cannot make, or must not use, a key of this kind for this type. |
| `UnknownExtension` | A critical extension whose `@context` the node does not understand. |
| `InvalidExtension` | An extension the node understands, with a value it cannot accept - a role that is not one, an EVSE that does not exist. |
| `SubjectNotAllowed` | A subject or a name the node must not claim (section 8.2). |
| `UnknownCertificate` | `replaces` names no certificate of this type on the node. |
| `TooManyPendingRequests` | Section 8.3. |
| `NoSecureKeyStorage` | An extension asks for a key in a secure element, and there is none. |

### 3.4 Key algorithms

A registry of strings, as the reference implementation writes them: `ecdsa-p256`, `ecdsa-p384`,
`ecdsa-p521`, `rsa-2048`, `rsa-3072`, `rsa-4096`, `ed25519`, `ed448`, `ml-dsa-44`, `ml-dsa-65`,
`ml-dsa-87`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-192s`, and for key agreement `x25519`, `ecdh-p256`.
A node lists what it can make in the Device Model (section 7.4). Which of them a CA signs, and
which a peer accepts, is the operator's business; the node refuses only what it cannot do.

### 3.5 `SignCertificateRequest` and `CertificateSignedRequest`

Unchanged in OCPP 2.1, apart from the new values of `certificateType`. `requestId` becomes
mandatory where the signing request answers an `EnrollCertificateRequest`. A node that renews a
certificate on its own - the station's, some days before it runs out - leaves `requestId` out, as
today.

`CertificateSignedRequest` is `Rejected` where:

- `requestId` names no pending key of this node, or a pending key of another `certificateType`;
- the leaf does not carry the pending key;
- the leaf lacks what was asked for and the type requires - `serverAuth` for a `ServerCertificate`,
  the SunSpec role extension with the requested role for a `ModbusTLSClientCertificate`
  (`MissingExtension`).

## 4. Extensions

### 4.1 Form

An extension is a JSON object with the property `@context`, a URL naming the use case, and the
properties that use case defines. It may carry `critical: true`.

```json
{
  "requestId":        4711,
  "certificateType":  "ModbusTLSClientCertificate",
  "keyAlgorithm":     "ecdsa-p256",
  "extensions": [
    {
      "@context":  "https://open.charging.cloud/context/pki/modbus-tls",
      "critical":  true,
      "role":      "ReadOnly",
      "evses":     [ 1, 2 ],
      "use":       "read"
    }
  ]
}
```

In the CBOR binding the `@context` is the same URL, or its registered CBOR-LD
term where one is registered; the properties are the same. A `@context` is only a name: a node
never fetches it.

### 4.2 The first extensions

| `@context` (below `https://open.charging.cloud/context/pki/`) | For | Properties |
|---|---|---|
| `modbus-tls` | `ModbusTLSClientCertificate` | `role`: one of the four mandatory SunSpec roles (the role extension `1.3.6.1.4.1.50316.802.1` asked for in the CSR); `evses`: the EVSEs whose meters will use it, 0..*; `meters`: at a node that names its meters by id and has no EVSEs - a Local Controller -, the ids of the meters that will use it, 0..*, where a non-empty `evses` is refused with `InvalidExtension`; `use`: `read`, `write` or `both` - which of `ReadIdentity` and `WriteIdentity` it becomes once it is valid. |
| `server` | `ServerCertificate` | `listeners`: which of the node's servers show it - `ocpp` (the WebSocket server of a Local Controller, a station's OCPP server door), `https` (its pages), `ntske`, `dns`; `ports`, 0..*; `validFrom`, `validUntil`: the start and the end of the new key (section 6.2), each 0..1. |
| `client` | `ClientCertificate` | `service`: the service the certificate is shown to, by the names of the node's certificate usages - `mqtt`, `openadr`, …; `connections`: the ids of the node's connections that show it, 0..*. |
| `key-storage` | every type | `secureElement`: `required`, `preferred` (the default) or `none`. With `required` and no secure element: `Rejected`, `NoSecureKeyStorage`. |
| `key-usage` | every type | `keyUsages` and `extendedKeyUsages` beyond what the type brings, by their X.509 names (`nonRepudiation`, `codeSigning`, …), as the node's templates write them. |
| `key-agreement` | `KeyAgreementCertificate` | `profile`: the certificate policy (EVQI, section 6.8); the proof of possession of a key that cannot sign is EVQI's `KeyAgreementChallenge`. |
| `ssh` | `SSHKey` | `purpose`: `Station` or `NTS` (OCPP over SSH, section 9.3); answered with `SignSSHKey`, not `SignCertificate` (section 5.2). The keys of file servers are `LogUploadSSHKey` and `FirmwareDownloadSSHKey`, with `file-server`. |
| `file-server` | `LogUploadClientCertificate`, `FirmwareDownloadClientCertificate`, `LogUploadSSHKey`, `FirmwareDownloadSSHKey` | For the client certificates: `hosts`, 0..* - the servers it is shown to, by host name; left out, every server of its kind that asks for a client certificate. For the SSH keys, mandatory and critical: `peer`, the file server as `SSHPeerController.Peers` names it, and `login`, one of its `FileTransferUsers` (SFTP, section 9.2). |
| `name-server` | `DNSClientCertificate` | `servers`, 1..*: the name servers it is shown to, by their ids - the instances of `DNSServerController` ([DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md)). |

### 4.3 New contexts

A vendor or a later paper defines a new use case by a new `@context` under a URL it controls. It
says which `certificateType`s it applies to, which properties it has, and whether a node that does
not know it may go on without it. A CSMS marks it `critical` where a certificate made without it
would be wrong rather than merely less specific.

## 5. Certificate types

### 5.1 `CertificateSigningUseEnumType`, extended

| Value | Since | Key used for | Where it goes on the node (chapter 6) |
|---|---|---|---|
| `ChargingStationCertificate` | OCPP 2.0.1 | TLS client to the CSMS | the connections that showed the certificate replaced, or the CSMS connections |
| `LocalControllerCertificate` | new | TLS client of a Local Controller to the CSMS | as for `ChargingStationCertificate` (section 6.5) |
| `V2GCertificate`, `V2G20Certificate` | OCPP 2.0.1, 2.1 | ISO 15118 SECC | the SECC |
| `ModbusTLSClientCertificate` | new | TLS client to Modbus/TLS meters | `Identities`; the meters of the `modbus-tls` extension |
| `ClientCertificate` | new | TLS client to another service | the connections of the `client` extension |
| `ServerCertificate` | new | TLS server | the listeners of the `server` extension |
| `KeyAgreementCertificate` | new (EVQI E11) | ECDH-ES of end-to-end confidentiality | EVQI |
| `SSHKey` | new | SSH client key | the SSH client of its purpose |
| `LogUploadClientCertificate` | new | TLS client to log file servers over `https://` or `ftps://` | the uploads of `GetLog` and `GetDiagnostics` (section 6.3) |
| `FirmwareDownloadClientCertificate` | new | TLS client to firmware servers over `https://` or `ftps://` | the downloads of `UpdateFirmware`, `SignedUpdateFirmware` and `PublishFirmware` (section 6.3) |
| `LogUploadSSHKey`, `FirmwareDownloadSSHKey` | new | SSH client key at a file server over `sftp://` | the login the `file-server` extension names (sections 5.2, 6.3) |
| `DNSClientCertificate` | new | TLS client to name servers over TLS | the name servers of the `name-server` extension, or those that are shown the certificate replaced (section 6.4) |

### 5.2 SSH keys

An SSH key has no CSR. `EnrollCertificate` with `SSHKey` makes a new key of the purpose its `ssh`
extension names, and the node sends `SignSSHKey` - with the `requestId`, a new optional field - as
OCPP over SSH section 10.3 rotates a key; `SSHKeySigned` completes it. `CustomTrigger` `SignSSHKey`
is deprecated as the other triggers are.

The keys of file servers are not one key of the purpose `SFTP` but one per file server and login
([SFTP for Logfile Uploads and Firmware Downloads](../SFTP-FileTransfers/README.md), decision 2).
`LogUploadSSHKey` and `FirmwareDownloadSSHKey` name that login by the `file-server` extension;
`SignSSHKey` and `SSHKeySigned` carry the purpose `SFTP`, `peer`, `login` and the `requestId`,
and `SSHKeySigned` confirms the key as section 9.2 of that paper does. A file server is allowed
uploads and downloads, not logs or firmware: where one login at one peer serves both, the two types
name the same key, and a request of either rotates it (section 9.3 there). The type says what the
CSMS wants the key for, so that a node refuses a `LogUploadSSHKey` for a peer whose
`FileTransfers` allow no uploads, and a `FirmwareDownloadSSHKey` for one that allows no downloads
(`InvalidExtension`).

## 6. On the node

### 6.1 The key and its signing request

The node makes the key in its secure element where there is one, and in its certificate store
otherwise; it never leaves the node. The signing request is built with the node's templates - in
the reference implementation the `CSRTemplate`s `client`, `server` and `modbus-tls` of WWCP_Node,
with `CertificateRequestAsks` carrying the role, the key usages and the names - and waits among the
store's signing requests until its certificate comes. Then key and certificate are an identity of
the store, as one brought to the node with its key is.

### 6.2 Putting it to use

Nothing is switched before there is something to switch to, and a certificate that does not work
must not cost a node the one that did:

- **`ChargingStationCertificate`**: as today (use cases A02/A03 of OCPP 2.1) - every connection that
  showed the certificate replaced shows the new one from its next connect on, and goes back to the
  old one where the new one does not get through.
- **`ModbusTLSClientCertificate`**: the new identity appears in `Identities`; the meters named by
  the extension take it as `ReadIdentity` or `WriteIdentity` once it is valid, and the next
  handshake uses it. A meter that refuses it goes back to the identity it had (Secure Modbus,
  section 9.4).
- **`ServerCertificate`**: the new key is added to the named listeners beside the keys they have,
  with the start and the end of the `server` extension - none, where it gives none. A listener
  holds two, three or more keys and shows the newest one that is already valid; nothing else is
  switched, ended or taken out (decided by Achim on 2026-12-07; [Key Pins
  Specification](../SecureConnections/KeyPinsSpecification.md), section 9). Connections that are up
  stay up.

  The key is made at once, with no start yet, so that its key pin is among those of the listener
  from the moment the request is accepted, and a CSMS that pins it can do so before it is shown;
  its signing request is signed with it. The certificate that comes for it must be that of this
  key and say `serverAuth`, or it is rejected and the key goes on waiting. Only then does the key
  take the start and the end of the extension - from then on where it gives no start. A signing
  request the CSMS refuses, or an enrollment given up or replaced, takes the key away again.

  A charging station takes one listener per request - `ocpp`, its OCPP server door, or `https`,
  its pages - since a server key belongs to one listener; a CSMS that wants the same names on both
  asks twice. `ports` may name only the port of that listener. `ntske` and `dns` are not served
  by a station and are refused with `InvalidExtension`, as are a start or an end that is not a time
  of RFC 3339, an end before the start, and a request without `subjectAltNames`.

  A Local Controller holds server keys on the WebSocket server its stations connect to alone: it
  takes the listener `ocpp`, and `ports` may name only the port of that server. `https`, its pages,
  is refused with `InvalidExtension` along with `ntske` and `dns`, and so is all the rest that a
  station refuses.
- **`ClientCertificate`**: as `ChargingStationCertificate`, for the named connections.

The identity replaced is kept until the new one has been used once, and is taken out on the node's
pages or by `DeleteCertificate`. A server key is not replaced at all: it stays until its end, and
is taken out the same way.

### 6.3 Log and firmware servers

- **`LogUploadClientCertificate`**: shown in the TLS handshake of an upload to a server that asks
  for a client certificate - every log server, or only the hosts of the `file-server` extension. A
  server that asks for none is shown none. Where the new certificate is refused, the upload is tried
  once more with the one it replaced, which is kept until an upload has worked with the new one.
- **`FirmwareDownloadClientCertificate`**: the same for the downloads of firmware images. It tells
  the server which station is asking; it does not replace the check of the image's signature.
- **`LogUploadSSHKey`, `FirmwareDownloadSSHKey`**: the key of the login, rotated as section 9.3 of
  the SFTP paper says: once `SSHKeySigned` confirmed it, the new key is offered first and the old
  one second, until a transfer has worked with the new one.

A transfer that is running finishes with the credential it started with.

At the station (ChargingStation 686be12a9fc44c89927b229ab91e47f371e06248), the hosts of the `file-server` extension are
compared with the host name of each TLS handshake, so that a server a download is redirected to is
shown the certificate only where it is named too. A second attempt with the certificate replaced is
made where the transfer can begin anew: an upload from content that can be read again, a download
that has written nothing yet. A refusal of the new certificate is not told apart from a lost
connection: the handshake fails, the connection ends right after it, or the server answers 401 or
403. `ftps://` is not spoken: the station's file transfers have no FTP client.

### 6.4 Name servers

A node may show its name servers over TLS a client certificate, by which a Local Controller tells
its stations apart ([DNS Push for OCPP](../SecureDNS/DNS-Push.md), section 7.5). Where that is the
certificate it shows its CSMS as well, it is a `ChargingStationCertificate` or a
`LocalControllerCertificate`, and the name servers follow its renewal. `DNSClientCertificate` is for
one that name servers alone are shown:

- It is shown to the name servers the `name-server` extension names; without it, to those that are
  shown the certificate of `replaces`; without either, to those that are shown one, where that is
  the same for all of them - otherwise the request is refused with `InvalidExtension`, as is a name
  server the node does not have or does not ask over TLS. A `replaces` no name server is shown is
  refused with `UnknownCertificate`.
- Each name server is asked first, on a connection of its own that shows the new certificate, and is
  shown it once it answers; until then it is shown what it was shown, or none.
- A node also asks for the next one by itself, without an `EnrollCertificate`: in
  `SignCertificateRequest` of OCPP 2.1 with this type, where the one it shows runs out within thirty
  days, once a day at most. It looks when it connects and while its connections stand, and does the
  same for its `ChargingStationCertificate`. A key whose certificate has not come after seven days
  is given up, and the certificate asked for anew.
- A CSMS that does not know the type refuses it. The node then keeps the certificate it has and says
  so in its log; it does not ask for a `ChargingStationCertificate` instead, which a CSMS would sign
  by the CA of its own clients and take for a renewal of the station's.

### 6.5 A Local Controller towards its CSMS

The certificate a Local Controller shows its CSMS is a `LocalControllerCertificate`, not a
`ChargingStationCertificate`: a Local Controller speaks for every station behind it, and the CSMS
decides by which CA and for whom it signs that.

- The Local Controller asks for the next one by itself, as section 6.4 says of a node: within thirty
  days of the end of the one it shows, once a day at most, looked at when it connects and while its
  connections stand.
- It asks its CSMS, over OCPP 2.1, and never a node below it it connects to.
- The connections that showed the certificate replaced show the new one from their next connect on;
  one that is up stays up. Where the CSMS at the other end of one does not let the new certificate
  in, that connection goes back to the one before.
- A CSMS that does not know the type refuses it. The Local Controller then keeps the certificate it
  has and says so in its log; it does not ask for a `ChargingStationCertificate` instead.
- No `TriggerMessage` of OCPP asks for it: `SignChargingStationCertificate` is a station's. A CSMS
  that wants a new one before its time sends `EnrollCertificate`.
- The numbers a node gives its own `SignCertificateRequest`s and those a CSMS gives its
  `EnrollCertificateRequest`s may be the same. A node takes a certificate of a type it asks for by
  itself for the answer to its own request, unless the enrollment of that number is of the same type.

## 7. OCPP 1.6, Local Controllers, and the old trigger

### 7.1 OCPP 1.6

`SignCertificate.req` of the OCPP 1.6 security extension carries only `csr`, and
`CertificateSigned.req` only `certificateChain`. In OCPP 1.6:

- `EnrollCertificate` is a message of its own, as the reference implementation adds other messages
  to OCPP 1.6 natively;
- `SignCertificate.req` and `CertificateSigned.req` get the optional fields `requestId` and
  `certificateType`. A Central System that leaves them out gets the behaviour of today: the station's
  own certificate.

### 7.2 Local Controllers

A Local Controller is a node of its own: `EnrollCertificate` addressed to it - not to a station
behind it - is for its own certificates: the one it shows its CSMS (`LocalControllerCertificate`,
section 6.5), those its name servers are shown (`DNSClientCertificate`, section 6.4), the server
certificate its stations see, and the client certificates of the meters it reads
(`ModbusTLSClientCertificate`, the meters named by
their ids in `meters` of `modbus-tls`; Secure Modbus, section 9.7). One
addressed to a station behind it is forwarded like every other message, and so are the station's
`SignCertificate` and the CSMS's `CertificateSigned`.

### 7.3 The old trigger

A node that supports `EnrollCertificate` keeps answering `TriggerMessage` with
`SignChargingStationCertificate`, `SignV2GCertificate`, `SignV2G20Certificate` and
`CustomTrigger` `SignSSHKey`, as an `EnrollCertificate` of the corresponding type with no fields
beyond it: no `requestId`, the defaults of the type. `SignSSHKey:SFTP:<peer>:<login>` is the
`LogUploadSSHKey` or `FirmwareDownloadSSHKey` of that login - the same key (section 5.2). A CSMS learns that a node supports
`EnrollCertificate` from the Device Model (section 7.4) or from the response; a `NotImplemented`
`CALLERROR` sends it back to the trigger.

### 7.4 Device Model

In `SecurityCtrlr`:

| Variable | Type | Description |
|---|---|---|
| `EnrollableCertificateTypes` | MemberList, read only | The `certificateType`s the node enrolls. |
| `EnrollableKeyAlgorithms` | MemberList, read only | The key algorithms it can make (section 3.4). |
| `EnrollmentExtensions` | SequenceList, read only | The `@context`s it understands. |
| `MaxPendingEnrollments` | integer, read only | Section 8.3. |

In OCPP 1.6 the same as the read-only configuration keys `security.enrollableCertificateTypes`,
`security.enrollableKeyAlgorithms`, `security.enrollmentExtensions` and `security.maxPendingEnrollments`.
Where a node has no `SecurityCtrlr` of its own, the four variables make one.

## 8. Security considerations

### 8.1 Who may ask

`EnrollCertificate` creates a key, but grants nothing by itself: the certificate is what grants, and
it comes from the CSMS anyway. It belongs to the same right as `CertificateSigned` and
`InstallCertificate` - a security administrator's (white paper
[Connection Roles and Rights](../SecureConnections/ConnectionRolesAndRights.md)) - and not to the
`peer.successor` of a migration, which may only answer the node's own requests.

### 8.2 What the node keeps to itself

- The `commonName` of a `ChargingStationCertificate` is the station's identity, that of a
  `LocalControllerCertificate` the Local Controller's, and
  `organizationName` the `SecurityCtrlr.OrganizationName` (OCPP 2.1, use case A02). A request for any
  other is `Rejected` with `SubjectNotAllowed`: a CSMS cannot make a station ask for the identity of
  another station. The same holds for `LogUploadClientCertificate` and
  `FirmwareDownloadClientCertificate`, by which a file server tells stations apart, and for
  `DNSClientCertificate`, by which a name server does.
- The names of a `ServerCertificate` come from the CSMS, since only the operator knows them; the CA
  vouches for them, not the node.
- A `ModbusTLSClientCertificate` asks for exactly one role. `Admin` is asked for only by a CSMS
  holding the right to write to meters.

### 8.3 Many requests

Every accepted request makes a key. A node keeps at most `MaxPendingEnrollments` pending keys (the
reference implementation: 8), one per `certificateType` and target; a new request for the same type
and target discards the pending key it replaces, and a pending key without a certificate is
discarded after 7 days.

### 8.4 Logging

Every request, accepted or not, and every certificate taken or refused is written to the security
log with the CSMS that asked; a `ModbusTLSClientCertificate` also to the metrological log, as the
meters' roots are (Secure Modbus, section 9.2). The security event
`ReconfigurationOfSecurityParameters` is sent once a new identity is put to use.

## 9. Decisions

Decided by Achim on 2026-12-06, questions 9 and 10 as proposed.

| # | Question | Decided |
|---|---|---|
| 1 | Name of the message | `EnrollCertificate` - "enrollment" is the PKI term for a new key getting its certificate (RFC 7030 EST, SCEP), and it covers key-agreement keys and SSH keys, which have no CSR. Not `CreateCertificateSigningRequest` or `CreateCSR`. |
| 2 | CSR in the response, or afterwards in `SignCertificateRequest` | Afterwards (section 2, decision 1). |
| 3 | Extensions: JSON-LD objects with a `critical` flag | Yes, as chapter 4. |
| 4 | SSH keys under the same request (section 5.2) | Yes. |
| 5 | Who chooses the key algorithm | The CSMS may name one; the node refuses what it cannot make; left out, the kind of the certificate replaced. |
| 6 | Subject and names from the CSMS | Yes, except the `commonName` and `organizationName` of a `ChargingStationCertificate` (section 8.2). |
| 7 | Limits of pending keys | 8 per node, one per type and target, 7 days (section 8.3). |
| 8 | OCPP 1.6 | A native message, with `requestId` and `certificateType` added to `SignCertificate` and `CertificateSigned` (section 7.1). |
| 9 | Deprecation of the triggers | Kept and mapped (section 7.3); the Device Model says what is supported. |
| 10 | Right needed | That of `CertificateSigned` and `InstallCertificate` (section 8.1). |
| 11 | First use cases built | `ModbusTLSClientCertificate` (G4 of Secure Modbus), `ChargingStationCertificate`, `ServerCertificate` for the Local Controller's WebSocket server and the station's OCPP server door, `SSHKey`, and the four types of log and firmware servers (decision 12); `ClientCertificate` and `KeyAgreementCertificate` later. |
| 12 | Log and firmware servers | Added by Achim on 2026-12-06: `LogUploadClientCertificate` and `FirmwareDownloadClientCertificate` for `https://` and `ftps://`, `LogUploadSSHKey` and `FirmwareDownloadSSHKey` for `sftp://`, with the extension `file-server` (sections 5.1, 5.2, 6.3). |
| 13 | A certificate name servers alone are shown | Decided by Achim on 2026-12-27: a type of its own, `DNSClientCertificate`; asked for by the node before it runs out, and by the CSMS with `EnrollCertificate`; looked at while connections stand as well, for the `ChargingStationCertificate` too (section 6.4). |
| 14 | The certificate a Local Controller shows its CSMS | Decided by Achim on 2026-12-28: a type of its own, `LocalControllerCertificate`, and no `ChargingStationCertificate` where a CSMS does not know it (section 6.5). |
