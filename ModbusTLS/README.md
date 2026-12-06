# Modbus/TLS Client Configuration for Charging Stations and Local Controllers

**Version 0.1, Draft**, 2026-12-06

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/Modbus) (Modbus frames, SunSpec roles, role extension), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (certificate store, server pins, root groups, connections over WebSocket and SSH), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 2.x Device Model), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (the meters of a charging station), [OpenChargingCloud/ModbusTLSEnergyMeter](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter) (the meter end)

A charging station reads the energy meter of each of its EVSEs over **Modbus/TLS** (`mbaps`, TCP
port 802), as the *Modbus/TCP Security* specification of Modbus.org and the *Secure SunSpec Modbus*
specification define it, or over a WebSocket or an SSH connection that carries the same Modbus
frames. Both ends authenticate each other, and the meter decides **what** the station may do by a
**SunSpec role** that the station's TLS client certificate carries in an X.509 extension.

This paper is the **configuration reference** of that client. It says in one place what can be
configured, in the configuration file, on the web interface and in the OCPP 2.x Device Model, and
above all:

- **whom the station is to a meter**: its TLS client identities, the SunSpec role in each, and
  which identity is shown for reading and which for writing (sections 3 and 4);
- **whom the station believes a meter to be**: the name check, root CAs and groups of root CAs,
  certificate pins, root pins and key pins, what a mismatch leads to, and trust on first use
  (section 5);
- the same for a meter reached **over a WebSocket or over SSH**: host key pins, trust on first use
  with probation, and a role given to a login instead of a certificate (section 6);
- what a CSMS can configure **over OCPP** today, and what it cannot yet (sections 7 and 12).

The protocol itself, Modbus/TCP Security and the SunSpec requirements, is not repeated here; the
role extension is summarised in section 2 because everything else depends on it.


## Contents

1. [The meters of a charging station](#1-the-meters-of-a-charging-station)
2. [SunSpec roles in TLS client certificates](#2-sunspec-roles-in-tls-client-certificates)
3. [The station's identities](#3-the-stations-identities)
4. [Which identity is shown to a meter](#4-which-identity-is-shown-to-a-meter)
5. [Authenticating the meter over Modbus/TLS](#5-authenticating-the-meter-over-modbustls)
6. [Meters over a WebSocket or SSH](#6-meters-over-a-websocket-or-ssh)
7. [The OCPP 2.x Device Model: ModbusTLSClientController](#7-the-ocpp-2x-device-model-modbustlsclientcontroller)
8. [The meter end](#8-the-meter-end)
9. [Status, logs and evidence](#9-status-logs-and-evidence)
10. [Examples](#10-examples)
11. [Recommended profiles](#11-recommended-profiles)
12. [Implementation status and open points](#12-implementation-status-and-open-points)
13. [Relation to other white papers](#13-relation-to-other-white-papers)


## 1. The meters of a charging station

- **One meter per EVSE.** The section `meters` of the station's configuration file has an entry
  for each EVSE whose meter is read. An EVSE without an entry, or with an entry without a host, has
  no meter read.
- **One configuration, three views.** The section `meters` is what the station acts on. The
  **Meters** page of its web interface and the HTTP API (`/api/v1/configuration/meters`) read and
  write that section in the same shape, and the OCPP 2.x component `ModbusTLSClientController`
  (section 7) is mapped onto it. A change through any of them is a change of the file, checked by
  the same rules.
- **Changes take effect at once**, without a restart. A meter whose endpoint, pins or read identity
  changed is connected anew; a meter where only the write identity changed is left connected; the
  meters of the other EVSEs are not touched.
- **Identities are not configuration.** Private keys and certificates live in the node's
  certificate store (section 3). The section `meters` only says which identity of the store is shown
  to which meter, by its id.
- **Name resolution.** A meter given by host name is resolved through the node's own DNS client,
  never through the operating system ([DNS Client Configuration for
  OCPP](../SecureDNS/DNSClientConfiguration.md), section 1).
- **Each meter is read once a second** while the station runs; a meter that fails is tried again
  after five seconds.

What the meter is used for beyond reading - meter values sent to the CSMS, charging sessions signed
by the meter as OCMF documents - is outside this paper. It matters here only because signing a
session needs the **write identity** (section 4): beginning and ending a session at the meter is a
write.


## 2. SunSpec roles in TLS client certificates

Modbus/TCP Security carries the role of a client in an X.509 v3 extension of its certificate:

| | |
|---|---|
| OID | `1.3.6.1.4.1.50316.802.1` (Modbus.org's IANA Private Enterprise Number 50316, arc `802` for `mbaps`) |
| Encoding | one ASN.1 `UTF8String`; the whole string is one role |
| Criticality | non-critical |
| Roles per certificate | exactly one (SunSpecTCP-31) |
| Certificate without a role | every request is answered with Modbus exception `01` (SunSpecTCP-32) |

The *Secure SunSpec Modbus* specification makes four roles mandatory (SunSpecTCP-22). In escalating
order:

| Role | Read | Write commanded and autonomous functions | Write network and protection settings |
|---|:---:|:---:|:---:|
| `ReadOnlySunSpec` | yes | no | no |
| `GridServiceSunSpec` | yes | yes | no |
| `NetworkAdministratorSunSpec` | yes | yes | yes |
| `SuperAdministratorSunSpec` | yes | yes | yes, and everything else |

A meter may know further, vendor-specific or IEC 62351-8 roles (SunSpecTCP-23). The reference
implementation of the station only shows identities with one of the four mandatory roles; a
certificate with another role is not offered to a meter.

**One role per certificate means one identity per role.** A station that reads its meters and also
begins and ends signed sessions there needs two TLS client identities: one with
`ReadOnlySunSpec`, one with `GridServiceSunSpec`. Holding one identity with a high role and using
it for everything would give every reading connection the right to change the meter.


## 3. The station's identities

A TLS client identity for a meter is an ordinary **TLS identity** of the node's certificate store:
a certificate with its private key, kept with the intermediate CAs that came with it. It is a
meter identity when its certificate carries one of the four mandatory SunSpec roles.

### 3.1 Getting one into the store

| Way | How |
|---|---|
| **Signing request on the station** | The certificate page or `POST` to the node's certificate API, with the template `modbus-tls` ("Modbus/TLS client (SunSpec)") and the role. The station creates the key, which never leaves it, and a CSR that already carries the role extension. The CA has to **copy the extension into the certificate**; not every CA does that unasked. The signed certificate is then imported against the request, with its intermediates. |
| **Import** | A PKCS#12 file with certificate, key and intermediates, made elsewhere. |
| **Over OCPP** | Not possible yet (section 12, G4). |

The store keeps any number of identities, each with its validity, switched on or off. An identity
whose certificate is not valid now, or which is switched off, is not shown to any meter.

### 3.2 Intermediates

SunSpec expects a peer to send its whole chain. The station sends the intermediates kept with the
identity in the handshake, so that a meter that trusts only the root CA can build the path. Where
the client roots of the meter are issuing CAs rather than roots (section 8), this matters less, but
it costs nothing.

On Windows, SChannel builds the chain it sends from the machine's certificate stores and may ignore
what the program hands it; behaviour with intermediates is therefore verified on Linux.

### 3.3 What the Device Model shows

`ModbusTLSClientController.Identities` (the instance without a name) lists the identities of the
store that a meter can be shown, as `id=Role`, comma separated:

```
3f2a9c1d0b7e6a55=ReadOnlySunSpec,8c01e7b2d4a96f13=GridServiceSunSpec
```

It is read-only. The ids are what `ReadIdentity` and `WriteIdentity` of a meter name.


## 4. Which identity is shown to a meter

Each meter has two identities, chosen independently:

| Configuration file (`meters[].identities`) | OCPP 2.x (`ModbusTLSClientController[evse].`) | Empty means |
|---|---|---|
| `read` | `ReadIdentity` | the identity of the store with the **least role that may read** |
| `write` | `WriteIdentity` | **nothing is written** to this meter |

- **Reading without a configured identity** takes the identity with the lowest of the four roles in
  the order of section 2: `ReadOnlySunSpec` where there is one. *Caution:* where the store holds
  only an identity with a higher role, that one is taken. A station should therefore always hold a
  `ReadOnlySunSpec` identity, or name its read identity explicitly.
- **Writing is never guessed.** Without `write` the station writes nothing to the meter, and a meter
  that signs sessions signs none.
- **Checked when set.** An id that is not a TLS identity of the store, or whose certificate carries
  no mandatory SunSpec role, or that has no private key, is refused - on the page, in the API and
  in `SetVariables` alike.
- **Resolved at every connection.** The identity is read from the store anew for every connection,
  so a renewed certificate under the same id is used from the next connection on. When the store
  changes, a meter that had no usable identity, or whose certificate chained to no known root, is
  tried again at once.
- **Which role was used** is shown read-only as `ReadRole` and `WriteRole` (section 7).


## 5. Authenticating the meter over Modbus/TLS

The station judges a meter exactly as the node judges every server it connects to - time servers,
name servers, the CSMS - with the service name **`meter`**. The model and its names are shared with
[NTS Client Configuration for OCPP](../SecureTimeSync/NTSClientConfiguration.md) and
[DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md); only the place where it
is configured differs.

### 5.1 Three questions

At every handshake with a meter, in this order; a *no* to any of them ends the handshake:

1. **Is the certificate issued for the meter?** For the name or the IP address it is reached at.
   This check is never relaxed. A meter reached by its IP address needs that address as a *Subject
   Alternative Name* of its certificate.
2. **Does its chain end at a root the node trusts for meters?** See section 5.2.
3. **Is it a certificate, and a root, the meter is held to?** See section 5.3.

Pins, root groups and trust on first use only ever **narrow** what is believed. A meter with a
self-signed certificate is believed by importing that certificate as a TLS root for `meter`, not by
pinning it or by being the first to be asked.

Where a certificate of the chain names a CRL distribution point or an OCSP responder, revocation is
asked as well; a revoked certificate is refused as untrusted, and a responder that does not answer
in time is not held against the meter.

### 5.2 Root CAs and groups of root CAs

| Where a chain may end | Vouches for meters |
|---|---|
| A root CA of the operating system | yes, unless the meter names a root group |
| A TLS root of the node's store with the usage `meter` | yes |
| A TLS root of the node's store for another usage (`ocpp`, `dns`, `nts`, ...) | no |
| A TLS root of the node's store without a usage | yes, for every service, meters included |
| A TLS root of the node's store the meter is held to by a root pin | yes, for that meter, when it names no root group |

Meters usually come with a certificate of their manufacturer's or the operator's private PKI.
Import that root (or the issuing CA) into the store with the usage `meter`, so that it vouches for
meters and for nothing else.

**Groups of root CAs.** A root for meters marked `meterca-<group>` belongs to the group `<group>`. A
meter whose entry names `rootGroup` is anchored at the roots of that group **alone**: not at the
operating system, not at a root without a usage, not at a pinned root outside the group. Typical
groups are one per meter manufacturer, so that a certificate from manufacturer A's PKI is never
accepted for a meter of manufacturer B.

| Configuration file (`meters[]`) | OCPP 2.x | Limits |
|---|---|---|
| `rootGroup` | not yet (section 12, G1) | up to 24 letters, digits, `-` or `_` |

### 5.3 Pins

A meter can be held to

- **certificate pins**: the certificates it may show, any one of them (e.g. its current certificate
  and an announced successor); and/or
- **root pins**: the root CAs its chain may end at, any one of them.

Each pin is either the SHA-256 **fingerprint** of the whole certificate (64 hexadecimal digits,
with or without colons) or a **key pin**, the SHA-256 over the DER encoded *SubjectPublicKeyInfo*,
written `spki:` and 64 hexadecimal digits or `sha256//` and base64. A key pin survives a renewal of
the certificate as long as the key is kept.

| Configuration file (`meters[]`) | OCPP 2.x | Limits |
|---|---|---|
| `certificateFingerprint` or `certificateFingerprints` | not yet (section 12, G1) | up to 16 |
| `rootFingerprint` or `rootFingerprints` | not yet (section 12, G1) | up to 16 |

The port is part of what is pinned: two meters behind one address (`10.0.0.5:802` and
`10.0.0.5:803`) are two servers, each with its own pins and its own history.

**Root pins are usually the better choice** for a fleet: a meter's certificate may be renewed, its
root stays for years. A certificate pin is the right choice where each meter has a long-lived
device certificate that is never renewed in the field.

### 5.4 What a mismatch leads to

| Configuration file (`meters[]`) | Value | The meter |
|---|---|---|
| `onMismatch` | `Refuse` *(default)* | is not read; state `untrusted` |
| | `Record` | is read all the same; the mismatch goes into the security log and the metrological log |
| | `Accept` | is read all the same; the mismatch goes into the security log |

`Record` and `Accept` are meant for planned transitions, e.g. a meter exchanged in the field before
the new pin was configured. Questions 1 and 2 of section 5.1 are still asked.

### 5.5 Trust on first use

| Configuration file (`meters[]`) | Values |
|---|---|
| `trustOnFirstUse` | `None` *(default)*, `Root`, `Certificate` |

- `Root`: the fingerprint of the root that the chain of the **first believed** certificate ended at
  becomes a root pin of this meter.
- `Certificate`: the fingerprint of that certificate becomes a certificate pin.
- **Only from a believed certificate.** Nothing is learned from a certificate that fails question 1
  or 2. Where a pin of that kind is set already, nothing is learned.
- **Learned is configured.** The pin is written into the meter's entry of the section `meters`, as
  if somebody had typed it: shown on the Meters page, changed and removed there.
- **Bound to the endpoint.** A pin learned while the meter's entry was changed to another host or
  port is thrown away: what one meter showed says nothing about another.
- A page that was open while a pin was learned does not overwrite it when saved, unless it removes
  what it showed.

Trust on first use is useful at commissioning: the installer connects the meters, the station
learns each meter's certificate (or root), and from then on an exchanged meter or a device that
answers in its place is noticed. For an installation that must be traceable for metrology, the
learned pins should be checked against the meters' delivery documents afterwards.

### 5.6 Change detection

Independent of pins, the station remembers per meter (host and port) the certificate and root it
was last believed with, and since when, across restarts. A meter that shows another certificate
than before is logged, even where no pin forbids it.


## 6. Meters over a WebSocket or SSH

A meter can also be read over a connection of the node: Modbus/TCP frames over a WebSocket of the
subprotocol `modbus`, or over the SSH subsystem `modbus@open.charging.cloud`. The meter's entry
then names the connection's URL instead of a host and port:

```json
{ "evse": 2, "url": "ssh://cs001@10.0.0.6:2222", "unit": 1 }
```

The URL has to match a connection of the type **`EnergyMeter`** in the node's connection store.
That connection says how the station signs in and how it believes the meter; the meter's entry in
`meters` only says where it is read and with which unit address. **The TLS identities and SunSpec
roles of sections 3 and 4 do not apply here**: they are Modbus/TLS's alone.

| | `wss://` | `ssh://` |
|---|---|---|
| The station signs in with | a TLS client certificate (`certificateId`), a password or a time-based one-time password | its own Ed25519 SSH key, a password or a one-time password bound to the session |
| The meter is believed by | the server pins of section 5 (`pins`: certificate and root pins, `rootGroup`, `onMismatch`, `trustOnFirstUse`), or the key-pin mode with raw public keys and probation ([Key Pins and Raw Public Keys](../EVQITransport/RawPublicKeys.md)) | host key pins (`sshHostKey`, up to 16), `sshOnPinMismatch` (`Refuse`, `Record`, `Accept`) |
| Trust on first use | `trustOnFirstUse` as in section 5.5 | `sshTrustOnFirstUse`: `None`, `HostKey` (learned on probation until a signed pin set confirms it, `sshProbationTime`), `Ask` (written down, not believed until an administrator confirms it) |
| What the station may do | the SunSpec role the meter gives the **login** (section 8.2) | the same |

*Note:* a `wss://` meter connection is judged with the roots and root groups of the service `ocpp`
(`ocppca-<group>`), as every connection of the connection store, not with those of `meter`. See
section 12, G5.

Over `ws://` nothing is authenticated or encrypted; it is meant for a test bench only.

The connection store, its pins, keys and trust on first use are those of every connection of a
node and are described in [OCPP over SSH](../OCPP-over-SSH/README.md) and [Key Pins and Raw Public
Keys](../EVQITransport/RawPublicKeys.md). They are configured on the node's **Connections** page or
in its API, not over OCPP.


## 7. The OCPP 2.x Device Model: ModbusTLSClientController

The component `ModbusTLSClientController` has one instance without a name, for the station as a
whole, and **one instance per EVSE**, named by the EVSE id - whether a meter is read there or not,
so that a CSMS can begin reading one where none is.

### 7.1 The instance without a name

| Variable | Type | Access | Meaning |
|---|---|---|---|
| `Identities` | string | read only | The TLS identities this station can show a meter, comma separated, each as `id=SunSpecRole` (section 3.3). |
| `Meters` | string | read only | The EVSEs whose meters are read, by their ids, comma separated. |

### 7.2 The instance of an EVSE

| Variable | Type | Access | Meaning |
|---|---|---|---|
| `URL` | string, up to 300 | read/write | Where the meter is read: `mbaps://host:port` for Modbus/TLS, or `ws://`, `wss://`, `ssh://` for a connection of the station (section 6). Empty: no meter is read at this EVSE. |
| `Unit` | integer, 0..255 | read/write | The Modbus unit address the meter answers on; 1 by default. |
| `ReadIdentity` | string, up to 64 | read/write | The id of the TLS identity shown to read; empty for the identity with the least role that may read (section 4). |
| `WriteIdentity` | string, up to 64 | read/write | The id of the TLS identity shown to write; empty: nothing is written. |
| `ReadRole` | string | read only | The SunSpec role of the identity the meter is read with right now; empty where there is none. |
| `WriteRole` | string | read only | The SunSpec role of the identity the meter is written with right now; empty where there is none. |
| `State` | string | read only | `notRead`, `connecting`, `reading`, `noIdentity`, `untrusted`, `refused`, `unreachable`, `notSunSpec` or `failed`. |

- **All variables may be monitored.** A CSMS that sets a `Delta` monitor on `ReadRole`, `WriteRole`
  or `State` is told when a meter is read as somebody else, or stops being read.
- **A `SetVariables` request is applied as a whole.** The variables of one request are checked
  together and written into the configuration file at once; where one is refused, the others are
  answered `Rejected` with the reason `NotApplied`, and nothing is changed.
- `mbaps://` without a port means 802; `ssh://` 22; `wss://` 443; `ws://` 80.
- **Private keys never go over OCPP.** The CSMS only chooses which of the identities the station
  holds is shown to which meter.

### 7.3 What is not in the Device Model yet

The pins, root group, `onMismatch` and trust on first use of a meter (section 5), the meter's
certificate status, and the meter connections of section 6 are not reachable over OCPP 2.x, and
there are no OCPP 1.6 configuration keys for meters at all. Section 12 proposes the additions.


## 8. The meter end

What a station configures has to match what the meter accepts. This section summarises the meter
end as the reference implementation (*ModbusTLSEnergyMeter*) builds it; other SunSpec meters behave
alike as far as the specification requires.

### 8.1 Modbus/TLS

- **The meter's own certificate** is a TLS server identity of its certificate store, issued for the
  names and addresses it is reached at (question 1 of section 5.1). Of the identities for the
  listener that are switched on and valid, the one whose validity began last is shown, at every
  handshake, so that a renewal needs no restart. A listener may instead be given a **server key** of
  its own, for clients that pin a key rather than check a chain.
- **Client roots.** The meter accepts a client certificate issued by one of its **client roots**:
  more than one on purpose, so that a change of the issuing CA is no flag day. A client root is
  usually the issuing CA that signs client certificates and nothing else, not the root above it,
  which would let every device of that root in.
- **Roles.** The meter reads the role extension during the handshake and decides **every request**
  against it, before a byte reaches the device. A certificate without a role gets exception `01`
  for everything.
- **Evidence.** Denials and write accesses go into the meter's signed, hash-chained log.

### 8.2 WebSocket and SSH

- What connects is written down at the meter as a connection of the type **`MeterReader`**, one the
  other end makes. Nothing that is not written down gets in.
- Sign-in as at an OCPP station port: password, one-time password, TLS client certificate of an
  accepted chain or its key pin; over SSH a password, a one-time password bound to the session, or
  an SSH key.
- **The role is the group of the login.** Four login groups exist from the first start, named after
  the four SunSpec roles. A login in no such group gets exception `01`. The group is asked at every
  request, so moving a login to another group takes effect at its next request.

### 8.3 A meter in front of another meter

The reference meter can stand in front of any other SunSpec meter, over Modbus/TCP or Modbus/TLS
(its section `upstream`). Towards that meter it is a Modbus/TLS client with exactly the model of
this paper: an `identity` from its store with a SunSpec role (without one, the least that may
read), and `certificateFingerprint`, `rootFingerprint`, `trustOnFirstUse` and `onMismatch` with
roots of the usage `upstream`.


## 9. Status, logs and evidence

| Where | What |
|---|---|
| Meters page, `/api/v1/configuration/meters` | Per meter: the configured endpoint and identities, what it is held to (`heldTo`), the last judgement of its certificate with every step that refused it (`judgement`), and the certificate and root it is known with and since when (`known`). |
| `/api/v1/status/meters` | Per meter: the state, the TLS version and cipher suite agreed on, the certificate the meter showed, the SunSpec models found. |
| `ModbusTLSClientController[evse].State`, `ReadRole`, `WriteRole` | The same, reduced, for the CSMS (section 7). |
| Security log | Every refused handshake with its reason; every tolerated or recorded mismatch; every learned pin; every certificate change. |
| Metrological log | **Everything that is news about a meter's certificate**, whatever its pins say: the meter of an EVSE is what a charge is billed by, so who it was is evidence. |

**Not yet reported to the CSMS as security events** (section 12, G3).


## 10. Examples

### 10.1 The configuration file

Two EVSEs. EVSE 1 reads a meter over Modbus/TLS, anchored at the roots of manufacturer A, held to a
root learned at commissioning, read with a `ReadOnlySunSpec` identity and written with a
`GridServiceSunSpec` identity, which also lets it sign sessions. EVSE 2 reads its meter over SSH.

```json
"meters": [
  {
    "evse":            1,
    "host":            "meter1.station.local.example",
    "port":            802,
    "unit":            1,
    "identities":      { "read": "3f2a9c1d0b7e6a55", "write": "8c01e7b2d4a96f13" },
    "rootGroup":       "vendor-a",
    "trustOnFirstUse": "root",
    "onMismatch":      "Refuse",
    "tariffText":      "001;EUR;0;35;0;0",
    "evseId":          "DE*GEF*E0001*1"
  },
  {
    "evse":            2,
    "url":             "ssh://cs001@10.0.0.6:2222",
    "unit":            1
  }
]
```

After the first handshake with the meter of EVSE 1, its entry carries
`"rootFingerprint": "<64 hex digits>"` beside `"trustOnFirstUse": "root"`.

### 10.2 The same through OCPP 2.x

What OCPP can set today, for EVSE 1:

```json
{
  "setVariableData": [
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "URL" },           "attributeValue": "mbaps://meter1.station.local.example:802" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "Unit" },          "attributeValue": "1" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "ReadIdentity" },  "attributeValue": "3f2a9c1d0b7e6a55" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "WriteIdentity" }, "attributeValue": "8c01e7b2d4a96f13" }
  ]
}
```

The root group and trust on first use have to be set on the station's web interface or in its file
until G1 of section 12 is built.


## 11. Recommended profiles

| Profile | Identities | Meter authenticated by | Suits |
|---|---|---|---|
| **Private meter PKI** *(recommended)* | one `ReadOnlySunSpec` for reading, one `GridServiceSunSpec` for writing, both from the operator's PKI | root of the meter PKI imported with usage `meter`, a `rootGroup` per manufacturer, root pins | fleets; installations under metrological supervision |
| **Commissioning with TOFU** | as above | the manufacturer's root with usage `meter`, `trustOnFirstUse: Root` or `Certificate`, learned pins checked against the delivery documents | installations without a central PKI for meters |
| **Pinned device certificate** | as above | the meter's self-signed certificate imported as a TLS root for `meter`, plus a certificate pin | single installations, test benches |
| **SSH** | the station's SSH key, put into a login group `ReadOnlySunSpec` or `GridServiceSunSpec` at the meter | host key pins | private networks without any X.509 PKI |

In every profile:

- Never hold a `NetworkAdministratorSunSpec` or `SuperAdministratorSunSpec` identity on a station
  that does not need it; the station only reads and starts and stops sessions.
- Always name the read identity, or hold a `ReadOnlySunSpec` identity, so that reading never falls
  back to a stronger role (section 4).
- Keep the meter's client roots to issuing CAs that sign stations and nothing else (section 8.1).


## 12. Implementation status and open points

Built in the reference implementation, with tests: everything in sections 1 to 9, unless listed
here. The following are **not built yet** and are proposed for the next version of this paper.

**G1 - Server pins of a meter in the Device Model.** Proposed, as for name servers
(`DNSServerController`) and time servers, on `ModbusTLSClientController[evse]`:

| Variable | Access | Maps to |
|---|---|---|
| `CertificatePins` | read/write | `certificateFingerprint(s)`, comma separated, up to 16 |
| `RootPins` | read/write | `rootFingerprint(s)`, comma separated, up to 16 |
| `RootCAs` | read/write | `rootGroup` |
| `OnPinMismatch` | read/write | `onMismatch`: `Refuse`, `Record`, `Accept` |
| `TrustOnFirstUse` | read/write | `trustOnFirstUse`: `None`, `Root`, `Certificate` |
| `CertificateStatus` | read only | the verdict of the last handshake |
| `CertificateFingerprint`, `RootFingerprint`, `KnownSince` | read only | what the meter was last believed with |
| `Problem` | read only | `true` while the last handshake was refused |

A learned pin then changes `CertificatePins` or `RootPins` without a request of the CSMS, and is
reported once as `ReconfigurationOfSecurityParameters`.

**G2 - Installing meter roots over OCPP.** An `InstallCertificateRequest` with a new certificate
type `EnergyMeterRootCertificate` and an optional `certificateGroup`, stored with the usage `meter`
and marked `meterca-<group>`, as `NameServerRootCertificate` does for name servers.

**G3 - Security events.** The node's judgements of meter certificates are not yet forwarded to the
CSMS. Proposed, parallel to the name and time server events: `InvalidEnergyMeterCertificate`,
`EnergyMeterPinMismatchTolerated` and `EnergyMeterCertificateChanged`.

**G4 - Meter identities over OCPP.** A CSMS cannot yet have the station create a SunSpec client
identity. Proposed: `SignCertificateRequest` with a certificate type `ModbusTLSClientCertificate`
and the SunSpec role, producing a CSR with the role extension; `CertificateSignedRequest` returns
the certificate, which then appears in `Identities`. The CSMS's CA has to copy the role extension.

**G5 - Roots of meters over WebSocket.** A `wss://` meter connection is judged with the roots of
`ocpp`, not of `meter` (section 6). To decide: judge connections of the type `EnergyMeter` with the
service `meter`, so that one root group serves a meter whether it is read over Modbus/TLS or over a
WebSocket.

**G6 - OCPP 1.6.** No configuration keys for meters exist. Proposed, by EVSE id *n*:
`modbus.<n>.url`, `modbus.<n>.unit`, `modbus.<n>.readIdentity`, `modbus.<n>.writeIdentity`, read-only
`modbus.<n>.state` and `modbus.identities`, and with G1 `modbus.<n>.certificatePins`,
`modbus.<n>.rootPins`, `modbus.<n>.rootCAs`, `modbus.<n>.onPinMismatch`,
`modbus.<n>.trustOnFirstUse`.

**G7 - Local Controllers.** A Local Controller reads no meters over Modbus yet. A Local Controller
that reads the meter at a grid connection point needs the same model with instances named by meter
rather than by EVSE; the component `ModbusTLSClientController` and the section `meters` are
proposed to be reused with a meter id as instance.

**G8 - Meter connections over OCPP.** The `EnergyMeter` connections of section 6 are configured
only on the node's Connections page and in its API.

**Where the code is**

- Station: [`ChargingStation.Meters.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/ChargingStation.Meters.cs)
  (identities, judgement, trust on first use),
  [`ChargingStation.MeterComponents.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/ChargingStation.MeterComponents.cs)
  (the Device Model), [`MetersConfiguration.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/Configuration/MetersConfiguration.cs),
  [`Meters/`](https://github.com/OpenChargingCloud/ChargingStation/tree/master/ChargingStation/Meters)
  (endpoint, Modbus/TLS connection, SunSpec discovery).
- OCPP: [`ModbusTLSClientController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/ModbusTLSClientController.cs) in WWCP_OCPP.
- Node: [`ServerPins.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/ServerPins.cs),
  [`TrustOnFirstUse.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/TrustOnFirstUse.cs),
  [`CertificateRequestProfile.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Certificates/CertificateRequestProfile.cs) (template `modbus-tls`),
  [`WWCPNode.Meters.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Connecting/WWCPNode.Meters.cs) (meters over WebSocket and SSH) in WWCP_Node.
- Roles: [`Hermod/Modbus/SunSpec`](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/Modbus/SunSpec).


## 13. Relation to other white papers

- [DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md) and
  [NTS Client Configuration for OCPP](../SecureTimeSync/NTSClientConfiguration.md): the same server
  pins, root groups, `OnPinMismatch` and trust on first use for name servers and time servers; G1
  to G3 follow their Device Model.
- [EVQI Transport](../EVQITransport/README.md), section 6.1: the SunSpec role extension as the model
  for EVQI's own role extension, which uses an OID of its own.
- [Key Pins and Raw Public Keys](../EVQITransport/RawPublicKeys.md) and
  [OCPP over SSH](../OCPP-over-SSH/README.md): the connection store, key pins, SSH host key pins and
  trust on first use with probation, which meters over a WebSocket or SSH inherit.
- [TLS Client/Server Configuration for OCPP v2.x](../TLSConfiguration/README.md): TLS settings in
  general.
- [Secure Time Synchronization](../SecureTimeSync/README.md), section on energy meters: why secure
  time, and therefore authenticated transport, has to reach the meter as well.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
