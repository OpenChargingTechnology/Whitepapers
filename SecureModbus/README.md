# Secure Modbus for Charging Stations and Local Controllers

**Version 0.3**, 2026-12-15

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/Modbus) (Modbus frames, SunSpec roles, role extension), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (certificate store, server pins, root groups, connections over WebSocket and SSH), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 2.x Device Model), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (the meters of a charging station), [OpenChargingCloud/ModbusTLSEnergyMeter](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter) (the meter end)

A charging station reads the energy meter of each of its EVSEs over Modbus. Plain Modbus/TCP
authenticates nobody and encrypts nothing, which no longer suffices for a meter a charge is billed
by: the EU Radio Equipment Directive and the Cyber Resilience Act ask for authenticated and
encrypted communication, and secure time synchronization has to reach the meter as well
([Secure Time Synchronization](../SecureTimeSync/README.md)). This directory describes the secure
ways a station reads its meters, and how each is configured:

| Paper | What it covers |
|---|---|
| **Secure Modbus** (this paper) | the transports side by side, plain Modbus/TCP and Modbus over a WebSocket, the meters of a station, the OCPP 2.x Device Model `ModbusTLSClientController`, status and evidence, examples, recommended profiles, and the decisions taken for what is not built yet |
| [Modbus/TLS](ModbusTLS.md) | SunSpec roles in TLS client certificates, the station's client identities, which one reads and which one writes, and how a meter is authenticated: root CAs, root groups, certificate, root and key pins, trust on first use |
| [Modbus over SSH](ModbusSSH.md) | the SSH subsystem `modbus@open.charging.cloud`, how the station signs in, host key pins and trust on first use with probation, and a role given to a login instead of a certificate |
| [QueryModbus](QueryModbus.md) | a diagnostic request of a CSMS: the station sends one Modbus read or write to the meter of an EVSE as it talks to it, or signed in deliberately otherwise, and reports what came back (built in the reference implementation) |
| [Signed Charging Sessions](SignedSessions.md) | how a station tells its meter that a session begins, ends, and that the tariff changes in between - now or at a given moment -, the session model 64900, and the one OCMF document the meter signs for it, with a reading at every change of the tariff (draft; built in the reference meter) |

The papers are a **configuration reference** of what is built in the reference implementation,
plus the decisions taken on 2026-12-06 for what is not built yet (section 9).


## Contents

1. [Transports](#1-transports)
2. [The meters of a charging station](#2-the-meters-of-a-charging-station)
3. [Plain Modbus/TCP](#3-plain-modbustcp)
4. [Modbus over a WebSocket](#4-modbus-over-a-websocket)
5. [The OCPP 2.x Device Model: ModbusTLSClientController](#5-the-ocpp-2x-device-model-modbustlsclientcontroller)
6. [Status, logs and evidence](#6-status-logs-and-evidence)
7. [Examples](#7-examples)
8. [Recommended profiles](#8-recommended-profiles)
9. [Implementation status and decisions](#9-implementation-status-and-decisions)
10. [Relation to other white papers](#10-relation-to-other-white-papers)


## 1. Transports

| Transport | URL in the station's configuration | Port | The meter is believed by | What the station may do is decided by |
|---|---|---|---|---|
| Modbus/TCP | - (not read by the station; see section 3) | 502 | nothing | nothing |
| **Modbus/TLS** (`mbaps`) | `mbaps://host:port`, or `host` and `port` | 802 | its X.509 certificate: name, root CAs, pins ([Modbus/TLS](ModbusTLS.md), section 4) | the **SunSpec role in the station's client certificate** ([Modbus/TLS](ModbusTLS.md), section 1) |
| Modbus over a **WebSocket** | `wss://host:port/...` (`ws://` for a test bench) | the meter's WebSocket port | its X.509 certificate, as for Modbus/TLS (section 4) | the **SunSpec role of the login's group** at the meter (section 4.3) |
| **Modbus over SSH** | `ssh://user@host:port` | 22 by default | its SSH host key: pins, trust on first use ([Modbus over SSH](ModbusSSH.md), section 3) | the **SunSpec role of the login's group** at the meter ([Modbus over SSH](ModbusSSH.md), section 4) |

On every transport the same Modbus/TCP frames are exchanged, and the meter takes the same decision
per request against the same four SunSpec roles. Only how the two ends authenticate each other, and
where the role comes from, differs.


## 2. The meters of a charging station

- **One meter per EVSE.** The section `meters` of the station's configuration file has an entry
  for each EVSE whose meter is read. An EVSE without an entry, or with an entry without a host or
  URL, has no meter read.
- **One configuration, three views.** The section `meters` is what the station acts on. The
  **Meters** page of its web interface and the HTTP API (`/api/v1/configuration/meters`) read and
  write that section in the same shape, and the OCPP 2.x component `ModbusTLSClientController`
  (section 5) is mapped onto it. A change through any of them is a change of the file, checked by
  the same rules.
- **Changes take effect at once**, without a restart. A meter whose endpoint, pins or read identity
  changed is connected anew; a meter where only the write identity changed is left connected; the
  meters of the other EVSEs are not touched.
- **Identities are not configuration.** Private keys and certificates live in the node's
  certificate store ([Modbus/TLS](ModbusTLS.md), section 2). The section `meters` only says which
  identity of the store is shown to which meter, by its id.
- **Name resolution.** A meter given by host name is resolved through the node's own DNS client,
  never through the operating system ([DNS Client Configuration for
  OCPP](../SecureDNS/DNSClientConfiguration.md), section 1).
- **Each meter is read once a second** while the station runs; a meter that fails is tried again
  after five seconds.

What the meter is used for beyond reading - meter values sent to the CSMS, charging sessions signed
by the meter as OCMF documents - is outside these papers, but for the commands that begin, end and
cut a signed session ([Signed Charging Sessions](SignedSessions.md)). It matters here only because signing a
session needs the **write identity** ([Modbus/TLS](ModbusTLS.md), section 3): beginning and ending a
session at the meter is a write.

An entry of the section `meters` (fields of Modbus/TLS in [Modbus/TLS](ModbusTLS.md)):

| Field | Meaning |
|---|---|
| `evse` | the EVSE whose meter it is |
| `host`, `port` | where a Modbus/TLS meter is reached; port 802 by default |
| `url` | instead of `host` and `port`: `mbaps://`, `ws://`, `wss://` or `ssh://` |
| `unit` | the Modbus unit address; 1 by default |
| `identities.read`, `identities.write` | the TLS client identities shown over Modbus/TLS |
| `certificateFingerprint(s)`, `rootFingerprint(s)`, `rootGroup`, `onMismatch`, `trustOnFirstUse` | what a Modbus/TLS meter's certificate is held to |
| `tariffText`, `evseId` | what a meter that signs sessions signs them with (OCMF `TT`, `CI`) |


## 3. Plain Modbus/TCP

Plain Modbus/TCP (port 502) has no authentication, no encryption and no roles: whoever reaches the
port may read and write every register the device lets anybody write.

- **The station does not read meters over plain Modbus/TCP.** Its meters are read over Modbus/TLS,
  a WebSocket or SSH.
- **A meter may speak it towards another meter.** The reference meter can stand in front of any
  other SunSpec meter, over plain Modbus/TCP or over Modbus/TLS ([Modbus/TLS](ModbusTLS.md),
  section 5.2). Plain Modbus/TCP is then meant for a meter behind it on a cable of its own, not on a
  network.
- **`ws://`**, Modbus over a WebSocket without TLS, is as unprotected as plain Modbus/TCP and is
  meant for a test bench only.


## 4. Modbus over a WebSocket

### 4.1 A connection of the node

A meter can be read over a connection of the node: Modbus/TCP frames over a WebSocket of the
subprotocol `modbus` (or over SSH, [Modbus over SSH](ModbusSSH.md)). The meter's entry then names
the connection's URL instead of a host and port:

```json
{ "evse": 3, "url": "wss://meter3.station.local.example:8443/modbus", "unit": 1 }
```

The URL has to match a connection of the type **`EnergyMeter`** in the node's connection store.
That connection says how the station signs in and how it believes the meter; the meter's entry in
`meters` only says where it is read and with which unit address. **The TLS client identities and
SunSpec roles of [Modbus/TLS](ModbusTLS.md) do not apply here**: what the station may do is the
role the meter gives its login (section 4.3).

### 4.2 The station's end

| | `wss://` |
|---|---|
| The station signs in with | a TLS client certificate (`certificateId`), a password or a time-based one-time password |
| The meter is believed by | the server pins of [Modbus/TLS](ModbusTLS.md), section 4 (`pins`: certificate and root pins, `rootGroup`, `onMismatch`, `trustOnFirstUse`), or the key-pin mode with raw public keys and probation ([Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md)) |
| Trust on first use | `trustOnFirstUse` as in [Modbus/TLS](ModbusTLS.md), section 4.5 |

A `wss://` meter connection is judged with the roots and root groups of the service `meter`
(`meterca-<group>`), as a meter read over Modbus/TLS is, not with those of `ocpp` (section 9.5).

The connection store, its pins, keys and trust on first use are those of every connection of a
node and are described in [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md). As
built, they are configured on the node's **Connections** page or in its API, not over OCPP; it has
been decided to configure the connection of a meter through `ModbusTLSClientController` as well
(section 9.8).

### 4.3 The meter's end: roles by login group

The same for a WebSocket and for SSH:

- What connects is written down at the meter as a connection of the type **`MeterReader`**, one the
  other end makes. Nothing that is not written down gets in, whatever it signs in with.
- Sign-in as at an OCPP station port: a password, a one-time password, a TLS client certificate of
  an accepted chain or its key pin; over SSH a password, a one-time password bound to the session,
  or an SSH key.
- **The role is the group of the login.** Four login groups exist from the first start, named after
  the four SunSpec roles. A login in no such group gets exception `01` for everything, as a
  certificate without a role does. The group is asked at every request, so moving a login to
  another group takes effect at its next request.
- The decision itself is that of the meter's Modbus/TLS frontend: the same policy, the same log.


## 5. The OCPP 2.x Device Model: ModbusTLSClientController

The component `ModbusTLSClientController` has one instance without a name, for the station as a
whole, and **one instance per EVSE**, named by the EVSE id - whether a meter is read there or not,
so that a CSMS can begin reading one where none is. It is named after Modbus/TLS but covers every
transport of section 1.

### 5.1 The instance without a name

| Variable | Type | Access | Meaning |
|---|---|---|---|
| `Identities` | string | read only | The TLS identities this station can show a meter, comma separated, each as `id=SunSpecRole` ([Modbus/TLS](ModbusTLS.md), section 2.3). |
| `Meters` | string | read only | The EVSEs whose meters are read, by their ids, comma separated. |

### 5.2 The instance of an EVSE

| Variable | Type | Access | Meaning |
|---|---|---|---|
| `URL` | string, up to 300 | read/write | Where the meter is read: `mbaps://host:port` for Modbus/TLS, or `ws://`, `wss://`, `ssh://` for a connection of the station (section 4, [Modbus over SSH](ModbusSSH.md)). Empty: no meter is read at this EVSE. |
| `Unit` | integer, 0..255 | read/write | The Modbus unit address the meter answers on; 1 by default. |
| `ReadIdentity` | string, up to 64 | read/write | The id of the TLS identity shown to read; empty for the identity with the least role that may read ([Modbus/TLS](ModbusTLS.md), section 3). |
| `WriteIdentity` | string, up to 64 | read/write | The id of the TLS identity shown to write; empty: nothing is written. |
| `ReadRole` | string | read only | The SunSpec role of the identity the meter is read with right now; empty where there is none. |
| `WriteRole` | string | read only | The SunSpec role of the identity the meter is written with right now; empty where there is none. |
| `State` | string | read only | `notRead`, `connecting`, `reading`, `noIdentity`, `untrusted`, `refused`, `unreachable`, `notSunSpec` or `failed`. A meter whose last reading no longer counts (`ReadingTimeout`) is `unreachable`. |
| `Purpose` | OptionList | read/write | What the meter is read for beside being shown: `GridConnection`, `Generation` or `Other`, the default (section 9.7.3). |
| `ReadingTimeout` | integer, 1..3600 s | read/write | How long the meter's last reading counts without a new one; empty for three read intervals and the five seconds of a timeout. |
| `PowerImported` | decimal, W | read only | The real power drawn through the meter at its last reading; 0 while power flows back. |
| `PowerExported` | decimal, W | read only | The real power flowing back through the meter at its last reading; 0 while power is drawn. |
| `EnergyImported` | decimal, Wh | read only | The energy the meter counted drawn, at its last reading. |
| `EnergyExported` | decimal, Wh | read only | The energy the meter counted flowing back, at its last reading. |
| `ReadAt` | dateTime | read only | When the reading the four values are of was read. |

- **All variables may be monitored.** A CSMS that sets a `Delta` monitor on `ReadRole`, `WriteRole`
  or `State` is told when a meter is read as somebody else, or stops being read; one that sets an
  `UpperThreshold` on `PowerImported` is told when the meter reads more.
- **The readings are empty without a reading that counts**: while no meter is read, and while the
  last reading is older than `ReadingTimeout`.
- **A `SetVariables` request is applied as a whole.** The variables of one request are checked
  together and written into the configuration file at once; where one is refused, the others are
  answered `Rejected` with the reason `NotApplied`, and nothing is changed.
- `mbaps://` without a port means 802; `ssh://` 22; `wss://` 443; `ws://` 80.
- **Private keys never go over OCPP.** The CSMS only chooses which of the identities the station
  holds is shown to which meter.

### 5.3 What is not in the Device Model yet

The pins, root group, `onMismatch` and trust on first use of a meter, and the meter's certificate
status, are in the Device Model (section 9.1), and so are the meter connections of section 4 and of
[Modbus over SSH](ModbusSSH.md) - their logins, credentials, client identities and SSH host keys
(section 9.8). OCPP 1.6 has all of them as the configuration keys `meters.<n>.*` (section 9.6).


## 6. Status, logs and evidence

| Where | What |
|---|---|
| Meters page, `/api/v1/configuration/meters` | Per meter: the configured endpoint and identities, what it is held to (`heldTo`), the last judgement of its certificate with every step that refused it (`judgement`), and the certificate and root it is known with and since when (`known`). |
| `/api/v1/status/meters` | Per meter: the state, the TLS version and cipher suite agreed on, the certificate the meter showed, the SunSpec models found. |
| `ModbusTLSClientController[evse].State`, `ReadRole`, `WriteRole`, `CertificateStatus`, `CertificateFingerprint`, `RootFingerprint`, `KnownSince`, `Problem` | The same, reduced, for the CSMS (sections 5 and 9.1). |
| Security events | `InvalidEnergyMeterCertificate`, `EnergyMeterPinMismatchTolerated`, `EnergyMeterCertificateChanged`, and `ReconfigurationOfSecurityParameters` for a learned pin, to the CSMS (section 9.3). |
| Security log | Every refused handshake with its reason; every tolerated or recorded mismatch; every learned pin; every certificate change. |
| Metrological log | **Everything that is news about a meter's certificate**, over Modbus/TLS or `wss://`, whatever its pins say: the meter of an EVSE is what a charge is billed by, so who it was is evidence. |


## 7. Examples

### 7.1 The configuration file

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

### 7.2 The same through OCPP 2.x

For EVSE 1:

```json
{
  "setVariableData": [
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "URL" },             "attributeValue": "mbaps://meter1.station.local.example:802" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "Unit" },            "attributeValue": "1" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "ReadIdentity" },    "attributeValue": "3f2a9c1d0b7e6a55" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "WriteIdentity" },   "attributeValue": "8c01e7b2d4a96f13" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "RootCAs" },         "attributeValue": "vendor-a" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "TrustOnFirstUse" }, "attributeValue": "Root" },
    { "component": { "name": "ModbusTLSClientController", "instance": "1" },
      "variable":  { "name": "OnPinMismatch" },   "attributeValue": "Refuse" }
  ]
}
```

After the first handshake, `RootPins` and `RootFingerprint` read the root the meter's chain ended
at, and the CSMS has been told so once as `ReconfigurationOfSecurityParameters`.


## 8. Recommended profiles

| Profile | Transport | The station is | The meter is authenticated by | Suits |
|---|---|---|---|---|
| **Private meter PKI** *(recommended)* | Modbus/TLS | one `ReadOnlySunSpec` identity for reading, one `GridServiceSunSpec` identity for writing, both from the operator's PKI | root of the meter PKI imported with usage `meter`, a `rootGroup` per manufacturer, root pins | fleets; installations under metrological supervision |
| **Commissioning with TOFU** | Modbus/TLS | as above | the manufacturer's root with usage `meter`, `trustOnFirstUse: Root` or `Certificate`, learned pins checked against the delivery documents | installations without a central PKI for meters |
| **Pinned device certificate** | Modbus/TLS | as above | the meter's self-signed certificate imported as a TLS root for `meter`, plus a certificate pin | single installations, test benches |
| **SSH** | Modbus over SSH | the station's SSH key, put into the login group `ReadOnlySunSpec` or `GridServiceSunSpec` at the meter | host key pins | private networks without any X.509 PKI |

In every profile:

- Never hold a `NetworkAdministratorSunSpec` or `SuperAdministratorSunSpec` identity or login on a
  station that does not need it; the station only reads and starts and stops sessions.
- Always name the read identity, or hold a `ReadOnlySunSpec` identity, so that reading never falls
  back to a stronger role ([Modbus/TLS](ModbusTLS.md), section 3).
- Keep the meter's client roots to issuing CAs that sign stations and nothing else
  ([Modbus/TLS](ModbusTLS.md), section 5.1).


## 9. Implementation status and decisions

Built in the reference implementation, with tests: everything in sections 1 to 8, in
[Modbus/TLS](ModbusTLS.md) and in [Modbus over SSH](ModbusSSH.md), unless listed here. The
following were **decided on 2026-12-06**. G1, G2, G3, G5 and G8 are **built** (WWCP_Node
2ace4f1, 5312ee5, 72fbcd96a639bdc5a757c02bca9b0a6434baf367 and 40615740cb2011839d7dfaa956867e3c3e158d60, WWCP_OCPP fa6df4c5, a9d19898c27dabc68c433bb81002858eb9d37331 and bbefe4d2db8d388c329dc8dc6f3bee7f18bf073b, ChargingStation
300b29b, 78b8b70, 2882bc88b184558624a4ab95f82af202869fe84d and a876b954667dcb460266a506a65f2295fdcea86c); G4 is **built** with `EnrollCertificate` (WWCP_OCPP 2ac82dcd612eb1aa166441c99d46dbd952f981fa, ChargingStation 58ebdde1ca9632ae606be5d4d4254a6bd6f284a5); of G7, the meter reader shared by every kind of node (section 9.7) is **built** (WWCP_Node
849a95ac327022306964f2cfa9e4995ae83fec13, ChargingStation dd6cab36e523a9e77e712068280f0893bddc77ba); G6 is **built** (WWCP_OCPP
69fe459c13307df8bd110c29bc5c47e0793b0376, ChargingStation e9657ce24067ad13d997d9cc1ed90c93a499ed33); of
G7b, what every kind of node shares - a purpose and a reading timeout per meter, the readings as
variables, a meter named by its id in QueryModbus - is **built** (WWCP_Node 0513fbad279f77498f88f421e437db305dce14a4, WWCP_OCPP
b863661a27ad1dfa3b3732e121a97ce70e787d1b, ChargingStation 2d9f5df065f5583288c981b48cbb201e5162ea09); the Local Controller's own part of G7b is **built** as well (section
9.7.4); what it reads its meters for, and what was decided for it on 2026-12-11, are in section 9.7.

### 9.1 G1 - Server pins and certificate status of a meter in the Device Model

*Built.* As for name servers (`DNSServerController`) and time servers,
`ModbusTLSClientController[evse]` has:

| Variable | Access | Maps to |
|---|---|---|
| `CertificatePins` | read/write | `certificateFingerprint(s)`, comma separated, up to 16 |
| `RootPins` | read/write | `rootFingerprint(s)`, comma separated, up to 16 |
| `RootCAs` | read/write | `rootGroup` |
| `OnPinMismatch` | read/write | `onMismatch`: `Refuse`, `Record`, `Accept` |
| `TrustOnFirstUse` | read/write | `trustOnFirstUse`: `None`, `Root`, `Certificate` |
| `CertificateStatus` | read only | the verdict of the last handshake: `Accepted`, `Recorded`, `Tolerated`, `PinMismatch`, `Untrusted`, `WrongName`, `NoCertificate`; empty before the first |
| `CertificateFingerprint` | read only | the certificate the meter showed at the last handshake |
| `RootFingerprint` | read only | the root its chain ended at |
| `KnownSince` | read only | since when the meter is believed with its current certificate |
| `Problem` | read only | `true` while the last handshake was refused; meant to be monitored |

- They apply to the TLS of the meter, whichever it is: for `mbaps://` they map onto the meter's
  entry in `meters`, for `wss://` onto the `pins` of its `EnergyMeter` connection (see G5 and G8).
  A meter read over `ws://` or `ssh://` has no certificate to hold: setting them is refused, and a
  connection in the key-pin mode is held to its keys, not to these.
- Whatever the configuration file would refuse is refused here as well, and then nothing of the
  request is written.
- `OnPinMismatch` is only allowed for a meter that is held to a pin or learns one.
- A learned pin changes `CertificatePins` or `RootPins` without a request of the CSMS, and is
  reported once as `ReconfigurationOfSecurityParameters`, naming the meter and the pin. Every
  other change the CSMS did not make is reported the same way, naming the EVSE and who made it: on
  the meters page or on the Connections page for the connection of a meter read over `wss://`
  (`by web:<login>`), or by hand in a file (`by file`). A change made over OCPP is not reported
  back.
- **Changes in a file.** The station keeps what it last held each meter to beside its
  configuration file (`meters-held-to.json`). A meter held to something else is reported as the
  file's at the next start, when a save on the meters page or over OCPP takes the configuration
  file over, and, for the file of the connections, on `systemctl reload`, which reads the
  connections again. Only a meter that is still the same server is reported: one read somewhere
  else now is another meter. A first start reports nothing.
- A CSMS that wants to pin a meter it has not pinned yet reads `CertificateFingerprint` or
  `RootFingerprint` and writes it back as a pin.

### 9.2 G2 - Installing meter roots over OCPP

*Built.* `InstallCertificateRequest` takes the new certificate type
**`EnergyMeterRootCertificate`**, with an optional `certificateGroup`, parallel to
`NameServerRootCertificate` and `NetworkTimeRootCertificate` - in OCPP 2.x, and in OCPP 1.6 by
the security extension:

- The root is stored as a TLS root with the usage `meter`; with a group it is also marked
  `meterca-<group>`, which `RootCAs` (G1) names. Every installation and deletion is written into
  the metrological log with the CSMS that asked: these roots decide which meters a charge is
  billed by.
- `GetInstalledCertificateIds` lists it under that type, together with the roots kept for every
  use. `DeleteCertificate` removes it only where no configured meter would lose its trust: what
  each meter showed at its last TLS handshake is judged again without a connection, as if the
  root were gone, and a meter believed now that would not be believed then keeps the root -
  `Failed` with the reason code `EnergyMeterUntrusted`, naming the meter ("EVSE 1
  (10.0.0.5:802)"). Another root of the same name and key vouches as well. This is the check the
  roots of the legal time get ([NTS Client Configuration](../SecureTimeSync/NTSClientConfiguration.md),
  section 8), without a quorum: one meter is enough.
- A meter not connected to since the start owes nothing to a root: what it would show is not
  known, and a deletion is not refused on a guess. A root kept for every use is not deleted for the
  meters alone (`ForEveryUse`); one kept for another service as well loses `meter` and its marks
  and stays for that. A certificate listed under several types - a root of meters and of time
  servers - is deleted from all of them, as `DeleteCertificate` names a certificate, not a type.
- Once a root is gone - deleted, switched off, or no longer for `meter` - a meter that would no
  longer be believed with what it showed is connected anew and judged against the store as it is
  then: over Modbus/TLS by the station, over `wss://` by the node.
- *Not built:* the certificate page does not ask the meters before a root is deleted or changed
  there; the meter is connected anew afterwards, and refused.
- The **client roots of a meter** ([Modbus/TLS](ModbusTLS.md), section 5.1) are the meter's business, not the station's, and are
  not part of this.

### 9.3 G3 - Security events

*Built*, for OCPP 2.x and 1.6. The node's judgements of meter certificates (service `meter`) are
forwarded to the CSMS, parallel to the events of name servers and time servers:

| Event | When |
|---|---|
| `InvalidEnergyMeterCertificate` | a meter's certificate was refused: wrong name, untrusted, revoked, or a pin mismatch with `OnPinMismatch = Refuse` |
| `EnergyMeterPinMismatchTolerated` | a pin mismatch was let through by `Record` or `Accept` |
| `EnergyMeterCertificateChanged` | a meter showed another certificate than it was believed with before |

The tech info names the EVSE, the meter (host and port), the outcome and the fingerprints of the
certificate and root, as for the other servers. Each event is sent once per news, not again for
the same verdict at the next connection; a meter read once a second must not flood the CSMS. Over
`ssh://` the host key events of the connection store apply (G8).

### 9.4 G4 - Meter identities over OCPP

A CSMS has the station create a SunSpec client identity with **`EnrollCertificate`**, a generic
request for every key a station or Local Controller holds, specified in
[Certificate Enrollment over OCPP](../CertificateEnrollment/README.md) (decided by Achim on
2026-12-06, built in WWCP_OCPP 2ac82dcd612eb1aa166441c99d46dbd952f981fa and ChargingStation 58ebdde1ca9632ae606be5d4d4254a6bd6f284a5):

- `EnrollCertificateRequest` with the certificate type **`ModbusTLSClientCertificate`** and the
  critical extension `modbus-tls`: the SunSpec role (one of the four mandatory roles of
  [Modbus/TLS](ModbusTLS.md), section 1), the EVSEs whose meters will use it, and whether it
  becomes their `ReadIdentity`, their `WriteIdentity` or both. The response names the id the
  identity will have.
- The station creates the key, which never leaves it, and a CSR with the role extension, as the
  template `modbus-tls` makes it, and sends it in `SignCertificateRequest` with the same type and
  `requestId`.
- `CertificateSignedRequest` with that type and `requestId` returns the certificate and its
  intermediates. The station takes it only when the certificate carries the role extension with the
  role that was asked for; a CA that dropped the extension is answered `Rejected`
  (`MissingExtension`).
- The new identity then appears in `Identities`; the meters named take it once it is valid, and a
  meter that refuses it goes back to the identity it had.
- Renewal is a new request for the same role and meters, with `replaces` naming the identity before.

### 9.5 G5 - Roots of meters over WebSocket

*Built.* A connection of the type `EnergyMeter` is judged with the service **`meter`**, not `ocpp`: its
chain has to end at a root of the usage `meter`, and its `rootGroup` names a group `meterca-<group>`.
One root group then serves a meter whether it is read over Modbus/TLS or over a WebSocket, and a
root installed for the CSMS never vouches for a meter. The service is chosen per connection type in
WWCP_Node; every other type stays with `ocpp` (`csms` at a Local Controller). What is news about
such a connection's certificate is written to the metrological log, as for Modbus/TLS.

### 9.6 G6 - OCPP 1.6 configuration keys

One key per EVSE *n* and variable, as `ntske.<g>.aead` is written:

| Key | Access | OCPP 2.x |
|---|---|---|
| `meters.identities` | read only | `Identities` |
| `meters.<n>.url` | read/write | `URL` |
| `meters.<n>.unit` | read/write | `Unit` |
| `meters.<n>.readIdentity`, `meters.<n>.writeIdentity` | read/write | `ReadIdentity`, `WriteIdentity` |
| `meters.<n>.certificatePins`, `meters.<n>.rootPins` | read/write | `CertificatePins`, `RootPins` |
| `meters.<n>.rootCAs` | read/write | `RootCAs` |
| `meters.<n>.onPinMismatch`, `meters.<n>.trustOnFirstUse` | read/write | `OnPinMismatch`, `TrustOnFirstUse` |
| `meters.<n>.state`, `meters.<n>.readRole`, `meters.<n>.writeRole` | read only | `State`, `ReadRole`, `WriteRole` |
| `meters.<n>.certificateStatus`, `meters.<n>.certificateFingerprint`, `meters.<n>.rootFingerprint` | read only | the same |
| `meters.<n>.login`, `meters.<n>.password`, `meters.<n>.totpSecret`, `meters.<n>.clientIdentity` | as in G8 | G8 |
| `meters.<n>.sshHostKeyPins`, `meters.<n>.sshTrustOnFirstUse`, `meters.<n>.sshOnPinMismatch` | read/write | G8 |

Write-only keys are accepted by `ChangeConfiguration`; `GetConfiguration` lists them without a value.
Setting several keys of one meter one after another is not atomic in OCPP 1.6; each change is
checked against the meter's configuration as it stands, and a meter is connected anew after each.
The root CAs of G2 come over OCPP 1.6 by the security extension's `InstallCertificate` with the same
certificate type. The security events of G3 are sent as `SecurityEventNotification`.

*Built* (WWCP_OCPP 69fe459c, ChargingStation e9657ce2). The keys are made in WWCP_OCPP_Node
(`ModbusTLSClientKeys16`) from any source of `ModbusTLSClientController`, so they are a meter
id's as well as an EVSE's (section 9.7):

- **A key per variable of the meter's instance**, named as the variable with a small first word
  (`URL` is `url`, `RootCAs` `rootCAs`, `TOTPSecret` `totpSecret`, `SSHHostKeyPins`
  `sshHostKeyPins`), with the variable's access. So there are also the keys the table above does
  not list: `sshProbationTime`, and, read only, `problem`, `knownSince`, `sshClientPublicKey`,
  `sshHostKeyFingerprint`, `sshHostKeyAwaiting` and `connectionStatus`.
- **A change is one SetVariables entry** of the meter's instance: checked against the variable's
  type and limits, then handed to the station as OCPP 2.x hands it, with the same checks against the
  file. A key of an EVSE the station does not have, or of no variable, is `NotSupported`; a read-only
  key and `meters.identities` are `Rejected`.
- **The policy of signed messages** judges the keys `meters.*` as variables of
  `ModbusTLSClientController`, as it judges them in OCPP 2.x.
- **The 500 characters of OCPP 1.6.** `GetConfiguration` cuts a value at 500 characters, so more
  than seven pins of 64 hex digits (nine in the form `SHA256:...`) are read in full only over
  OCPP 2.x or on the page. Setting them is not limited this way.

### 9.7 G7 - Local Controllers

A Local Controller reads meters as well: the meter at the grid connection point of a charging pool,
the meter of a building or of a photovoltaic system behind the same connection, or a sub-meter of a
group of stations. It reads them with **the same configuration model and the same code** as a
station, and reads them **only to count**.

#### 9.7.1 What is shared (built)

- **The reader.** Achim decided on 2026-12-06, in place of the decision of 2026-10-20 that the
  station's meter code stays the station's, that reading a meter - the connection, SunSpec
  discovery, the readings, the identity a meter is shown and the judgement of its certificate - is
  WWCP_Node's, and that the station keeps its sessions, its signing and its EVSEs on top of it.
  Built in WWCP_Node 849a95ac: `MeterReader`, read by an id (the EVSE's number at a station),
  `MeterSettings`, how an entry of the section `meters` says a meter is read, and the identity and
  the judgement in the node; the station's `EVSEMeter` is a `MeterReader` that begins and ends
  signed sessions (ChargingStation dd6cab36).
- **The configuration.** The section `meters` of a Local Controller has an entry per meter, named by
  a **meter id** (`"id": "grid-1"`) instead of an EVSE. Everything else - endpoint or URL, unit,
  identities with SunSpec roles, server pins, root groups `meterca-<group>`, trust on first use, the
  meter connections of section 4 and of [Modbus over SSH](ModbusSSH.md) - is the same, under the
  same names.
- **OCPP.** The component `ModbusTLSClientController` has an instance per meter id, and the keys of
  OCPP 1.6 (G6) are made from any source of it, so a meter id's are `meters.grid-1.url` and so on.
  G1 to G6 and G8 hold for a Local Controller's meters as they hold for a station's.
- **What a Local Controller does not have**: charging sessions, OCMF documents, `tariffText` and
  `evseId`. A write identity is configured only where something has to be written to the meter.

#### 9.7.2 What a Local Controller reads its meters for

Achim named four uses on 2026-12-06. The second, the third and the fourth are built (section 9.7.4);
the first is a concept of its own (decision 2).

1. **Local load management, where it is switched on.** The Local Controller holds the charging
   pool to what its grid connection allows: the grid connection's own limit, and the lowest
   `IMPORT_CAPACITY_LIMIT` (and `EXPORT_CAPACITY_LIMIT`) in force of the grid operator's OpenADR 3
   events. Today it reads these events, keeps the limits, shows them and reports on each event,
   but steers nothing. The meter at the grid connection point says how much the pool draws in
   fact, including what other loads behind the same connection draw, which the charging stations
   cannot know. What is left for charging is the limit less what the rest draws; the Local
   Controller tells the stations below how much each of them may draw.
2. **Readings to the CSMS, when the CSMS asks for them.** Not a stream of meter values, but an
   answer: what a meter reads now, and, where the CSMS sets a monitor, when a reading crosses a
   threshold.
3. **The web page.** A *Meters* page as a station has: per meter, where and as whom it is read, its
   state, the judgement of its certificate, and its readings.
4. **Maybe the grid operator, over OpenADR.** The Local Controller's report on an event now says
   only which limits it took from it. It could say as well what the grid connection drew in each
   interval, measured by the meter at the grid connection point.

#### 9.7.3 Decisions (G7b)

Achim decided all eight on 2026-12-11, as recommended except the sixth: the Local Controller gets a
*Meters* page of its own. All are built (section 9.7.4): what every kind of node shares of them - the
first, the third, the fourth and the seventh - first for a station, then the Local Controller's own
part - its meters, its page, the reports of the fifth.

1. **Which meter counts for what.** *Decided:* a `purpose` per entry of `meters`:
   `gridConnection` (the meter at the grid connection point: load management and OpenADR use it),
   `generation` (a photovoltaic system or storage behind the connection, shown and reported), or
   `other` (shown only, the default). Several `gridConnection` meters are added up, for a pool
   with several feeds.
2. **Is load management part of G7b?** It is a feature of its own - what the pool is held to, how
   the power is shared among the EVSEs, what a station that does not answer gets - and needs more
   than a meter. *Decided:* G7b reads the meters and makes their readings available (to the
   page, the CSMS and OpenADR); load management gets a concept of its own that takes the
   readings of the `gridConnection` meters as its input.
3. **How the CSMS reads a meter.** *Decided:* read-only variables of
   `ModbusTLSClientController[<meter>]` with the readings - power and energy imported and
   exported, each with the time it was read - so that a CSMS reads them with GetVariables and sets
   monitors on them as on any variable, and a station's meters have them as well. Not
   `MeterValuesRequest`: its `evseId` cannot name a meter of a Local Controller, and `evseId` 0
   already means a station's own main meter.
4. **A meter that cannot be read.** Once load management uses a meter, a meter that stops answering
   must not let the pool draw more than it may. *Decided:* after a configurable time without a
   reading, the readings say so (State `unreachable`, no value), and whatever uses them falls back
   to what it would assume without a meter; the fallback itself belongs to the load management
   concept (question 2).
5. **What goes to the grid operator.** *Decided:* the measured import and export of the
   `gridConnection` meters, per interval of the event, in the report on the event - only where the
   event's report descriptors ask for it, so that nothing is sent that the grid operator did not
   ask for.
6. **The page.** The station's *Meters* page knows EVSEs. *Decided:* the Local Controller gets a
   *Meters* page of its own, by meter id; the station keeps its page as it is. (Recommended was one
   page of the node in WWCP_Node for both.)
7. **QueryModbus at a Local Controller.** [QueryModbus](QueryModbus.md) names a meter by `evse`.
   *Decided:* an optional `meter`, the meter id, beside it; a request names one of the two, a
   station takes either, a Local Controller only `meter`.
8. **Writing.** *Decided:* a Local Controller writes nothing to its meters by itself, so its
   meters have no write identity unless one is configured. A Local Controller has no transactions,
   so a write by QueryModbus is answered as at a station outside a transaction: the meter decides,
   by the role of the identity it is shown.

#### 9.7.4 What is built of G7b

*Built for every kind of node, and at a station* (2026-12-11): WWCP_Node [0513fbad](https://github.com/OpenChargingCloud/WWCP_Node/commit/0513fbad279f77498f88f421e437db305dce14a4), WWCP_OCPP [b863661a](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/b863661a27ad1dfa3b3732e121a97ce70e787d1b),
ChargingStation [2d9f5df0](https://github.com/OpenChargingCloud/ChargingStation/commit/2d9f5df065f5583288c981b48cbb201e5162ea09).

- **The settings.** `MeterSettings` has a `Purpose` - `"purpose"` in an entry of `meters`:
  `gridConnection`, `generation` or `other`, read in any case and written only where it is not
  `other` - and a `ReadingTimeout`, `"readingTimeout"` in seconds, 1 to 3600. A change of the
  purpose alone leaves the meter being read as it is; a change of the timeout reads it anew.
- **A meter that cannot be read.** A `MeterReader` whose last reading is older than its timeout -
  by default three read intervals and the five seconds of a timeout, as before - is `unreachable`
  and has no reading, whatever its reading loop is waiting for, until it is read again.
- **The variables** of section 5.2: `Purpose` and `ReadingTimeout` read/write, `PowerImported`,
  `PowerExported`, `EnergyImported`, `EnergyExported` and `ReadAt` read only, with their units,
  so that a CSMS monitors them as any variable. OCPP 1.6 has them as `meters.<n>.purpose`,
  `meters.<n>.readingTimeout`, `meters.<n>.powerImported` and so on (G6); the readings are
  read-only keys there as well.
- **At a station.** A purpose or a timeout set over OCPP goes into the meter's entry of the file,
  and stays where an entry is saved without them. The *Meters* page has both - "Read for" and
  "A reading counts for", empty for the station's own time, which the page is given - and shows
  under "How it goes" when the meter was read and its power and energy, imported and exported, as
  long as that reading counts; one that no longer counts says only when it was read
  (ChargingStation [766bd302](https://github.com/OpenChargingCloud/ChargingStation/commit/766bd302174c60b76b781d8ad40614dd953233a3)).
  A station's meter ids are the numbers of its EVSEs.
- **QueryModbus** takes `meter` beside `evse` (`evseId`), one of the two
  ([QueryModbus](QueryModbus.md), sections 1, 4 and 5); the command lines of the CSMS and the central
  system take `meter:<id>` in place of the EVSE.
- **Tests.** WWCP_Node `MeterReaderTests` (the settings read and written, a reading that no longer
  counts), WWCP_OCPP `QueryModbusTests` of the TestKit and the requests of 1.6 with `meter`,
  ChargingStation `MeterTests.Readings` (the readings as variables, read only; a purpose kept where
  an entry is saved without it; the page's purpose and timeout; `unreachable` between two
  readings; a meter named by its id), and the *Meters* page's own tests in its frontend.

*Built at a Local Controller* (2026-12-11): WWCP_Node [9086f3ce](https://github.com/OpenChargingCloud/WWCP_Node/commit/9086f3ce42ed22e7e558a36fb256dbc65d8389b6), WWCP_OCPP [a4416c09](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/a4416c0917866f2663d67188c5aa60d48f6b8560),
ChargingStation [06e2a1a7](https://github.com/OpenChargingCloud/ChargingStation/commit/06e2a1a726ed2887d648892c11a59c0cf3e73b78), LocalController [f9075aa2](https://github.com/OpenChargingCloud/LocalController/commit/f9075aa27ca2cc1e5a171ad1c9b385fa87710182).

- **A node's meters by id.** What a station did with the meter of an EVSE - reading it, the identity
  it is shown, the judgement of its certificate, trust on first use, the changes of its pins told
  to the CSMS, its entry as a page shows and saves it - is WWCP_Node's, and its Device Model, its
  connections of G8 and QueryModbus are WWCP_OCPP_Node's, for any node that reads meters. A node
  says which meters it reads, by id, and how an entry of its is saved; ids are compared without
  regard to case. A station's ids are the numbers of its EVSEs, and it keeps its sessions, its
  signing, its tariff and its EVSE ids; a Local Controller's are the ids of its section `meters`.
  There is no copy of the meter code in the Local Controller.
- **The section `meters`.** An entry per meter, named by `"id"`: a letter or a digit, then
  letters, digits, `-` and `_`, at most 36 characters; at most 32 meters. Every other member is a
  station's, under the same names; `evse`, `tariffText` and `evseId` are refused, as is an entry
  without a host and a second entry of an id in any case. A meter has no write identity unless one
  is configured (decision 8).
- **The Device Model** of the Local Controller's own node has `ModbusTLSClientController` per meter
  id, with the variables of G1, G4, G8 and section 5.2; a meter added or taken out adds or takes out
  its instance.
- **QueryModbus** names a meter of a Local Controller by `meter` only: `evse` is answered
  `UnknownEVSE` ("its meters are named by their ids"), an id it does not read `NoMeter`; a Local
  Controller that reads no meter says so. The TestKit's `ANodeThatReadsNoMeterSaysSo` holds for
  every node that has no place for a meter.
- **The HTTP API**: `GET`/`PUT /configuration/meters` (an entry without a host takes the meter out),
  `GET /status/meters`, `POST /meters/modbus` (a Modbus request or a QueryModbus by `meter`),
  under an access resource `meters` of its own: `read`, `edit`, and `run` for a write by hand;
  administrators' unless the file gives it to others; the CPO's role reads it.
- **The page.** *Meters* has a tab per meter id and one to add a meter; per meter how it is read
  (host, port, unit, the identities shown to read and to write, what it is read for, how long a
  reading counts, its pins), how it goes, and a Modbus client; "Stop reading it" takes the meter
  out. What the station's page and the Local Controller's show alike - the readings, the state, what
  a Modbus request or a QueryModbus came to - is WWCP_Node's frontend, `src/meters.ts`.
- **The meters' identities by `EnrollCertificate`** (LocalController [f030bcbc](https://github.com/OpenChargingCloud/LocalController/commit/f030bcbc36aea78f3159b2a1931d49a5bd88e135)). A CSMS
  has the Local Controller make the key of a `ModbusTLSClientCertificate` (section 9.4, G4) and names
  the meters that take it by their ids, in `meters` of the extension `modbus-tls`; `evses` is
  refused, a meter it does not read too. Once `CertificateSigned` has brought the certificate, with
  the role asked for, the meters named read, write or do both with it from its start on, and their
  entries keep it. The Local Controller asks for the certificate over OCPP 2.1, its only uplink.
- **The reports to the grid operator** (decision 5). Where a report descriptor of an event asks for
  `USAGE` or `DEMAND` of past intervals (`Historical`, `ReportIntervals` `INTERVALS`), the
  report on the event says, per interval, what the `gridConnection` meters drew together:
  `USAGE` the energy - imported less exported, so that an interval the site fed in is negative -
  in kWh unless the descriptor asks for Wh or MWh, `DEMAND` the mean power over the interval in kW
  unless it asks for W or MW; reading type `DIRECT_READ`. Both come from the meters' energy
  registers, the first and the last reading in the interval. `StartInterval`, `NumIntervals`,
  `Frequency` and `Repeat` decide when a report is due and which intervals it covers; it is sent at
  the next poll after its last interval, asked for then. An interval is reported only where every
  `gridConnection` meter was read in it at least twice; one that was not is left out, not guessed.
  What is measured is kept in memory: after a restart the intervals after it are measured, and
  nothing is sent twice. A report the VTN refuses (4xx, other than 401, 408 and 429) is logged and
  not sent again; a descriptor that asks for what is to come, for sub-intervals, or in another unit
  is not answered, and the log says so once.
- **Tests.** LocalController `MeterTests` (a meter added by its id, read and kept under it; one
  without a host taken out; what is no meter of a Local Controller refused; the Device Model's
  instances; QueryModbus by `meter` only; the page's routes) and `MetersFromTheFileTests`,
  `GridConnectionReportsTests` against a stand-in VTN and a meter on the bench (what was drawn,
  reported per interval where asked; nothing unasked or without a `gridConnection` meter), the
  access tests of the resource `meters`, the Local Controller's page tests, and WWCP_Node's of
  `src/meters.ts`; `MeterEnrollmentTests` (a meter's certificate enrolled and the meter read with
  it; a certificate without the role refused and the key kept waiting; what its meters cannot take
  refused; a refused signing request takes the key away; `SecurityCtrlr` says what it enrolls).

### 9.8 G8 - Meter connections over OCPP

*Built.* The `EnergyMeter` connection of a meter read over `ws://`, `wss://` or `ssh://` is configured
through `ModbusTLSClientController[evse]` as well:

| Variable | Access | Meaning |
|---|---|---|
| `Login` | read/write | the name the station signs in with over a WebSocket; over SSH the user name of `URL` |
| `Password` | write only | the password (HTTP Basic Authentication or SSH); empty takes it away |
| `TOTPSecret` | write only | the shared secret of time-based one-time passwords; empty takes it away |
| `ClientIdentity` | read/write | over `wss://`: the id of the TLS identity shown as client certificate; empty for none |
| `SSHHostKeyPins` | read/write | the host keys the meter may show, comma separated, up to 16 |
| `SSHTrustOnFirstUse` | read/write | `None`, `HostKey` (learned, on probation until a signed pin set confirms it), `Ask` (written down, not believed until confirmed) |
| `SSHOnPinMismatch` | read/write | `Refuse`, `Record`, `Accept` |
| `SSHProbationTime` | read/write | seconds a host key learned on first use waits for confirmation |
| `SSHClientPublicKey` | read only | the station's own key, in the `authorized_keys` format of OpenSSH, to be entered at the meter |
| `SSHHostKeyFingerprint` | read only | the host key the meter showed at the last connection |
| `SSHHostKeyAwaiting` | read only | a host key written down under `Ask`, waiting to be confirmed |
| `ConnectionStatus` | read only | whether the connection is up, and over what: `WebSocket`, `WebSocket TLS`, `SSH`; empty where it is down |

- **Over `wss://`** the TLS of the connection is held to the variables of G1, judged with the service
  `meter` (G5); `ClientIdentity` is an ordinary TLS identity, not a SunSpec one: what the station may
  do there is the role of its login's group at the meter (section 4.3).
- **A URL without a connection creates one.** Setting `URL` to a `ws://`, `wss://` or `ssh://` URL
  for which no `EnergyMeter` connection exists creates it in the connection store, together with the
  other variables of the same request. A connection that no meter names any more is switched off,
  not deleted; the connection store's own page removes it.
- **Several EVSEs, one connection.** Two EVSEs whose meters sit behind one device at one URL share
  one connection; a change of its variables through either instance changes it for both, and the
  request is answered with that.
- **Confirming a host key** under `Ask` is writing it into `SSHHostKeyPins`, as an administrator on
  the page does.
- **Host key events** are those of the connection to a CSMS, sent as the station's own: a refused
  host key and a mismatch let through by `Record` as `InvalidCsmsHostKey`, a host key learned on
  first use as `CsmsHostKeyLearned`, one written down under `Ask` as
  `CsmsHostKeyAwaitingConfirmation`, and a meter without strict key exchange as
  `InvalidSSHAlgorithms`; each once for the same news, however often the meter is tried. There is
  no event of its own for a changed host key: a host key that matches no pin is one of the above.
- **Credentials of the meter's own.** A password and a one-time password secret are not set
  together, and over a WebSocket the connection proves itself one way, not two - credentials or a
  client certificate. Credentials another connection shares are not changed: the meter gets its
  own, and its own that it no longer needs are removed. A changed secret connects the meter anew.
- **Pointing a meter at a switched-off connection** switches it on again.
- *Not built:* a probation clock for host keys of meters learned on first use (they are written
  down, not confirmed or dropped after `SSHProbationTime`). The OCPP 1.6 keys are those of
  section 9.6.
- `Password` and `TOTPSecret` are `WriteOnly`: they are never read back, and the Device Model page
  shows them to no one.

### 9.9 Where the code is

- Station: [`ChargingStation.Meters.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/ChargingStation.Meters.cs)
  (the meter of each EVSE),
  [`ChargingStation.MeterComponents.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/ChargingStation.MeterComponents.cs)
  (an EVSE's meter as a CSMS sets it, G1), [`MetersConfiguration.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/Configuration/MetersConfiguration.cs),
  [`Meters/`](https://github.com/OpenChargingCloud/ChargingStation/tree/master/ChargingStation/Meters)
  (`EVSEMeter`, the signed sessions on top of the shared reader),
  [`ChargingStation.MeterQueries.cs`](https://github.com/OpenChargingCloud/ChargingStation/blob/master/ChargingStation/ChargingStation.MeterQueries.cs)
  (QueryModbus, a meter by its EVSE or its id).
- Local Controller: [`LocalController.Meters.cs`](https://github.com/OpenChargingCloud/LocalController/blob/master/LocalController/LocalController.Meters.cs) (its meters by id),
  [`MetersConfiguration.cs`](https://github.com/OpenChargingCloud/LocalController/blob/master/LocalController/Configuration/MetersConfiguration.cs),
  [`LCHTTPAPI.Meters.cs`](https://github.com/OpenChargingCloud/LocalController/blob/master/LocalController/HTTPAPI/LCHTTPAPI.Meters.cs),
  [`LocalController.OpenADRMeasured.cs`](https://github.com/OpenChargingCloud/LocalController/blob/master/LocalController/LocalController.OpenADRMeasured.cs) (the reports of decision 5),
  [`pages/meters.ts`](https://github.com/OpenChargingCloud/LocalController/blob/master/LocalController/Frontend/src/pages/meters.ts).
- OCPP: [`OCPPServingNode.MeterComponents.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/Serving/OCPPServingNode.MeterComponents.cs) (the Device Model of a node's meters, G1),
  [`OCPPServingNode.MeterConnections.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/Serving/OCPPServingNode.MeterConnections.cs) (the meter connections, G8),
  [`OCPPServingNode.MeterQueries.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/Serving/OCPPServingNode.MeterQueries.cs) (QueryModbus),
  [`ModbusTLSClientController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/ModbusTLSClientController.cs),
  [`DeviceModelBridge.Events.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/DeviceModelBridge.Events.cs)
  (the security events of G3),
  [`MeterRootCertificates.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/MeterRootCertificates.cs)
  (`EnergyMeterRootCertificate`, G2),
  [`ModbusTLSClientKeys16.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/ModbusTLSClientKeys16.cs)
  (the keys of OCPP 1.6, G6) in WWCP_OCPP.
- Node: [`WWCPNode.NodeMeters.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Modbus/WWCPNode.NodeMeters.cs) (a node's meters by id: identities, judgement, trust on first use),
  [`WWCPNode.MeterPinChanges.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Modbus/WWCPNode.MeterPinChanges.cs) (changes told to the CSMS, G1),
  [`WWCPNode.MeterEntries.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Modbus/WWCPNode.MeterEntries.cs) (an entry as a page shows and saves it),
  [`meters.ts`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/Frontend/src/meters.ts) (what every node's *Meters* page shows alike),
  [`ServerPins.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/ServerPins.cs),
  [`TrustOnFirstUse.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/TrustOnFirstUse.cs),
  [`CertificateRequestProfile.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Certificates/CertificateRequestProfile.cs) (template `modbus-tls`),
  [`WWCPNode.Meters.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Connecting/WWCPNode.Meters.cs) (meters over WebSocket and SSH, their host key events, G8),
  [`WWCPNode.Hooks.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Connecting/WWCPNode.Hooks.cs) (`CertificateUsageOf`, G5),
  [`WWCPNode.MeterRoots.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Connecting/WWCPNode.MeterRoots.cs) (which meters a root is kept for, G2),
  [`ConnectionStore.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Connections/ConnectionStore.cs) (`TrySetPins` and `OnServerPinsChanged`, G1 over `wss://`),
  [`ModbusWireNames.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Modbus/ModbusWireNames.cs) (subprotocol and SSH subsystem),
  [`Modbus/`](https://github.com/OpenChargingCloud/WWCP_Node/tree/master/WWCP_Node/Modbus) (the shared reader of G7:
  `MeterReader`, `MeterSettings`, endpoint, Modbus/TLS connection, SunSpec discovery, the identity
  a meter is shown and the judgement of its certificate) in WWCP_Node.
- Roles: [`Hermod/Modbus/SunSpec`](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/Modbus/SunSpec).
- The meter: [`ModbusTLSEnergyMeter.MeterReaders.cs`](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter/blob/master/ModbusTLSEnergyMeter/ModbusTLSEnergyMeter.MeterReaders.cs) (readers over WebSocket and SSH, login groups).


## 10. Relation to other white papers

- [Signed Charging Sessions](SignedSessions.md): the session model 64900 and its commands - start,
  stop and a reading at a change of the tariff - which need the write identity of section 2.
- [QueryModbus](QueryModbus.md): the diagnostic request with which a CSMS has a station ask its
  meter, over the transports, identities and connections of this directory.
- [Modbus/TLS](ModbusTLS.md) and [Modbus over SSH](ModbusSSH.md): the two secure transports of
  this directory in detail.
- [DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md) and
  [NTS Client Configuration for OCPP](../SecureTimeSync/NTSClientConfiguration.md): the same server
  pins, root groups, `OnPinMismatch` and trust on first use for name servers and time servers;
  sections 9.1 to 9.3 follow their Device Model, root certificate types and security events.
- [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 6.1: the SunSpec role extension as the model
  for EVQI's own role extension, which uses an OID of its own.
- [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md) and
  [OCPP over SSH](../SecureConnections/SSH-Transport.md): the connection store, key pins, SSH host key pins and
  trust on first use with probation, which meters over a WebSocket or SSH inherit.
- [TLS Client/Server Configuration for OCPP v2.x](../TLSConfiguration/README.md): TLS settings in
  general.
- [Secure Time Synchronization](../SecureTimeSync/README.md), section on energy meters: why secure
  time, and therefore authenticated transport, has to reach the meter as well.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
