# Modbus/TLS: SunSpec Roles, Client Identities and Meter Authentication

**Version 0.2, Draft**, 2026-12-06

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · part of [Secure Modbus](README.md) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/Modbus/SunSpec) (SunSpec roles, role extension), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (certificate store, server pins, root groups), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (the meters of a charging station), [OpenChargingCloud/ModbusTLSEnergyMeter](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter) (the meter end)

A charging station reads the energy meter of each of its EVSEs over **Modbus/TLS** (`mbaps`, TCP
port 802), as the *Modbus/TCP Security* specification of Modbus.org and the *Secure SunSpec Modbus*
specification define it. Both ends authenticate each other by X.509 certificates, and the meter
decides **what** the station may do by a **SunSpec role** that the station's TLS client certificate
carries in an extension.

This paper says how that is configured:

- **whom the station is to a meter**: its TLS client identities, the SunSpec role in each, and
  which identity is shown for reading and which for writing (sections 1 to 3);
- **whom the station believes a meter to be**: the name check, root CAs and groups of root CAs,
  certificate pins, root pins and key pins, what a mismatch leads to, and trust on first use
  (section 4);
- what the meter end expects (section 5).

The meters of a station in general, the OCPP 2.x Device Model, status, examples, profiles and the
decisions for what is not built yet are in [Secure Modbus](README.md); Modbus over SSH is in
[Modbus over SSH](ModbusSSH.md).


## Contents

1. [SunSpec roles in TLS client certificates](#1-sunspec-roles-in-tls-client-certificates)
2. [The station's identities](#2-the-stations-identities)
3. [Which identity is shown to a meter](#3-which-identity-is-shown-to-a-meter)
4. [Authenticating the meter](#4-authenticating-the-meter)
5. [The meter end](#5-the-meter-end)
6. [Relation to other white papers](#6-relation-to-other-white-papers)


## 1. SunSpec roles in TLS client certificates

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


## 2. The station's identities

A TLS client identity for a meter is an ordinary **TLS identity** of the node's certificate store:
a certificate with its private key, kept with the intermediate CAs that came with it. It is a
meter identity when its certificate carries one of the four mandatory SunSpec roles.

### 2.1 Getting one into the store

| Way | How |
|---|---|
| **Signing request on the station** | The certificate page or `POST` to the node's certificate API, with the template `modbus-tls` ("Modbus/TLS client (SunSpec)") and the role. The station creates the key, which never leaves it, and a CSR that already carries the role extension. The CA has to **copy the extension into the certificate**; not every CA does that unasked. The signed certificate is then imported against the request, with its intermediates. |
| **Import** | A PKCS#12 file with certificate, key and intermediates, made elsewhere. |
| **Over OCPP** | Decided, not built yet: `EnrollCertificateRequest` with the certificate type `ModbusTLSClientCertificate` and the role in the extension `modbus-tls` ([Secure Modbus](README.md), section 9.4; [Certificate Enrollment over OCPP](../CertificateEnrollment/README.md)). |

The store keeps any number of identities, each with its validity, switched on or off. An identity
whose certificate is not valid now, or which is switched off, is not shown to any meter.

### 2.2 Intermediates

SunSpec expects a peer to send its whole chain. The station sends the intermediates kept with the
identity in the handshake, so that a meter that trusts only the root CA can build the path. Where
the client roots of the meter are issuing CAs rather than roots (section 5.1), this matters less,
but it costs nothing.

On Windows, SChannel builds the chain it sends from the machine's certificate stores and may ignore
what the program hands it; behaviour with intermediates is therefore verified on Linux.

### 2.3 What the Device Model shows

`ModbusTLSClientController.Identities` (the instance without a name) lists the identities of the
store that a meter can be shown, as `id=Role`, comma separated:

```
3f2a9c1d0b7e6a55=ReadOnlySunSpec,8c01e7b2d4a96f13=GridServiceSunSpec
```

It is read-only. The ids are what `ReadIdentity` and `WriteIdentity` of a meter name.


## 3. Which identity is shown to a meter

Each meter has two identities, chosen independently:

| Configuration file (`meters[].identities`) | OCPP 2.x (`ModbusTLSClientController[evse].`) | Empty means |
|---|---|---|
| `read` | `ReadIdentity` | the identity of the store with the **least role that may read** |
| `write` | `WriteIdentity` | **nothing is written** to this meter |

- **Reading without a configured identity** takes the identity with the lowest of the four roles in
  the order of section 1: `ReadOnlySunSpec` where there is one. *Caution:* where the store holds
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
- **Which role was used** is shown read-only as `ReadRole` and `WriteRole` ([Secure
  Modbus](README.md), section 5).

These identities are Modbus/TLS's alone. Over a WebSocket or SSH the station signs in as its
connection says, and the meter gives the login a role ([Secure Modbus](README.md), section 4.3).


## 4. Authenticating the meter

The station judges a meter exactly as the node judges every server it connects to - time servers,
name servers, the CSMS - with the service name **`meter`**. The model and its names are shared with
[NTS Client Configuration for OCPP](../SecureTimeSync/NTSClientConfiguration.md) and
[DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md); only the place where it
is configured differs.

### 4.1 Three questions

At every handshake with a meter, in this order; a *no* to any of them ends the handshake:

1. **Is the certificate issued for the meter?** For the name or the IP address it is reached at.
   This check is never relaxed. A meter reached by its IP address needs that address as a *Subject
   Alternative Name* of its certificate.
2. **Does its chain end at a root the node trusts for meters?** See section 4.2.
3. **Is it a certificate, and a root, the meter is held to?** See section 4.3.

Pins, root groups and trust on first use only ever **narrow** what is believed. A meter with a
self-signed certificate is believed by importing that certificate as a TLS root for `meter`, not by
pinning it or by being the first to be asked.

Where a certificate of the chain names a CRL distribution point or an OCSP responder, revocation is
asked as well; a revoked certificate is refused as untrusted, and a responder that does not answer
in time is not held against the meter.

### 4.2 Root CAs and groups of root CAs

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
| `rootGroup` | `RootCAs` ([Secure Modbus](README.md), section 9.1) | up to 24 letters, digits, `-` or `_` |

Roots for meters are installed on the certificate page or in the node's certificate API, with the
usage `meter` and, for a group, the mark `meterca-<group>`. Over OCPP a CSMS installs them as
`EnergyMeterRootCertificate` with a `certificateGroup`, and does not delete the root a meter is
believed through ([Secure Modbus](README.md), section 9.2).

### 4.3 Pins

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
| `certificateFingerprint` or `certificateFingerprints` | `CertificatePins` ([Secure Modbus](README.md), section 9.1) | up to 16 |
| `rootFingerprint` or `rootFingerprints` | `RootPins` ([Secure Modbus](README.md), section 9.1) | up to 16 |

The port is part of what is pinned: two meters behind one address (`10.0.0.5:802` and
`10.0.0.5:803`) are two servers, each with its own pins and its own history.

**Root pins are usually the better choice** for a fleet: a meter's certificate may be renewed, its
root stays for years. A certificate pin is the right choice where each meter has a long-lived
device certificate that is never renewed in the field.

### 4.4 What a mismatch leads to

| Configuration file (`meters[]`) | Value | The meter |
|---|---|---|
| `onMismatch` | `Refuse` *(default)* | is not read; state `untrusted` |
| | `Record` | is read all the same; the mismatch goes into the security log and the metrological log |
| | `Accept` | is read all the same; the mismatch goes into the security log |

`Record` and `Accept` are meant for planned transitions, e.g. a meter exchanged in the field before
the new pin was configured. Questions 1 and 2 of section 4.1 are still asked.

### 4.5 Trust on first use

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

### 4.6 Change detection

Independent of pins, the station remembers per meter (host and port) the certificate and root it
was last believed with, and since when, across restarts. A meter that shows another certificate
than before is logged, even where no pin forbids it. Everything that is news about a meter's
certificate also goes into the metrological log ([Secure Modbus](README.md), section 6).


## 5. The meter end

What a station configures has to match what the meter accepts. This section summarises the meter
end as the reference implementation (*ModbusTLSEnergyMeter*) builds it; other SunSpec meters behave
alike as far as the specification requires.

### 5.1 The meter's certificate, client roots and roles

- **The meter's own certificate** is a TLS server identity of its certificate store, issued for the
  names and addresses it is reached at (question 1 of section 4.1). Of the identities for the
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

### 5.2 A meter in front of another meter

The reference meter can stand in front of any other SunSpec meter, over plain Modbus/TCP or
Modbus/TLS (its section `upstream`). Towards that meter it is a Modbus/TLS client with exactly the
model of this paper: an `identity` from its store with a SunSpec role (without one, the least that
may read), and `certificateFingerprint`, `rootFingerprint`, `trustOnFirstUse` and `onMismatch` with
roots of the usage `upstream`.


## 6. Relation to other white papers

- [Secure Modbus](README.md): the transports, the meters of a station, the Device Model, status,
  examples, profiles, and the decisions for what is not built yet.
- [Modbus over SSH](ModbusSSH.md): the same meters over SSH, with host keys instead of certificates
  and a role given to the login.
- [DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md) and
  [NTS Client Configuration for OCPP](../SecureTimeSync/NTSClientConfiguration.md): the same server
  pins, root groups, `OnPinMismatch` and trust on first use for name servers and time servers.
- [EVQI Transport](../EVQITransport/README.md), section 6.1: the SunSpec role extension as the model
  for EVQI's own role extension, which uses an OID of its own.
- [TLS Client/Server Configuration for OCPP v2.x](../TLSConfiguration/README.md): TLS settings in
  general.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
