# Modbus over SSH

**Version 0.2, Draft**, 2026-12-06

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · part of [Secure Modbus](README.md) · reference implementations: [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (the SSH subsystem, connections, host key pins), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (the meters of a charging station), [OpenChargingCloud/ModbusTLSEnergyMeter](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter) (the meter end)

Modbus/TLS needs X.509 certificates on both ends, client certificates with a SunSpec role
included ([Modbus/TLS](ModbusTLS.md)). In a private network without such a PKI, a charging station
can read its meters over **SSH** instead: the same Modbus/TCP frames over an SSH subsystem, the
meter authenticated by its **host key**, the station by its **SSH key**, a password or a one-time
password, and what the station may do decided by the **SunSpec role the meter gives its login**.

This follows the other protocols of the EVQI family over SSH - [OCPP over
SSH](../OCPP-over-SSH/README.md), [DNS over SSH](../SecureDNS/DNS-over-SSH.md), [NTS Key
Establishment over SSH](../SecureTimeSync/NTS-over-SSH.md) - and shares their connection store, host
key pins and trust on first use. The meters of a station in general, the OCPP 2.x Device Model and
the decisions for what is not built yet are in [Secure Modbus](README.md).


## Contents

1. [The subsystem](#1-the-subsystem)
2. [The station's end: an EnergyMeter connection](#2-the-stations-end-an-energymeter-connection)
3. [Authenticating the meter: host keys](#3-authenticating-the-meter-host-keys)
4. [The meter's end: logins and roles](#4-the-meters-end-logins-and-roles)
5. [In the Device Model](#5-in-the-device-model)
6. [Modbus/TLS and SSH side by side](#6-modbustls-and-ssh-side-by-side)
7. [Relation to other white papers](#7-relation-to-other-white-papers)


## 1. The subsystem

| | |
|---|---|
| SSH subsystem | `modbus@open.charging.cloud` |
| What goes over the channel | the frames of Modbus/TCP - MBAP header and PDU - one after the other, as over a TCP connection, and nothing else |
| Port | the meter's SSH server, 22 by default |
| Server | the node's SSH server of the meter, beside its other subsystems (e.g. SFTP for its log files) |

Over a WebSocket the same frames go one per binary message, under the subprotocol `modbus`
([Secure Modbus](README.md), section 4). Which transport a request came over is nothing to the
meter: it decides it as it decides a request over Modbus/TLS.


## 2. The station's end: an EnergyMeter connection

The meter's entry in the section `meters` names an `ssh://` URL instead of a host and port:

```json
{ "evse": 2, "url": "ssh://cs001@10.0.0.6:2222", "unit": 1 }
```

The URL has to match a connection of the type **`EnergyMeter`** in the node's connection store. That
connection says how the station signs in and how it believes the meter; the meter's entry only says
where it is read and with which unit address.

| How the station signs in | |
|---|---|
| SSH key | the station's own Ed25519 client key, shown on its Connections page in the `authorized_keys` format of OpenSSH, to be entered at the meter |
| Password | a password of the login at the meter |
| One-time password | a time-based one-time password, bound to the SSH session |

The user name is that of the URL (`cs001` above). The TLS client identities of
[Modbus/TLS](ModbusTLS.md) play no part over SSH.

A connection that drops is connected again after a while, as long as it is written down, switched
on, and the node has not hung up.


## 3. Authenticating the meter: host keys

| Connection store | Values | Meaning |
|---|---|---|
| `sshHostKey` | up to 16 host keys | the host keys the meter may show, any one of them - e.g. its current key and an announced successor |
| `sshOnPinMismatch` | `Refuse` *(default)*, `Record`, `Accept` | what a host key that is none of them leads to; `Record` and `Accept` connect all the same and log it, `Record` as evidence |
| `sshTrustOnFirstUse` | `None` *(default)*, `HostKey`, `Ask` | what happens at the first connection when no host key is pinned |
| `sshProbationTime` | 10 minutes by default | how long a host key learned on first use waits for confirmation |

- **`None`**: a connection without a pinned host key is not made.
- **`HostKey`**: the host key of the first handshake is learned, **on probation**, until a signed pin
  set confirms it ([Key Pins and Raw Public Keys](../EVQITransport/RawPublicKeys.md)). Unlike trust
  on first use over TLS ([Modbus/TLS](ModbusTLS.md), section 4.5), there is no CA check behind it:
  the first server could be any server, which is why the key stays on probation.
- **`Ask`**: the host key of the first handshake is written down and **not believed**. Nothing goes
  over the connection until an administrator confirmed it, or a signed pin set pins it. A meter under
  `.local` (found by Multicast DNS) that pins no host key and says nothing is treated as `Ask`.
- A learned host key is kept with the connection (`sshLearnedHostKey`, with when it was learned),
  one waiting under `Ask` as `sshAwaitingHostKey`; both are shown on the Connections page, where a
  waiting one is confirmed or rejected.

The connection store, its host key pins, signed pin sets and probation are those of every SSH
connection of a node, and are described in detail in [OCPP over SSH](../OCPP-over-SSH/README.md).


## 4. The meter's end: logins and roles

- What connects is written down at the meter as a connection of the type **`MeterReader`**, one the
  other end makes. Nothing that is not written down gets in, whatever it signs in with.
- Sign-in over SSH by an SSH key, a password, or a one-time password bound to the session.
- **The role is the group of the login.** Four login groups exist from the first start, named after
  the four SunSpec roles (`ReadOnlySunSpec`, `GridServiceSunSpec`, `NetworkAdministratorSunSpec`,
  `SuperAdministratorSunSpec`; [Modbus/TLS](ModbusTLS.md), section 1). A login in no such group gets
  exception `01` for everything, as a certificate without a role does.
- The group is asked **at every request**, so moving a login to another group takes effect at its
  next request, without a new connection.
- The decision itself is that of the meter's Modbus/TLS frontend: the same policy, the same log.

**A station that reads and writes over SSH has one login, so one role.** Over Modbus/TLS it can
read with `ReadOnlySunSpec` and write with `GridServiceSunSpec` ([Modbus/TLS](ModbusTLS.md),
section 3); over SSH its login needs `GridServiceSunSpec` as soon as it signs sessions or writes
anything else. Where reading and writing must be separated, Modbus/TLS is the better choice.


## 5. In the Device Model

As built, `ModbusTLSClientController[evse].URL` takes an `ssh://` URL and `State` shows how the
meter stands; everything of sections 2 and 3 is configured on the node's Connections page or in
its API.

It has been decided to configure the connection of a meter through `ModbusTLSClientController` as
well ([Secure Modbus](README.md), section 9.8): `Password` and `TOTPSecret` (write only),
`SSHHostKeyPins`, `SSHTrustOnFirstUse`, `SSHOnPinMismatch`, `SSHProbationTime`, and read only
`SSHClientPublicKey`, `SSHHostKeyFingerprint`, `SSHHostKeyAwaiting` and `ConnectionStatus`. A host
key waiting under `Ask` is confirmed by writing it into `SSHHostKeyPins`. The OCPP 1.6 keys are
`meters.<n>.sshHostKeyPins`, `meters.<n>.sshTrustOnFirstUse` and `meters.<n>.sshOnPinMismatch`
([Secure Modbus](README.md), section 9.6).


## 6. Modbus/TLS and SSH side by side

| | Modbus/TLS | Modbus over SSH |
|---|---|---|
| The meter is authenticated by | an X.509 certificate for its name, chained to a root for `meter` | its host key |
| Pins | certificate, root and key pins, up to 16 each | host keys, up to 16 |
| Trust on first use | `Root` or `Certificate`, only from a certificate the CA check believed; no probation | `HostKey` on probation, or `Ask`; no CA check behind it |
| The station is authenticated by | a TLS client certificate | its SSH key, a password or a one-time password |
| What the station may do | the SunSpec role in its certificate | the SunSpec role of its login's group at the meter |
| Read and write with different roles | yes: two identities | no: one login |
| Needs an X.509 PKI | yes, for both ends | no |


## 7. Relation to other white papers

- [Secure Modbus](README.md): the transports, the meters of a station, the Device Model, status,
  examples, profiles, and the decisions for what is not built yet.
- [Modbus/TLS](ModbusTLS.md): the same meters over TLS, with SunSpec roles in client certificates.
- [OCPP over SSH](../OCPP-over-SSH/README.md): the connection store's SSH connections, host key pins,
  signed pin sets and probation, which a meter connection inherits.
- [Key Pins and Raw Public Keys](../EVQITransport/RawPublicKeys.md): trust on first use with
  probation and signed pin sets.
- [DNS over SSH](../SecureDNS/DNS-over-SSH.md) and [NTS Key Establishment over
  SSH](../SecureTimeSync/NTS-over-SSH.md): the other services of a node over SSH.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
