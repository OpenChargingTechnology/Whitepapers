# NTS Client Configuration for OCPP

**Version 0.1, Draft**, 2026-12-06

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Norn](https://github.com/Vanaheimr/Norn) (NTS client, NTS-KE over TLS and SSH, NTP over TLS and SSH), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (configuration, pins, root CAs), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 2.x Device Model and OCPP 1.6 keys), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation)

A charging station, an OCPP Local Controller or any other node of the reference implementation
checks its clock against **groups of time servers**: the legal group, whose time is legal time,
a local group on site, and further groups where an operator wants them. This paper is the
**configuration reference** of that time client. It collects in one place what can be configured,
in the configuration file, in the OCPP 2.x Device Model and in OCPP 1.6 configuration keys, and
above all how each time server is **authenticated**:

- over **TLS** (NTS with its key exchange over TLS, NTP over TLS): the name check, root CAs and
  groups of root CAs, certificate pins, root pins and key pins, what a mismatch leads to, and
  trust on first use;
- over **SSH** (NTS with its key exchange over SSH, NTP over SSH): host key pins, SSH host CAs, the
  shared connection to an SSH peer, and why nothing is learned on first use;
- **not at all** (plain NTP): where that is allowed, and where it is not.

Why these mechanisms exist, and the protocols themselves, are the subject of other papers:
[Secure Time Synchronization for OCPP](README.md) (NTS, groups, quorum and legal time, the
components `NTPController`, `NTPClientGroupController` and `NTPClientController`, the OCPP 1.6
keys), [NTS Key Establishment over SSH](NTS-over-SSH.md) (the modes `NTSSSH`, the variables of SSH)
and [NTP over SSH](NTP-over-SSH.md) (the mode `NTPSSH`). This paper does not repeat their
reasoning; it says what is configured and how, as built, and points to the section that explains
it. It is written as the [DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md)
is, and where a time server is held to something the way a name server is, it says so in the same
words.


## Contents

1. [The time client of a node](#1-the-time-client-of-a-node)
2. [Groups](#2-groups)
3. [Time servers and modes](#3-time-servers-and-modes)
4. [Time servers over TLS](#4-time-servers-over-tls)
5. [Time servers over SSH](#5-time-servers-over-ssh)
6. [TLS and SSH side by side](#6-tls-and-ssh-side-by-side)
7. [NTP without authentication](#7-ntp-without-authentication)
8. [Changing the configuration safely](#8-changing-the-configuration-safely)
9. [Security events and monitoring](#9-security-events-and-monitoring)
10. [Synchronization and tests on demand](#10-synchronization-and-tests-on-demand)
11. [Examples](#11-examples)
12. [Recommended profiles](#12-recommended-profiles)
13. [Implementation status](#13-implementation-status)
14. [Relation to other white papers](#14-relation-to-other-white-papers)


## 1. The time client of a node

- **One section, groups of servers.** The section `nts` of the configuration file names its
  groups under `groups`. Each group is asked in rounds, and has a time when enough of its servers
  answer and agree ([Secure Time Synchronization](README.md), section 3.2.3).
- **The node measures, it does not set.** The node measures how far its clock is off and never
  sets it from the answer. Whether its time is legal time is decided from that measurement
  (section 2.2).
- **One configuration, three views.** The section `nts` is what the node acts on. Its web
  interface and its HTTP API read and write that section in the same shape. The OCPP 2.x
  components `NTPController`, `NTPClientGroupController`, `NTPClientController` and the standard
  `ClockCtrlr`, and the OCPP 1.6 keys `ntp.*` and `ntske.*`, are mapped onto it. A change through
  any of them is a change of the file, checked by the same rules, so the views can never disagree.
  An OCPP 1.6 key is applied as the OCPP 2.x variables it stands for, with the same checks.
- **Changes take effect at once**, without a restart. A change of what a server is held to, or of
  how its key exchange is made, makes the node forget the key exchange it has with that server; the
  next round makes a new one.
- **Names are resolved by the node's own DNS client**, never by the operating system
  ([DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md), section 1). A time server named
  by its host name is only as trustworthy as the name servers that resolve it.
- **Two logs.** Everything about the legal group goes into the **secure metrological log**,
  everything about any other group into the **security log** (Secure Time Synchronization,
  section 3). Installing or deleting a root CA for time servers always goes into the metrological
  log.
- **What the file does not say.** No section `nts` at all, and `"nts": { }`, is the legal group as
  the node makes it: the four NTS servers `ptbtime1.ptb.de` to `ptbtime4.ptb.de`, of which two have
  to answer. `"groups": { }` is a node that checks its clock against nobody, and `groups` without
  a group `legal` is a node without legal time. The flat section of files from before there were
  groups is refused at the start, with a note to move it into `nts.groups.legal`.


## 2. Groups

### 2.1 Settings of a group

A group is one entry of `nts.groups`, one instance of `NTPClientGroupController` in OCPP 2.x, and
one `<group>` in the OCPP 1.6 keys.

| Configuration file (`nts.groups.<id>.`) | OCPP 2.x (`NTPClientGroupController[id].`) | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| the key `<id>` | the *instance*, made through `NTPController.ClientGroups` | `<id>` in the key names | - | Lower case letters, digits and hyphens, beginning with a letter, at most 32 characters. Groups cannot be made or removed over OCPP 1.6. |
| `enabled` | `Enabled` | `ntp.<id>.enabled` | `legal`: `true`; any other group: `true` while it names a server | A disabled group keeps its servers. A group other than `legal` switched on without a server is refused. A group is removed only while it is switched off. |
| `servers`, or `hostname` for a group of one | `Clients` (ids) | `ntp.<id>.servers` (host names) | `legal`: the four PTB servers; others: none | The time servers (section 3). An empty list is refused. |
| `minServers` | `MinServers` | `ntp.<id>.minServers` | 2, lowered to the number of enabled servers when not set | The quorum: how many servers of one priority must answer and agree for their time to count. More than the enabled servers is refused, wherever it arrives. 1 to 255. |
| `maxDeviationSeconds` | `MaxDeviation` | `ntp.<id>.maxDeviation` | 60 s | The spread accepted silently; one equal to it or greater is recorded. Whether the servers agree is decided by what each says of its own error, not by this value ([Secure Time Synchronization](README.md), section 3.2.3). 0.001 to 3600 s. |
| `checkEverySeconds` | `MinInterval` **and** `MaxInterval` | `ntp.<id>.minInterval`, `ntp.<id>.maxInterval` | 900 s | How often the group is asked. The node checks at one fixed interval: both variables read it, and over OCPP 2.x only the same value can be written to both, in one `ACID` request; each OCPP 1.6 key sets it. 10 to 86400 s. |
| `timeoutSeconds` | `Timeout` | `ntp.<id>.timeout` | 10 s | How long one exchange may take. 0.1 to 3600 s. |
| `preflightSeconds` | `Preflight` | `ntp.<id>.preflight` | never (`false`) | After this long without a round, each server is first sent its query once and the answer ignored (chrony's `presend`). 1 to 86400 s; `false` in the file, `""` over OCPP, for never. |
| `errorLogging` | `ErrorLogging` | `ntp.<id>.errorLogging` | 5 | Failed rounds in a row before that is logged. 1 to 65535. |
| `maxErrors` | `MaxErrors` | `ntp.<id>.maxErrors` | 10; 50 for `local` | Failed rounds in a row before what rests on the group is limited: dynamic tariffs for `legal`, load management for `local`. 1 to 65535. |
| `displayName` | - | - | - | What a page calls the group: one text, or one per language, each at most 80 characters. |
| - | `Limited`, `ErrorsInARow`, `LastCheck`, `LastOffset` (read only) | - | - | Whether `MaxErrors` was reached, the failed rounds so far, the last round that produced a time, and the offset of the clock found then. |

The count of failed rounds is kept in memory, starts from none at every start, and starts from none
again when the servers of a group change or the group is switched off.


### 2.2 The legal group

Legal time rests on the group `legal` and on nothing else, so four settings exist for it alone. A
file that names them for any other group is refused; over OCPP 2.x they are `UnknownVariable` in
any other instance.

| Configuration file (`nts.groups.legal.`) | OCPP 2.x | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| `legalTimeAuthority` | `NTPClientGroupController[legal].LegalTimeAuthority` | `ntp.legal.authority` | none | Who the operator says stands behind the time of the group, e.g. `"PTB"`, at most 80 characters. **Without it the time is never legal time.** `null` or `""` takes it away. |
| `legalTimeToleranceSeconds` | `…LegalTimeTolerance` | `ntp.legal.tolerance` | 1 s | How far the clock may be from the time of the group and still be legal time. 0.001 to 60 s. |
| `legalTimeMaxAgeSeconds` | `…LegalTimeMaxAge` | `ntp.legal.maxAge` | 3600 s | How old the last round that produced a time may be. 10 to 86400 s. Should be longer than `checkEverySeconds`. |
| `offsetReportingThresholdSeconds` | `ClockCtrlr.TimeAdjustmentReportingThreshold` | `ntp.timeAdjustmentReportingThreshold` | 5 s | An offset of at least this much is written into the metrological log and reported as `SettingSystemTime`, once, and again only after a check has found the clock closer. 1 to 86400 s; `false` in the file, `""` over OCPP, for never. |

Whether the time is legal time now, and why not, is read as `NTPController.LegalTime` and
`NTPController.LegalTimeReason`: `NotClaimed` (no `legalTimeAuthority`), `Disabled`,
`NeverChecked`, `Stale` (older than `LegalTimeMaxAge`) or `OffBy` (further than
`LegalTimeTolerance`) ([Secure Time Synchronization](README.md), section 3.2.3). The mode `NTP`
without authentication is refused for the legal group (section 7).


### 2.3 The NTP controller and the standard clock

| OCPP 2.x | OCPP 1.6 | Meaning |
|---|---|---|
| `NTPController.ClientGroups` | - | The ids of the groups. A new id makes a group, disabled and without servers; an id taken out removes a group that is switched off. |
| `NTPController.SuggestedGroups` (read only) | - | `legal`, `local` and `grid`, minus the groups there are. |
| `ClockCtrlr.NtpServerUri[1..9]` | - | The enabled servers of the legal group, by priority, then in the order of its servers, as `nts://` and the host, with `:` and the port of the key exchange where it is not 4460. Writing `[k]` replaces the k-th server's host (it loses its certificate pins), writing the first empty instance adds a server in the priority of the last, `""` removes one. Every other scheme than `nts://` is refused ([Secure Time Synchronization](README.md), section 3.2.1). |
| `ClockCtrlr.NtpSource` (read only) | - | Always `manual`. |
| `ClockCtrlr.TimeSource` | - | `NTP,RealTimeClock` while the node checks its time, `RealTimeClock` otherwise. A write is accepted only where it says what is in effect. |
| `ClockCtrlr.DateTime` (read only) | - | The clock. |
| `ClockCtrlr.TimeZone` | - | The local time zone, by its IANA name such as `Europe/Berlin`. A name the machine does not know is refused, and a Windows name with the IANA name it means. |
| `ClockCtrlr.TimeOffset` | - | The offset of the local time from UTC, `-12:00` to `+14:00`. |
| `ClockCtrlr.TimeOffset[NextTransition]` | - | The offset after the next transition. |
| `ClockCtrlr.NextTimeOffsetTransitionDateTime` | - | When the next transition is, in UTC. |

A CSMS that knows nothing of these papers still sees, and can change, the legal group through
`NtpServerUri`.

**The local time** is the node's own section `localTime` of the configuration file, not one of
a group: what the display of a charging station and the node's web pages show times in. The clock
stays UTC, and so do the logs.

- **A time zone leads.** Where `TimeZone` is set, the node says the offsets and the next transition
  from it, and a write of them is accepted only where it says the same. To set them by hand,
  `TimeZone` is emptied first, in the same request or before it.
- **Without a time zone** the offsets and the transition are set by hand. At the transition the node
  takes the offset after it as `TimeOffset`, and empties `TimeOffset[NextTransition]` and
  `NextTimeOffsetTransitionDateTime`.
- **Nothing set**, all four read `""`: the display shows the machine's own time zone, and the web
  pages the browser's.

There is no OCPP 1.6 key for the local time. The node's NTS page edits it.


## 3. Time servers and modes

### 3.1 Settings of every time server

A time server is one entry of a group's `servers`, one instance of `NTPClientController` in OCPP
2.x, one place *n* in the lists of OCPP 1.6. A server may also be written as a plain host name,
`"ptbtime1.ptb.de"`, meaning NTS on the default ports.

| Configuration file (`servers[n].`) | OCPP 2.x (`NTPClientController[id].`) | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| `id` | the *instance* | the place *n* in `ntp.<group>.servers` | `<group>-<n>`, the next number not taken | Lower case letters, digits and hyphens, beginning with a letter, at most 50 characters, unique across all groups. A server keeps its id whatever its host becomes. |
| `hostname` | `ServerURL` | `ntp.<group>.servers` | - | A host name or an IP address, at most 253 characters. Over OCPP 2.x also `nts://` with the host and an optional port of the key exchange; any other scheme is refused. |
| `enabled` | `Enabled` | - | `true` | A disabled server keeps its settings. |
| `priority` | `Priority` | `ntp.<group>.priority` | 0 | 0 to 255. Lower values are asked first; servers of one value are asked together, and must reach the quorum on their own. |
| `mode` | `Mode` | `ntp.<group>.mode` | `NTS`, or `NTSSSH` where the entry has `ssh` | How the time is protected (section 3.2). |
| `versions` | `Versions` | `ntp.<group>.versions` (`"v5 v4"` within the entry of a server) | `v4` | The versions of NTP, the preferred one first: `v5`, `v4`. The version spoken last is `NegotiatedVersion` (read only), `ntp.<group>.negotiatedVersion`. |
| `ntpPort` | `ServerPort` | `ntp.<group>.ports` | 123; 443 in `NTPTLS` | The NTP port. Refused in `NTPSSH`. |
| `delayAsymmetryMs` | `DelayAsymmetry` | `ntp.<group>.delayAsym` | 0 | A correction added to every offset, in milliseconds, at most 1000 either way. |
| `delayVarAsymmetry` | `DelayVarAsymmetry` | `ntp.<group>.delayVarAsym` | 0 | Where a held-up measurement was held up, -0.5 to +0.5. |
| `noCertTimeCheckAfterReboot` | `NoCertTimeCheckAfterReboot` | `ntp.reboot.noCertTimeCheck` (every server's, of every group: `true` where every server over TLS has it) | `false` | The validity of the server's certificate waits for the legal time to find a time since the start, and is asked at the time found from then on (section 4.8). In `NTS` and `NTPTLS` alone; refused in the other modes. |

Settings of NTS alone, in the modes `NTS` and `NTSSSH`:

| Configuration file | OCPP 2.x | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| `ntsKEPort` | `NTSKEServerPort` | `ntske.<group>.ports` | 4460 | The port of the key exchange over TLS. Refused in `NTSSSH`, whose port is that of SSH. |
| `ntsKEHostname` | `NTSKEServerURL` | `ntske.<group>.servers` | the server itself | Another server for the key exchange; the certificate checked is that server's. Refused in `NTSSSH`. |
| `aead` | `AEADAlgorithm` | `ntske.<group>.aead` | both offered, `AES-128-GCM-SIV` first, the server chooses | `AES-SIV-CMAC-256` or `AES-128-GCM-SIV` alone. Unset, OCPP 2.x reads the algorithm the last key exchange agreed on. In the OCPP 1.6 list an empty entry is a server that offers both. |
| `minRefreshSeconds`, `maxRefreshSeconds` | `MinRefresh`, `MaxRefresh` | `ntske.<group>.minRefresh`, `ntske.<group>.maxRefresh` | 43200 s, 86400 s | A new key exchange at a random time between the two. 60 s to 60 days, the latest never before the earliest. The key exchange is the only moment the server's certificate or host key is checked. |
| `signedResponses` | `SignedResponses` | `ntp.<group>.signedResponses` (the group's: `true` where every server asks) | `false` | A signed second response after every measurement, written into the metrological log. A server asked for one counts only where its signature checked. |
| - | `LastKeyExchange`, `Cookies` (read only) | - | - | When the last key exchange succeeded, and the cookies left. |

**By host name across all groups.** What belongs to a server rather than to its place in a group -
its mode and SSH settings, versions, AEAD algorithm, refresh, corrections, other key exchange
server, and what it is held to - is kept by its host name. Two entries for one host in two groups
share their key exchange, cookies and certificate judgements, and the first entry that says
something decides; signed responses are asked for where any entry asks, and the validity of a
certificate waits for a time found where any entry says `noCertTimeCheckAfterReboot`.


### 3.2 Modes

| `Mode` | The time travels | Default ports | The server is authenticated by | Section | Legal group |
|---|---|---|---|---|---|
| `NTS` | NTS-protected NTP over UDP, keys from a key exchange over TLS ([RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915)) | NTS-KE 4460, NTP 123 | the X.509 certificate of its NTS-KE server | 4 | yes |
| `NTSSSH` | NTS-protected NTP over UDP, keys from a key exchange over SSH ([NTS over SSH](NTS-over-SSH.md)) | SSH 22, NTP 123 | its SSH host key | 5 | yes |
| `NTPTLS` | NTP in a TLS connection, e.g. to a smart meter gateway (BSI TR-03109-5; Secure Time Synchronization, section 6) | 443 | the X.509 certificate of the gateway | 4 | yes |
| `NTPSSH` | NTP in a channel of an SSH connection ([NTP over SSH](NTP-over-SSH.md)) | SSH 22 | its SSH host key | 5 | yes |
| `NTP` | NTP over UDP | 123 | nothing | 7 | **refused** |

A setting that does not apply to a server's mode is **refused**, never silently ignored, and the
refusal names the mode:

| Settings | `NTS` | `NTSSSH` | `NTPTLS` | `NTPSSH` | `NTP` |
|---|---|---|---|---|---|
| `NTSKEServerPort`, `NTSKEServerURL` | yes | - | - | - | - |
| `AEADAlgorithm`, `MinRefresh`, `MaxRefresh`, `SignedResponses` | yes | yes | - | - | - |
| `ServerPort` | yes | yes | yes | - | yes |
| `RootCAs`, `CertificatePins`, `RootPins`, `TrustOnFirstUse` | yes | - | yes | - | - |
| `OnPinMismatch` | yes | yes (host keys) | yes | yes (host keys) | `Refuse` only |
| `SSHPort`, `SSHUserName`, `SSHHostKeyPins`, `SSHHostCAs`, `SSHConnection` | - | yes | - | yes | - |
| `Versions`, `Priority`, `DelayAsymmetry`, `DelayVarAsymmetry` | yes | yes | yes | yes | yes |

**Switching the mode** leaves behind what the new mode does not have: to SSH, the ports and host of
the key exchange over TLS, the pins, `RootCAs` and trust on first use; back to TLS, everything of
SSH; to a mode without NTS, the settings of NTS. In one OCPP 2.x request `Mode` is applied first,
then `SSHConnection`, then the rest, whatever their order in the request.

In the file, `"mode"` is written for `NTPTLS`, `NTPSSH` and `NTP`. `NTS` and `NTSSSH` are not
written: an entry with an object `ssh` is `NTSSSH`, one without it `NTS`. `ssh` beside a mode that
does not go over SSH is refused.


## 4. Time servers over TLS

In the modes `NTS` and `NTPTLS`. In `NTS` the certificate checked is that of the NTS-KE server, at
its key exchange; in `NTPTLS` that of the NTP-over-TLS server, at the handshake of its connection.


### 4.1 Three questions

At every such handshake the node asks three questions in this order. A *no* to any of them ends
the handshake, and the server gives no time in that round
([Secure Time Synchronization](README.md), section 3.2.4):

1. **Is the certificate issued for the server?** For the name or the IP address it is dialled at.
   This check is never relaxed, by no pin and no other setting.
2. **Does its chain end at a root the node trusts for time servers?** See section 4.2.
3. **Is it a certificate, and a root, the server is held to?** See section 4.3.

Pins, root groups and trust on first use only ever **narrow** what is believed. A server with a
self-signed certificate is believed by installing that certificate as a root CA for time servers,
not by pinning it or by being the first to be asked.

A key exchange is used for as long as its cookies last, so a certificate is checked again only at
the next key exchange: at the latest after `MaxRefresh`, and at once where the cookies run out or
are refused. A change of what a server is held to drops the key exchange it has, and the new
setting counts from the next round.


### 4.2 Root CAs and groups of root CAs

| Where a chain may end | Vouches for time servers |
|---|---|
| A root CA of the operating system | yes, unless the server names a root group. These are usually the whole Web PKI, so such a server should be held to root pins. |
| A root CA of the node's store installed with the usage `nts` (OCPP: `NetworkTimeRootCertificate`) | yes |
| A root CA of the node's store installed for another purpose (`ocpp`, `dns`, ...) | no |
| A root CA of the node's store installed without a purpose | yes, for every purpose, time servers included |
| A root CA of the node's store that the server is held to by a root pin | yes, for that server, when it names no root group |

**Groups of root CAs.** A root CA for time servers may be installed with a `certificateGroup`
(OCPP 2.x *InstallCertificateRequest*, and the *InstallCertificate.req* of the OCPP 1.6 Security
Extensions, extended by the certificate type `NetworkTimeRootCertificate` and the property
`certificateGroup`; [Secure Time Synchronization](README.md), sections 3.2.5 and 3.3.5). In the
node's store it is then also marked `ntsca-<group>`. A server that names a group is anchored at the
roots of that group **alone**: not at a root of the operating system, not at one installed without
a purpose, and not at a pinned root outside the group. Root pins narrow that further.

| Configuration file | OCPP 2.x | OCPP 1.6 | Limits |
|---|---|---|---|
| `rootGroup` | `RootCAs` | `ntp.<group>.rootCAs` (one entry per server) | up to 24 letters, digits, `-` or `_` |

The marks are per service: the group `legal` of the roots for time servers is not a group of the
roots for name servers (`dnsca-<group>`, [DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md),
section 4.2), nor of the roots a CSMS connection is held to.

Installing such a root is written into the metrological log, naming the CSMS that asked.
*GetInstalledCertificateIds* lists the roots that vouch for time servers, those installed for
every purpose included. *DeleteCertificate* takes from a root that serves other purposes as well
only its usage `nts` and its marks; a root installed for every purpose is not deleted for the time
servers alone (`Failed`, `ForEveryUse`) and has to be deleted where it was installed.

A root the legal time rests on is not taken away from it: deleting it, switching it off or telling
it it is for something else than `nts` and its groups - by *DeleteCertificate* or on the
certificate page - is refused where the legal group meets its quorum now and would not without the
root (`Failed`, `reasonCode` `QuorumLost`; 409 on the page). Where servers would be lost and the
quorum kept, it goes, and the answer names them (`TimeServersLost`). It is judged without a
connection: what each server of the legal group showed at its last handshake over TLS is judged
again as if the root were gone, revocation not asked again. A server not asked since the start
counts as not believed; a server over SSH, or one whose chain the machine's own roots vouch for,
owes nothing to a root of the store; a root that stays for other services still anchors a server
held to it by `rootFingerprint` (section 8).


### 4.3 Pins

A server can be held to

- **certificate pins**: the certificates it may show, any one of them, e.g. the current one and its
  announced successor; and/or
- **root pins**: the root CAs its chain may end at, any one of them, e.g. the current root and its
  successor.

Each pin is written in one of two forms, and both forms may stand in one list:

| Form | Written as | Matches | Survives a renewal of the certificate |
|---|---|---|---|
| **Fingerprint** of the whole certificate | 64 hexadecimal digits, with or without colons, as `openssl x509 -fingerprint -sha256` writes it | that one certificate | no |
| **Key pin**: SHA-256 over the DER encoded *SubjectPublicKeyInfo* | `spki:` and 64 hexadecimal digits, or `sha256//` and base64, as curl writes it | every certificate with that key | yes, as long as the key is kept |

| Configuration file | OCPP 2.x | OCPP 1.6 | Limits |
|---|---|---|---|
| `certificateFingerprint` or `certificateFingerprints` | `CertificatePins` (comma separated) | `ntske.<group>.certificatePins.`*n* | up to 16 |
| `rootFingerprint` or `rootFingerprints` | `RootPins` (comma separated) | `ntske.<group>.rootPins.`*n* | up to 16 |

*n* is the place of the server in `ntp.<group>.servers`, from 1. An OCPP 1.6 value has at most 500
characters, so about 7 fingerprints fit into one key. In OCPP 2.0.1 at most 15 fingerprints without
colons fit into one *SetVariableData* (1000 characters), in OCPP 2.1 all 16.

A certificate pin no longer matches once the server's certificate is renewed, unless it is a key
pin and the key was kept. **Root pins are usually the better choice**: a root stays for years. A
server whose host is replaced, through `ServerURL` or `NtpServerUri`, loses its certificate pins,
which name a certificate of the old server, unless the same request sets new ones. A server added
through `ntp.<group>.servers` takes the settings of the last server, but none of its pins.


### 4.4 What a mismatch leads to

| Configuration file | OCPP 2.x | OCPP 1.6 |
|---|---|---|
| `onMismatch` | `OnPinMismatch` | `ntske.<group>.onPinMismatch` (one entry per server) |

| Value | The server | Reported as |
|---|---|---|
| `Refuse` *(default)* | gives no time in the round | outcome `pinMismatch`; security event `InvalidTimeServerCertificate` |
| `Record` | is used all the same, the mismatch kept as evidence | outcome `recorded`; security event `TimeServerPinMismatchTolerated` |
| `Accept` | is used all the same | outcome `tolerated`; security event `TimeServerPinMismatchTolerated` |

For a time server every mismatch is written into the security log **and** the secure
metrological log, whichever of the three applies, because it bears on the time; the same verdict
at every round is written down once, and its end again.

`Record` and `Accept` are meant for planned transitions and for the first weeks of rolling out pins
in a fleet. Over TLS they are less dangerous than over SSH, because questions 1 and 2 of section 4.1
are still asked: a mismatch tolerated is still a certificate for the right name from a trusted root.
`onMismatch` is only kept for a server that is held to a pin or learns one: the file refuses it
otherwise, and so does OCPP - a value other than `Refuse` for such a server is `Rejected`, unless
the same request gives it a pin. Taking its last pin away lets it go back to `Refuse`, as the page
does.


### 4.5 Trust on first use

| Configuration file | OCPP 2.x | OCPP 1.6 | Values |
|---|---|---|---|
| `trustOnFirstUse` | `TrustOnFirstUse` | `ntske.<group>.trustOnFirstUse` (one entry per server) | `None` *(default)*, `Root`, `Certificate` |

- `Root`: the fingerprint of the root CA that the chain of the **first believed** certificate ended
  at becomes a root pin.
- `Certificate`: the fingerprint of that certificate itself becomes a certificate pin.
- **Only from a believed certificate.** Nothing is learned from a certificate that fails question
  1 or 2, nor from one that was only tolerated by `Record` or `Accept`. When a pin of that kind is
  set already, nothing is learned.
- **Learned is configured.** The pin is written into the configuration file as if somebody had
  typed it: shown on the web interface, changed and removed there. Its OCPP variable
  (`CertificatePins`, `RootPins`) changes without a request of the CSMS; a CSMS that wants to know
  sets a `Delta` monitor on it. The learning is a change of the group, written into its log and
  reported as `ReconfigurationOfSecurityParameters` (section 9). A page that was open while a pin
  was learned does not take it away again when it saves.
- **Learn the root.** A server certificate is renewed every few months, and a learned certificate
  pin turns every renewal into a mismatch; its root stays for years.

Trust on first use over TLS has **no probation**: it narrows a check that still takes place, and
the first server cannot be any server, only one with a valid certificate for the name or address
dialled. Over SSH nothing is learned at all (section 5.1).


### 4.6 Change detection and status

Independent of pins, the node remembers per server the certificate and root it was last believed
with, and since when, across restarts, in `known-servers.json` beside its configuration file. A
server that shows another certificate than before is logged as a warning, written into the
metrological log, and reported as `TimeServerCertificateChanged`, even when no pin forbids it. What
was refused is not remembered.

| OCPP 2.x (`NTPClientController[id].`, read only) | Meaning |
|---|---|
| `CertificateStatus` | The verdict of the last handshake over TLS: `Accepted`, `Recorded`, `Tolerated`, `PinMismatch`, `Untrusted`, `WrongName` or `NoCertificate`; empty over SSH. |
| `CertificateFingerprint` | The fingerprint of the certificate shown at the last key exchange or handshake. |
| `RootFingerprint` | The fingerprint of the root CA its chain ended at; empty over SSH. |
| `KnownSince` | Since when the server is believed with what it shows now: its certificate, or over SSH on a connection of its own its host key. |
| `Problem` | `true` while the last key exchange or handshake was refused. Meant to be monitored. |
| `LastKeyExchange`, `Cookies` | When the last key exchange succeeded, and the cookies left (`NTS` only). |
| `NegotiatedVersion` | The version of NTP the server was last spoken with. |

A CSMS that wants to pin a server it has not pinned yet can read `CertificateFingerprint` and
write it back as a certificate pin, or better, read `RootFingerprint` and pin the root (section
4.3). These are the status variables of `DNSServerController` for name servers, read the same way.
OCPP 1.6 has none of them but `ntp.<group>.negotiatedVersion`.


### 4.7 Revocation

Where a certificate of the chain names a CRL distribution point or an OCSP responder, revocation is
checked, whatever root the chain ends at, within 3 seconds. A certificate known to be revoked is
refused as `Untrusted`; a status that cannot be obtained is not held against the certificate, as
an attacker who can intercept the handshake can usually block the fetch as well. Root groups and
pins are the stronger protection.


### 4.8 Certificates and a clock that is not set yet

A certificate is only valid between its *notBefore* and its *notAfter*, and a node whose clock is
far off after a start without a real-time clock can refuse every certificate - the very ones it
needs to learn the time. A server over TLS whose entry says `noCertTimeCheckAfterReboot`
(`NoCertTimeCheckAfterReboot` of Secure Time Synchronization, section 3.2.4) is believed without
that check until the legal time has found a time since the node started:

- **Only the validity goes unasked.** The name, the chain and its root, the pins and revocation
  are asked as always; a root of the node's store anchors whatever its own validity. The
  judgement says that the validity was not asked.
- **The round asks it.** What such a server's time comes to is judged again, without a
  connection, at the time its round found. A server whose certificate is not valid then does not
  count in the round, which the metrological log says - and a round left without its quorum by it
  has no time, and the validity stays unasked for the next one.
- **Then the time found.** Once the legal time has found a time, the validity is asked at that
  time - the machine's clock and the offset the legal time found last - and never again not at
  all, whatever the servers are changed to. The node never sets its clock (section 1), so a clock
  that was wrong at the start is as wrong afterwards, and the time found is what a certificate has
  to be valid at. The key exchanges made without the check are made again at the next round.
- **A start of the node is a reboot.** Its clock is as unconfirmed after a start of the node alone
  as after one of the machine.
- **No legal time, no exception.** Without a legal time switched on there is no time to find, and
  the machine's clock decides.

Over SSH and without TLS there is no certificate, and the entry is refused there. A time server
over SSH held to host key pins needs no clock at all, and remains the better choice for a node
without a real-time clock (section 6).


## 5. Time servers over SSH

In the modes `NTSSSH` and `NTPSSH`: the key exchange of NTS, or NTP itself, goes over SSH, as the
subsystem `ntske/1@open.charging.cloud` of [NTS Key Establishment over SSH](NTS-over-SSH.md) or
`ntp@open.charging.cloud` of [NTP over SSH](NTP-over-SSH.md).


### 5.1 A connection of its own

The settings are an object `ssh` in the server's entry - the same words a name server asked over
SSH uses ([DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md), section 5.1):

| Configuration file (`servers[n].ssh.`) | OCPP 2.x (`NTPClientController[id].`) | OCPP 1.6 | Meaning |
|---|---|---|---|
| `port` | `SSHPort` | `ntske.<group>.sshPorts` | The SSH port, 22 by default. |
| `user` | `SSHUserName` | `ntske.<group>.sshUserNames` | The login, at most 32 characters: `ntske` in `NTSSSH`, `ntp` in `NTPSSH` by default. An OCPP 1.6 list that begins with an empty entry gives those servers the user of their mode. |
| `hostKeyPins` | `SSHHostKeyPins` | `ntske.<group>.sshHostKeyPins.`*n* | The host keys the server may show, up to 16, as SHA-256 fingerprints in the notation of `ssh-keygen -l`: `SHA256:` and 43 characters of base64. Nothing else is taken. |
| `hostCAs` | `SSHHostCAs` | `ntske.<group>.sshHostCAs.`*n* | SSH CA keys that may sign the server's host certificate, up to 4, in the same notation. The certificate must be issued for the server's name and valid now. |
| `onMismatch` | `OnPinMismatch` | `ntske.<group>.onPinMismatch` | `Refuse` *(default)*, `Record`, `Accept`; see below. |
| `connection` | `SSHConnection` | `ntske.<group>.sshConnection` | `dedicated` *(default)* or `shared` (section 5.2). |

- **A server nobody could vouch for is never stored.** A server over SSH on a connection of its
  own with neither a host key pin nor a host CA is refused by the file, the page and OCPP, as a name
  server over SSH is ([DNS-over-SSH](../SecureDNS/DNS-over-SSH.md), section 7.2): in OCPP 2.x with
  `reasonCode` `InvalidSSHHostKeyConfig`. Over OCPP 1.6 a host key or a CA pinned on a server over
  TLS puts it over SSH, as `ntp.<group>.mode` alone cannot (section 11.3). A server that shows a
  host key nothing vouches for gives no time, and the log names the host key it showed, from where
  it can be pinned. `Record` and `Accept` need a pin or a CA to be held against.
- **The host key is the only check.** There is no name, no chain and no clock to check, so
  `Record` and `Accept` let in **any** server that answers at that address. They are meant for
  test benches and for moving to a new host key that is not pinned yet, not for the field. A host
  key used under `Record` is written into the metrological log. Refused or used, a host key nothing
  vouches for is told to the CSMS as `InvalidTimeServerHostKey`, and a server believed with another
  host key than before as `TimeServerHostKeyChanged` (section 9).
- **Host certificates are remembered, as certificates over TLS are** (section 4.6). A server
  believed by a host certificate of one of its CAs is remembered with that certificate, across
  restarts. The first one, every other one after it and one signed by another CA are written into
  the metrological log, and another one than before is told as `TimeServerHostCertificateChanged`
  (section 9), even where the CA still vouches for it.
- **A change of what a server is held to is evidence.** A change of the host keys or the CAs of a
  server over SSH - on the NTS page of the web interface, which edits the whole `ssh` block of a
  server, in the configuration file or by a CSMS - is written into the metrological log, naming
  who made it (Achim, 2026-12-09).
- **Strict KEX is required.** A server that does not signal strict KEX (OpenSSH 9.6 and later), the
  protection against Terrapin ([CVE-2023-48795](https://terrapin-attack.com)), is refused before it
  shows its host key, and told as `InvalidSSHAlgorithms`. A server that does not take the node's key
  gives no time either, and is told as `TimeServerAuthenticationFailed` (section 9).
- **Nothing is learned on first use.** `TrustOnFirstUse` stays `None` for a server over SSH, and
  any other value is refused: over TLS trust on first use narrows a check that still takes place,
  over SSH the learned key would be the whole check, and a clock cannot be set on probation
  ([NTS Key Establishment over SSH](NTS-over-SSH.md), section 7). A host key is pinned by the CSMS,
  at commissioning, or read on the server with `ssh-keygen -l -f` on its host key.
- `RootCAs`, `CertificatePins`, `RootPins`, `NTSKEServerPort` and `NTSKEServerURL` do not apply to a
  server over SSH and are refused.

**The node's key.** The node signs in with an Ed25519 key of its own for time,
`ssh/ntske_client_ed25519_key` beside its configuration file, made the first time it is needed,
kept, and written into the metrological log when it is made. It is not the key that opens the
node's OCPP connection. A CSMS reads it as `NTPClientController[id].SSHClientPublicKey` or
`ntske.sshClientPublicKey` (read only) and enrolls it at the time server, in its `authorized_keys`
or by an SSH user CA.


### 5.2 A channel of the connection to an SSH peer

With `"ssh": { "connection": "shared" }` (`SSHConnection` = `Shared`), the key exchange or the NTP
channel is one more channel of the SSH connection the node keeps to the host `hostname` names: the
host of one of its `ssh://` CSMS connections, or one of its SSH peers. Typical for a station behind
a Local Controller that serves time on its SSH listener.

- `port`, `user`, `hostKeyPins`, `hostCAs` and `onMismatch` do not apply and are refused: the
  channel is held to what **that connection** is held to, and the node signs in as it does there.
  `SSHClientPublicKey` then reads the key of that connection.
- That connection may be pinned, signed by a host CA, or learn its host key on first use: with
  `TrustOnFirstUse` = `HostKey` on probation until a signed pin set confirms it
  ([OCPP over SSH](../SecureConnections/SSH-Transport.md), section 10.4), or with `Ask` until an
  administrator confirms it. While its key is on probation, nothing but OCPP goes over it: the time
  server cannot be reached until the key is confirmed.
- Where nothing made the connection yet, the key exchange has it made. Where the host is no SSH
  peer of the node, the server cannot be reached, and no other way is tried. In `NTSSSH` the
  cookies the server handed out before keep NTP going in the meantime; in `NTPSSH` the server gives
  no time.
- Files written before say `"useOCPPConnection": true` for the same, and are read as they were.


### 5.3 Status

| OCPP 2.x (`NTPClientController[id].`, read only) | Meaning |
|---|---|
| `SSHHostKeyFingerprint` | The host key shown at the last key exchange (`NTSSSH`) or connection (`NTPSSH`). |
| `Problem` | `true` while the last host key was refused. |
| `SSHClientPublicKey` | The key the node signs in with (section 5.1). |

In `NTPSSH` one channel per server stays open from one round to the next, and is opened anew where
the server ended it. A server whose channel cannot be opened gives no time in that round, and is
never asked over UDP instead ([NTP over SSH](NTP-over-SSH.md), section 7).


## 6. TLS and SSH side by side

| | TLS (`NTS`, `NTPTLS`) | SSH, connection of its own | SSH, shared connection |
|---|---|---|---|
| What is checked always | name or address in the certificate, chain to a trusted root, validity | nothing but the host key | as the shared connection |
| Trust anchors | roots of the OS, roots for `nts`, roots without a purpose, a group `ntsca-<g>` | host key pins, SSH host CAs | as the shared connection |
| Pins | certificate and root, as fingerprint or key pin, up to 16 each | host keys up to 16, CAs up to 4 | - |
| Pinning narrows or replaces | narrows | replaces: it is the check | - |
| Trust on first use | `Root`, `Certificate`; no probation | never | `HostKey` with probation, or `Ask` |
| `OnPinMismatch` | `Refuse`, `Record`, `Accept` | `Refuse`, `Record`, `Accept` - the latter two let in anyone | - |
| Needs a correct clock | yes (validity, revocation) | no (pins); only for host certificates with a limited validity | as the shared connection |
| Needs the name or address dialled | yes | no (pins); yes (host certificates) | - |
| The node proves itself | not at all (anonymous) | its key for time | as on the shared connection |
| Allowed for the legal group | yes | yes | yes |

A time server dialled by its IP address with a pinned host key needs nothing but that address and
the key: no certificate authority, no name, and above all **no clock** - which is what a node that
is to learn the time has least of. That makes `NTSSSH` the mode of choice for a station without a
real-time clock and for a station whose time comes from its Local Controller; `NTS` over TLS stays
the mode for public time servers such as those of a national metrology institute.


## 7. NTP without authentication

In the mode `NTP` a server is asked over UDP and **held to nothing**: anybody on the path can
answer, and shift the time.

- **Refused for the legal group**, in the file, over OCPP 2.x and over OCPP 1.6 (e.g.
  `ntp.legal.mode = "NTSSSH,NTP"` is `Rejected`).
- Allowed for other groups, e.g. a local group whose network protects it otherwise. Pins,
  `RootCAs` and trust on first use are refused, and `OnPinMismatch` takes `Refuse` only.
- A server in clear text counts towards the quorum of its priority like any other. Keep it out of
  the priorities of authenticated servers.


## 8. Changing the configuration safely

The rules of [Secure Time Synchronization](README.md), sections 3.2.5 and 3.3, in short:

- **Dependent settings in one change.** A new server needs its `ServerURL`, a new group its id in
  `NTPController.ClientGroups`, and both are made only with the *DataConsistencyModel* `ACID` or
  `BASE` of [Safe & Secure Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md):
  `ACID` checks and applies the whole request as one change, `BASE` each group with its servers
  as one change, the legal group together with `ClockCtrlr`. Groups are made first and removed
  last. With `IndependentRequests` each entry is checked against the configuration as it is after
  the entries before it, and a new group or server is refused: enable servers before raising
  `MinServers`, lower `MinServers` before disabling servers.
- **The quorum must be reachable.** A quorum higher than the enabled servers is refused wherever
  it arrives, and a change is checked as the next start would read the file.
- **The legal time keeps the roots it rests on.** A root CA without which the legal group would
  believe fewer servers than its quorum, while it meets it now, is not deleted (`QuorumLost`,
  section 4.2).
- **The legal time keeps servers it finds by name.** Before a change of the legal group is put into
  effect, the names of its servers are resolved, with the name resolution in effect. A change after
  which fewer of its servers would be found by name than its quorum, while enough are found now, is
  refused (`QuorumLost`; 409 on the web interface). A change that loses servers by name and keeps
  the quorum is made, and says which servers in every entry (`TimeServersLost`), in the log and on
  the web interface. A server is found by the name it is dialled by: the host of its key exchange
  over NTS, its own host otherwise. One given by its address, and one on the connection shared with
  an SSH peer, need no name. Only names are asked, not whether a server answers on its port or with
  its certificate. A change that switches the legal group off is not asked, and neither is one while
  the legal group does not find its quorum by name now, so that a broken configuration can be
  repaired. Over OCPP no name server is asked over the connection the request came over, which the
  station reads nothing more from until it has answered ([DNS over OCPP](../SecureDNS/DNS-over-OCPP.md),
  section 7.2). In OCPP 1.6 such a refusal is `Rejected`, and may hold up a list changed one key at
  a time.
- **A group is removed only while it is switched off**, and a group other than `legal` is switched
  on only with a server.
- **Conditional updates.** An entry that names the value it expects to replace is `Rejected`
  (`ValueChanged`) where the value changed in the meantime, e.g. on the web interface; where the
  servers of a group changed meanwhile, every entry is, with a note to read them again. The same
  variable twice in one request is `InvalidValue`.
- **What could not be persisted is not put into effect** (`InternalError`).
- **OCPP 1.6.** One *ChangeConfiguration.req* per key, each checked against the configuration as
  it would be after it; a key that stands for several variables is applied as one `ACID` change.
  A list has one entry per server, in the order of `ntp.<group>.servers`, disabled servers
  included. An empty entry takes the entry before it (the default for the first), except in
  `ntske.<group>.aead` and `ntske.<group>.servers`, where it means "none". A shorter list's last
  entry holds for the servers after it; a longer list is `Rejected`. A list is written only for
  the servers it applies to in their mode, and is `Rejected` where it applies to none of them. A
  key `…`*n* that does not apply to its server is `Rejected`, unless it is empty. The keys
  `ntp.reboot.*` are not supported.
- **Every change is logged**: for the legal group in the secure metrological log, for the others in
  the security log, naming what changed and who changed it. A change made by anybody but the CSMS -
  on the web interface, on the command line, by a learned pin - is reported to the CSMS
  (section 9).

What a change of the time servers does to **name resolution** is checked on the other side: a change
of the name servers after which none of the NTS-KE servers of the legal group would resolve is
refused ([DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md), section 8). A change of
the time servers themselves is checked by their names (above).


## 9. Security events and monitoring

They are sent over OCPP 2.x and OCPP 1.6 alike, under the same names, not back to a CSMS for a
change it made itself, and wait in a queue on disk while the CSMS is out of reach.

| Security event | When | `techInfo` |
|---|---|---|
| `SettingSystemTime` | A check of the legal group found the clock off by at least `TimeAdjustmentReportingThreshold`; once, and again only after a check found it closer. | `nts.groups.<id>: the clock is ±x.xxx s off, the threshold is N s` |
| `ReconfigurationOfSecurityParameters` | A group was changed, added or removed by anybody but the CSMS, or a pin was learned on first use. | `nts.groups.<id>: <changes> (by <origin>)` |
| `LegalTimeLimited` | The legal group reached `MaxErrors`. | `nts.groups.legal: N errors in a row` |
| `LegalTimeRestored` | A round of the legal group produced a time again after that. | `nts.groups.legal: a round produced a time again` |
| `InvalidTimeServerCertificate` | A handshake over TLS was refused: no certificate, wrong name, untrusted chain, or a pin mismatch with `Refuse`. Once per change of the verdict. | the server, the outcome, the fingerprints of certificate and root |
| `TimeServerCertificateChanged` | A server was believed with another certificate or root than before. | the server, the old and the new fingerprints |
| `TimeServerPinMismatchTolerated` | A server over TLS was used despite a pin mismatch, by `Record` or `Accept`. Once per change of the verdict. | the server, the outcome, the fingerprints of certificate and root, what it is held to |
| `InvalidTimeServerHostKey` | A server over an SSH connection of its own showed a host key that neither a pin nor a host CA vouches for, or an invalid host certificate: refused, or used by `Record` or `Accept`. Once per change of the verdict. | `ssh://<host>`, the host key it showed, refused or used, and why |
| `TimeServerHostKeyChanged` | A server over an SSH connection of its own was believed with another host key than before, between starts as well. | `ssh://<host>`, the old and the new host key |
| `TimeServerAuthenticationFailed` | A server over an SSH connection of its own did not take the node's key. Once per change of the verdict. | `ssh://<host>`, the login, and what the server answered |
| `InvalidSSHAlgorithms` | A server over an SSH connection of its own does not signal strict KEX, and was refused before it showed its host key. Once per change of the verdict. | `ssh://<host>`, and why |

A server on a shared SSH connection (section 5.2) has none of the last four: its host key and its
login are the SSH peer's, and what they come to is news of that connection.

The `techInfo` is cut at 255 characters; the log keeps all of it.

**Monitoring.** `NTPController.LegalTime`, `NTPClientGroupController.Limited` and
`NTPClientController.Problem` are meant to be monitored with a `Delta` monitor, and so are
`CertificatePins` and `RootPins` of a server that learns on first use. Monitors of the kinds
`Delta`, `UpperThreshold` and `LowerThreshold` can be set on every variable of the NTP controllers
and on every variable of `ClockCtrlr` but `DateTime`.


## 10. Synchronization and tests on demand

Two requests of [Synchronization and Time Server Tests on Demand](SyncNetworkTime.md), in both OCPP versions:

| Request (CSMS → CS) | Fields | What the node does |
|---|---|---|
| `SyncNetworkTime` | `requestId`, `group` (default `legal`) | Asks the group now, in a round that counts as any other, towards `MaxErrors` included. |
| `TestTimeServer` | `requestId`; OCPP 2.x: `client` (the instance of `NTPClientController`); OCPP 1.6: `server` (a host of `ntp.<group>.servers`) and `group` | Asks one server step by step: name resolution, connection, certificate or host key, key exchange, time. Changes nothing the legal time rests on, but judges the certificate and learns on first use as any key exchange does. |

Both are answered at once; the outcome follows in a *NotifyNetworkTimeResultRequest* with the same
`requestId`. A request is refused with `UnknownGroup`, `UnknownClient` (OCPP 2.x), `UnknownServer`
(OCPP 1.6), `Disabled` or `Busy`: one requested round or test runs at a time. Under
[Signed OCPP Messages](../SignedMessages/README.md) they need the permission `nts:run`.


## 11. Examples

### 11.1 The configuration file

A legal group of three servers and a local group of one:

- `legal-1` and `legal-2`: two NTS servers of a national metrology institute, whose root CA was
  installed as `NetworkTimeRootCertificate` in the group `legal`, pinned to that root and its
  announced successor;
- `legal-3`: the CPO's own NTS server, its key exchange over SSH, pinned with its current and its
  next host key. The three share priority 0, and two of them must agree;
- `lc`: the Local Controller the station dials over `ssh://10.10.0.1`, whose NTS-KE subsystem is
  asked on that connection, for the local group.

```json
"nts": { "groups": {
  "legal": {
    "minServers":         2,
    "checkEverySeconds":  900,
    "legalTimeAuthority": "PTB",
    "servers": [
      { "id": "legal-1", "hostname": "ptbtime1.ptb.de",
        "rootGroup": "legal",
        "rootFingerprints": [ "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E",
                              "3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" ] },
      { "id": "legal-2", "hostname": "ptbtime2.ptb.de",
        "rootGroup": "legal",
        "rootFingerprints": [ "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E",
                              "3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" ] },
      { "id": "legal-3", "hostname": "203.0.113.123",
        "ssh": { "hostKeyPins": [ "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI",
                                  "SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4" ] } }
    ] },
  "local": {
    "enabled":           true,
    "minServers":        1,
    "checkEverySeconds": 60,
    "servers": [
      { "id": "lc", "hostname": "10.10.0.1", "ssh": { "connection": "shared" } }
    ] }
} }
```

`legal-3` and `lc` are in the mode `NTSSSH` because their entries have `ssh`. Every `onMismatch`
is left at `refuse`, and is therefore not written.


### 11.2 The same through OCPP 2.x

The root CA is installed beforehand with *InstallCertificateRequest*, `certificateType`
`NetworkTimeRootCertificate` and `certificateGroup` `legal`. Then one *SetVariablesRequest* with
`"dataConsistencyModel": "ACID"`; the station had the legal group with the four PTB servers
`legal-1` to `legal-4`, and no local group.

```json
{
  "setVariableData": [
    { "component": { "name": "NTPController" },                                 "variable": { "name": "ClientGroups"       }, "attributeValue": "legal,local" },
    { "component": { "name": "NTPClientGroupController", "instance": "legal" }, "variable": { "name": "Clients"            }, "attributeValue": "legal-1,legal-2,legal-3" },
    { "component": { "name": "NTPClientGroupController", "instance": "legal" }, "variable": { "name": "LegalTimeAuthority" }, "attributeValue": "PTB" },
    { "component": { "name": "NTPClientController", "instance": "legal-1" },    "variable": { "name": "RootCAs"            }, "attributeValue": "legal" },
    { "component": { "name": "NTPClientController", "instance": "legal-1" },    "variable": { "name": "RootPins"           }, "attributeValue": "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E,3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" },
    { "component": { "name": "NTPClientController", "instance": "legal-2" },    "variable": { "name": "RootCAs"            }, "attributeValue": "legal" },
    { "component": { "name": "NTPClientController", "instance": "legal-2" },    "variable": { "name": "RootPins"           }, "attributeValue": "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E,3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" },
    { "component": { "name": "NTPClientController", "instance": "legal-3" },    "variable": { "name": "ServerURL"          }, "attributeValue": "203.0.113.123" },
    { "component": { "name": "NTPClientController", "instance": "legal-3" },    "variable": { "name": "Mode"               }, "attributeValue": "NTSSSH" },
    { "component": { "name": "NTPClientController", "instance": "legal-3" },    "variable": { "name": "SSHHostKeyPins"     }, "attributeValue": "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI,SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4" },
    { "component": { "name": "NTPClientGroupController", "instance": "local" }, "variable": { "name": "Clients"            }, "attributeValue": "lc" },
    { "component": { "name": "NTPClientController", "instance": "lc" },         "variable": { "name": "ServerURL"          }, "attributeValue": "10.10.0.1" },
    { "component": { "name": "NTPClientController", "instance": "lc" },         "variable": { "name": "Mode"               }, "attributeValue": "NTSSSH" },
    { "component": { "name": "NTPClientController", "instance": "lc" },         "variable": { "name": "SSHConnection"      }, "attributeValue": "Shared" },
    { "component": { "name": "NTPClientGroupController", "instance": "local" }, "variable": { "name": "MinServers"         }, "attributeValue": "1" },
    { "component": { "name": "NTPClientGroupController", "instance": "local" }, "variable": { "name": "MinInterval"        }, "attributeValue": "60" },
    { "component": { "name": "NTPClientGroupController", "instance": "local" }, "variable": { "name": "MaxInterval"        }, "attributeValue": "60" },
    { "component": { "name": "NTPClientGroupController", "instance": "local" }, "variable": { "name": "Enabled"            }, "attributeValue": "true" }
  ]
}
```

`legal-4` is taken out of `Clients` and removed; `legal-1` and `legal-2` keep their host names.
The CSMS then reads `NTPClientController[legal-3].SSHClientPublicKey` and enrolls that key at the
time server `203.0.113.123`.


### 11.3 The same through OCPP 1.6

The root CA is installed beforehand with *InstallCertificate.req*, extended as in OCPP 2.x by
`NetworkTimeRootCertificate` and `certificateGroup`. Then one *ChangeConfiguration.req* per key, in
this order, each checked against the configuration as it would be after it. The local group can
be set only where the station has one already, as groups cannot be made over OCPP 1.6.

```
ntp.legal.servers           = "ptbtime1.ptb.de, ptbtime2.ptb.de, 203.0.113.123"
ntske.legal.sshHostKeyPins.3 = "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI, SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4"
ntp.legal.rootCAs           = "legal"
ntske.legal.rootPins.1      = "9D2E4F6A…C6D8E, 3C9D71E0…B8C0D2"
ntske.legal.rootPins.2      = "9D2E4F6A…C6D8E, 3C9D71E0…B8C0D2"
ntp.legal.authority         = "PTB"
ntp.local.servers           = "10.10.0.1"
ntske.local.sshConnection   = "Shared"
ntp.local.minServers        = 1
ntp.local.minInterval       = 60
ntp.local.enabled           = true
```

(Fingerprints shortened with `…` here; the keys take them in full.) `ntp.legal.rootCAs` is written
only for the two servers over TLS, which it applies to. `ntp.legal.servers` names three servers
where there were four, and so removes the fourth; its third entry replaces the host of the third
server, which keeps its id `legal-3`. The host key pins of the third server put it over SSH in the
mode `NTSSSH`, and `Shared` puts the local server over SSH on the connection to its SSH peer:
`ntp.<group>.mode` alone puts no server over SSH on a connection of its own, which would be held to
nothing ([NTS Key Establishment over SSH](NTS-over-SSH.md), section 7.1).


## 12. Recommended profiles

| Situation | Mode | Server authentication |
|---|---|---|
| Legal time from a national metrology institute | `NTS` | `rootGroup` of the root CA installed for it, plus root pins of that root and its successor; `Refuse`; at least three servers and a quorum of two; `legalTimeAuthority` set |
| Station without a real-time clock | `NTSSSH` by IP address | host key pins of the current and the next key |
| Many time servers, rotating keys | `NTSSSH` | an SSH host CA (`hostCAs`) |
| Station behind a Local Controller | `NTSSSH`, `shared` | what the OCPP connection to the Local Controller is held to |
| UDP port 123 out of reach | `NTPSSH`, own or `shared` connection | as for `NTSSSH`; costs accuracy, so not where UDP works |
| Smart meter gateway (Germany) | `NTPTLS` | `rootGroup` of the gateway's root CA, plus root pins |
| Laboratory, commissioning | `NTS` | `trustOnFirstUse` `Root`; for SSH a host key pin taken from the server, never `Accept` |
| Rolling out pins in a fleet | any | `Record` for a few weeks, watch the metrological log, then `Refuse` |

In every profile: never `NTP` for anything legal time rests on; prefer root pins to certificate
pins; and resolve the names of time servers through encrypted name servers
([DNS Client Configuration](../SecureDNS/DNSClientConfiguration.md), section 11), or dial them by IP
address.


## 13. Implementation status

Built in the reference implementation, with tests: everything above, unless listed here.

**Not implemented**

- **`ntp.reboot.allowJumps`** of OCPP 1.6: the node never steps its clock, so there is no jump to
  allow, and the key is not supported.
- **SSHFP records** do not vouch for a host key; only pins and host CAs do.
- **A handshake with each changed time server** before a change is put into effect. A change of the
  time servers is checked by their names only (section 8).

**Where it differs from the papers**

- Secure Time Synchronization, section 3.2.4, skips the validity checks for the first request per
  server after a reboot. The reference implementation skips them until the legal time has found a
  time, asks them at the time found from then on, and holds a server whose certificate is not
  valid at the time found out of its round (section 4.8).

- Secure Time Synchronization, section 3.2.4, speaks of fingerprints of the whole certificate. The
  reference implementation takes key pins (`spki:`, `sha256//`) beside them, for time servers as
  for name servers (section 4.3).
- Section 3.3.2 there says that without `rootCAs` the root CAs of the system vouch only when no
  `NetworkTimeRootCertificate` is installed. The reference implementation asks the roots of the
  system for every server that names no root group (section 4.2): name a group wherever it matters.
- `RootCAs` takes up to 50 characters by the paper, a group of the node at most 24.

**Where the code is**

- Configuration: [`NTSConfiguration.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSConfiguration.cs),
  [`NTSSection.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSSection.cs),
  [`NTSServerConfiguration.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSServerConfiguration.cs),
  [`NTSServerSSH.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSServerSSH.cs) (the `ssh` object),
  [`ServerPins.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/ServerPins.cs) and
  [`TimeServerModes.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/TimeServerModes.cs) in WWCP_Node.
- OCPP: [`NTSDeviceModel.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/NTSDeviceModel.cs)
  with its `.Writing.cs` and `.Keys16.cs`, `NTSRootCertificates.cs` and `DeviceModelBridge.NetworkTime.cs`,
  and the components [`NTPController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/NTPController.cs),
  [`NTPClientGroupController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/NTPClientGroupController.cs) and
  [`NTPClientController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/NTPClientController.cs) in WWCP_OCPP.
- The time client: [Vanaheimr/Norn](https://github.com/Vanaheimr/Norn).


## 14. Relation to other white papers

- [Secure Time Synchronization for OCPP](README.md): NTS, rounds, quorum and legal time, and the
  full definition of `NTPController`, `NTPClientGroupController`, `NTPClientController`, their
  commands, events and OCPP 1.6 keys. This paper follows its definitions.
- [NTS Key Establishment over SSH](NTS-over-SSH.md) and [NTP over SSH](NTP-over-SSH.md): the
  protocols of the modes `NTSSSH` and `NTPSSH`, their variables of SSH, and why a host key is never
  learned on first use.
- [DNS Client Configuration for OCPP](../SecureDNS/DNSClientConfiguration.md): the same pins, root
  groups, `OnPinMismatch` and trust on first use for name servers, and the name servers that
  resolve the names of the time servers.
- [Critical Legal Time Services](CriticalLegalTimeServices.md): why legal time fails closed
  and why several servers must agree.
- [OCPP over SSH](../SecureConnections/SSH-Transport.md) and
  [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md): how a CSMS connection is
  authenticated, which is what a time server on a shared connection inherits, and the stricter
  trust on first use with probation.
- [Safe & Secure Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md): `ACID` and
  `BASE` changes of dependent variables.
- [Signed OCPP Messages](../SignedMessages/README.md): the permission `nts:run` of the requests of
  section 10.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
