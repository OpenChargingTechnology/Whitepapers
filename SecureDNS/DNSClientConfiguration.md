# DNS Client Configuration for OCPP

**Version 0.2**, 2026-12-17

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS) (DNS client and transports), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (configuration, pins, root CAs), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 2.x Device Model and OCPP 1.6 keys), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation)

A charging station, an OCPP Local Controller or any other node of the reference implementation
resolves every host name through one DNS client of its own: the name of its CSMS, of its NTS-KE
servers, of its firmware and log file servers. This paper is the **configuration reference** of
that client. It collects in one place what can be configured, in the configuration file, in the
OCPP 2.x Device Model and in OCPP 1.6 configuration keys, and above all how each name server is
**authenticated**:

- over **TLS** (DNS over TLS, DNS over HTTPS): the name check, root CAs and groups of root CAs,
  certificate pins, root pins and key pins, what a mismatch leads to, and trust on first use;
- over **SSH** (DNS over SSH): host key pins, SSH host CAs, the shared connection to an SSH peer,
  and why nothing is learned on first use;
- over **Multicast DNS**: why a name under `.local` authenticates nothing, and what a connection
  to such a host is held to instead.

Why these mechanisms exist, and the protocols themselves, are the subject of other papers:
[Secure Name Resolution for OCPP](README.md) (the threat model, DNS over TLS and
HTTPS, the strict usage profile, the `DNSClientController` and `DNSServerController` components)
and [DNS over SSH](DNS-over-SSH.md) (the subsystem, its identities, the transport
`SSH`). This paper does not repeat their reasoning; it says what is configured and how, as built,
and points to the section that explains it.


## Contents

1. [The DNS client of a node](#1-the-dns-client-of-a-node)
2. [Settings of the client](#2-settings-of-the-client)
3. [Name servers and transports](#3-name-servers-and-transports)
4. [Name servers over TLS and HTTPS](#4-name-servers-over-tls-and-https)
5. [Name servers over SSH](#5-name-servers-over-ssh)
6. [TLS and SSH side by side](#6-tls-and-ssh-side-by-side)
7. [Multicast DNS](#7-multicast-dns)
8. [Changing the configuration safely](#8-changing-the-configuration-safely)
9. [Security events](#9-security-events)
10. [Examples](#10-examples)
11. [Recommended profiles](#11-recommended-profiles)
12. [Implementation status](#12-implementation-status)
13. [Relation to other white papers](#13-relation-to-other-white-papers)


## 1. The DNS client of a node

- **One client, used by everyone.** A node keeps one DNS client, configured by the section `dns`
  of its configuration file. Every client of the node that dials a host by name - OCPP over
  WebSocket and over SSH, NTS-KE and NTP over TLS, SFTP, HTTPS downloads - is handed that DNS
  client and resolves through it. No host name is resolved by the operating system; doing so is
  treated as a bug, because it would bypass every setting of this paper.
- **One configuration, three views.** The section `dns` of the configuration file is what the
  node acts on. Its web interface and its HTTP API read and write that section in the same shape,
  and the OCPP 2.x components `DNSClientController` and `DNSServerController` and the OCPP 1.6
  keys `dns.*` are mapped onto it. A change through any of them is a change of the file, checked
  by the same rules, so the views can never disagree.
- **Changes take effect at once**, without a restart, for every service of the node.
- **What the file does not say** is left as the node was built with. A node built with nothing
  asks the name servers of its operating system (section 2, `ServerSource`).


## 2. Settings of the client

| Configuration file (`dns.`) | OCPP 2.x (`DNSClientController.`) | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| `enabled` | `Enabled` | `dns.enabled` | `true` | Whether names are resolved at all. Switched off, nothing is resolved, the name of the CSMS included; the servers are kept. |
| `servers` | `Servers` (ids), `ServerSource` | `dns.servers` (addresses) | the name servers of the operating system | The name servers (section 3). `"servers": null` in the file, or `ServerSource` = `System`, goes back to those of the operating system. |
| `queryTimeoutSeconds` | `QueryTimeout` | `dns.queryTimeout` | 10 s | How long one query may take, unless the server has a timeout of its own. 0.1 to 120 s. |
| `maxRetries` | `MaxRetries` | `dns.maxRetries` | 1 | How often a server that did not answer, or answered `SERVFAIL`, is asked again. |
| `recursionDesired` | `RecursionDesired` | `dns.recursionDesired` | `Set` | The RD bit: `true`/`Set`, `false`/`Unset`, `null`/`Default` (left to the server). |
| `useCache` | `UseCache` | `dns.useCache` | `true` | Whether answers are cached for their time to live. |
| `serveStaleSeconds` | `ServeStale` | `dns.serveStale` | 86400 s | How long an answer may still be used after its time to live has run out, while no name server answers at all (RFC 8767). 0 to 604800 s; `0`: never ([DNS over OCPP](DNS-over-OCPP.md), section 7.4). |
| `dnssecOK` | `DNSSECOK` | `dns.dnssecOK` | `false` | Whether the DO bit is set, i.e. whether DNSSEC signatures are asked for. |
| `followCNAMEs` | `FollowCNAMEs` | `dns.followCNAMEs` | `true` | Whether CNAME and DNAME chains are followed. |
| `maxCNAMEFollows` | `MaxCNAMEFollows` | `dns.maxCNAMEFollows` | 8 | How far. |
| `encryptedOnly` | `EncryptedOnly` | `dns.encryptedOnly` | `false` | Whether only servers asked over TLS, HTTPS or SSH, or over an encrypted OCPP connection, are asked (section 8). |
| `multicast` | `Multicast*` | `dns.multicast.*` | off | Multicast DNS for names under `.local` (section 7). |
| - | `MaxServers` (ro) | - | 16 | The most name servers a node takes. |
| - | `UDPPayloadSize`, `ClientSubnet` (ro) | - | fixed at start | The EDNS(0) payload size and client subnet sent. |

All configured servers are asked **in parallel**, and the first valid answer is taken. The security
of name resolution is therefore that of the **weakest** server: one server in clear text undoes
every pin of the others ([Secure Name Resolution](README.md), section 2.4). A set that
mixes encrypted and unencrypted servers is warned about in the log and on the web interface;
`encryptedOnly` makes the node ask only the encrypted ones.

`ServerSource` = `System` means the servers the node was started with, those of the operating
system, asked by the node's own client over UDP and **held to nothing**. It is refused while
`EncryptedOnly` is `true`.


## 3. Name servers and transports

A name server is one entry of `dns.servers`, one instance of `DNSServerController` in OCPP 2.x.

| Configuration file (`dns.servers[n].`) | OCPP 2.x (`DNSServerController[id].`) | OCPP 1.6 | Meaning |
|---|---|---|---|
| `id` | the *instance* | the place *n* in `dns.servers` | Lower case letters, digits and hyphens, beginning with a letter, at most 50 characters. Without one, `dns-<n>`. A server keeps its id whatever its address becomes. |
| `address` (or `domainName`) | `Address` | `dns.servers` | An IP address (recommended) or a domain name. |
| `port` | `Port` | `dns.ports` | Default by transport, see below. |
| `transport` | `Transport` | `dns.transports` | See below. |
| `queryTimeoutSeconds` | `QueryTimeout` | `dns.queryTimeouts` | A timeout of this server's own. |

A server may also be written as a plain string, `"192.0.2.53"`, meaning UDP on port 53.

| Transport | Encrypted | Default port | The server is authenticated by | Section |
|---|---|---|---|---|
| `UDP`, `TCP` | no | 53 | nothing | - |
| `TLS` (DNS over TLS, RFC 7858) | yes | 853 | its X.509 certificate | 4 |
| `HTTPS` (DNS over HTTPS, RFC 8484, POST) | yes | 443 | its X.509 certificate | 4 |
| `HTTPS_GET` (DNS over HTTPS, GET) | yes | 443 | its X.509 certificate | 4 |
| `SSH` (DNS over SSH) | yes | 22 | its host key | 5 |
| `OCPP` (DNS over OCPP) | as its OCPP connection | - | its OCPP connection | 3 |

The OCPP 2.x `valuesList` of `Transport` is `UDP`, `TCP`, `TLS`, `HTTPS`, `HTTPS_GET`, `SSH`, `OCPP`. The
configuration file also takes the further transports of Hermod by their names (`HTTPS_Binary`,
`HTTPS_JSON`, and `HTTP`, `HTTP_Binary`, `HTTP_JSON` without encryption, for tests); every `HTTPS*`
transport is authenticated as `HTTPS` is, every `HTTP*` transport counts as clear text.

Which settings a server takes depends on its transport. A setting that does not apply to it is
**refused**, never silently ignored: a pin for a server asked over UDP, a certificate pin for a
server asked over SSH, an `ssh` object for a server asked over TLS.

**Over OCPP.** A name server asked with `ResolveDNS` over one of the node's OCPP connections
([DNS over OCPP](DNS-over-OCPP.md)) names that connection in the place of an address and a port:

```json
{ "id": "lc", "transport": "OCPP", "ocpp": { "connection": "lc1", "timeoutSeconds": 5 } }
```

`ocpp.connection` is the id of the connection on the Connections page, `CentralSystem` over
OCPP 1.6; `ocpp.timeoutSeconds` is the `timeout` of its requests, 1 to 30 s, 10 by default
(`OCPPTimeout`). An address, a port, pins, root CAs, `trustOnFirstUse`, `onMismatch` and `ssh`
are refused: the server is held to what its connection is held to. The outcome of its last request
is `OCPPStatus` (`dns.ocppStatus` in OCPP 1.6). Whether the node itself answers the nodes below it
over OCPP is `dns.ocppResolver` ([DNS over OCPP](DNS-over-OCPP.md), section 7.6).


## 4. Name servers over TLS and HTTPS

### 4.1 Three questions

At every TLS handshake with a name server, the node asks three questions in this order. A *no* to
any of them ends the handshake ([Secure Name Resolution](README.md), section 2.3):

1. **Is the certificate issued for the server?** For the name or the IP address it is dialled at.
   This check is never relaxed, by no pin and no other setting. A server dialled by its IP address
   needs that address as a *Subject Alternative Name* of its certificate.
2. **Does its chain end at a root the node trusts for name servers?** See section 4.2.
3. **Is it a certificate, and a root, the server is held to?** See section 4.3.

Pins, root groups and trust on first use only ever **narrow** what is believed. None of them
makes a certificate believable that question 1 or 2 refuses: a server with a self-signed
certificate is believed by installing that certificate as a root CA for name servers, not by
pinning it or by being the first to be asked.


### 4.2 Root CAs and groups of root CAs

| Where a chain may end | Vouches for name servers |
|---|---|
| A root CA of the operating system | yes, unless the server names a root group. These are usually the whole Web PKI, so such a server should be held to root pins. |
| A root CA of the node's store installed with the usage `dns` (OCPP: `NameServerRootCertificate`) | yes |
| A root CA of the node's store installed for another purpose (`ocpp`, `nts`, ...) | no |
| A root CA of the node's store installed without a purpose | yes, for every purpose, name servers included |
| A root CA of the node's store that the server is held to by a root pin | yes, for that server, when it names no root group |

**Groups of root CAs.** A root CA for name servers may be installed with a `certificateGroup`
(OCPP 2.x *InstallCertificateRequest*, extended by the certificate type
`NameServerRootCertificate` and the property `certificateGroup`;
[Secure Name Resolution](README.md), section 3.1.3). In the node's store it is then
also marked `dnsca-<group>`. A server that names a group is anchored at the roots of that group
**alone**: not at a root of the operating system, not at one installed without a purpose, and not
at a pinned root outside the group. Root pins narrow that further.

| Configuration file | OCPP 2.x | OCPP 1.6 | Limits |
|---|---|---|---|
| `rootGroup` | `RootCAs` | `dns.rootCAs` (one entry per server) | up to 24 letters, digits, `-` or `_` |

The marks are per service: the group `legal` of the roots for time servers (`ntsca-legal`,
[Secure Time Synchronization](../SecureTimeSync/README.md), section 3.2.4) is not a group of the
roots for name servers, and the roots a CSMS connection is held to (`ocppca-<group>`) are not
either.

A root CA that the chain of a configured name server ends at is deleted only after the same check
as a change of the configuration (section 8). Once it is gone, the connections to the name servers
believed through it are closed.


### 4.3 Pins

A server can be held to

- **certificate pins**: the certificates it may show, any one of them - e.g. the current one and
  its announced successor; and/or
- **root pins**: the root CAs its chain may end at, any one of them - e.g. the current root and
  its successor.

Each pin is written in one of two forms, and both forms may stand in one list:

| Form | Written as | Matches | Survives a renewal of the certificate |
|---|---|---|---|
| **Fingerprint** of the whole certificate | 64 hexadecimal digits, with or without colons, as `openssl x509 -fingerprint -sha256` writes it | that one certificate | no |
| **Key pin**: SHA-256 over the DER encoded *SubjectPublicKeyInfo* | `spki:` and 64 hexadecimal digits, or `sha256//` and base64, as curl and the pin sets of RFC 7469 write it | every certificate with that key | yes, as long as the key is kept |

In DANE terms (selector and matching type), a certificate fingerprint is `0 1`, a key pin `1 1`. A key pin set
published for the out-of-band key-pinned profile of
[RFC 7858, section 4.2](https://datatracker.ietf.org/doc/html/rfc7858#section-4.2) can be taken as
it is, with the prefix `sha256//`.

| Configuration file | OCPP 2.x | OCPP 1.6 | Limits |
|---|---|---|---|
| `certificateFingerprint` or `certificateFingerprints` | `CertificatePins` (comma separated) | `dns.certificatePins.`*n* | up to 16 |
| `rootFingerprint` or `rootFingerprints` | `RootPins` (comma separated) | `dns.rootPins.`*n* | up to 16 |

*n* is the place of the server in `dns.servers`, from 1. An OCPP 1.6 value has at most 500
characters, so about 7 fingerprints fit into one key. In OCPP 2.0.1 at most 15 fingerprints without
colons fit into one *SetVariableData* (1000 characters), in OCPP 2.1 all 16.

A certificate pin no longer matches once the server's certificate is renewed, unless it is a key
pin and the key was kept. **Root pins are usually the better choice**: a root stays for years.


### 4.4 What a mismatch leads to

| Configuration file | OCPP 2.x | OCPP 1.6 |
|---|---|---|
| `onMismatch` | `OnPinMismatch` | `dns.onPinMismatch` (one entry per server) |

| Value | The server | Logged |
|---|---|---|
| `Refuse` *(default)* | is not used | security log; security event `InvalidNameServerCertificate` |
| `Record` | is used all the same | security log **and** secure metrological log, as evidence; security event `NameServerPinMismatchTolerated` |
| `Accept` | is used all the same | security log; security event `NameServerPinMismatchTolerated` |

`Record` and `Accept` are meant for planned transitions and for the first weeks of rolling out pins
in a fleet. Over TLS they are less dangerous than over SSH, because questions 1 and 2 of section 4.1
are still asked: a mismatch tolerated is still a certificate for the right name from a trusted root.
`OnPinMismatch` is only allowed for a server that is held to a pin or learns one.


### 4.5 Trust on first use

| Configuration file | OCPP 2.x | OCPP 1.6 | Values |
|---|---|---|---|
| `trustOnFirstUse` | `TrustOnFirstUse` | `dns.trustOnFirstUse` (one entry per server) | `None` *(default)*, `Root`, `Certificate` |

- `Root`: the fingerprint of the root CA that the chain of the **first believed** certificate ended
  at becomes a root pin.
- `Certificate`: the fingerprint of that certificate itself becomes a certificate pin.
- **Only from a believed certificate.** Nothing is learned from a certificate that fails question
  1 or 2, nor from one that was only tolerated by `Record` or `Accept`. When a pin of that kind is
  set already, nothing is learned.
- **Learned is configured.** The pin is written into the configuration file as if somebody had
  typed it: shown on the web interface, changed and removed there. Its OCPP variable
  (`CertificatePins`, `RootPins`) changes without a request of the CSMS; a CSMS that wants to know
  sets a `Delta` monitor on it. The learning itself is logged and reported once as
  `ReconfigurationOfSecurityParameters`, naming the server and the pin.
- **Learn the root.** A server certificate is renewed every few months, and a learned certificate
  pin turns every renewal into a mismatch; its root stays for years.

Trust on first use over TLS has **no probation**: unlike a key pin of a CSMS connection
([Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md), section 5.6), it narrows a
check that still takes place, and the first server cannot be any server, only one with a valid
certificate for the name or address dialled.


### 4.6 Change detection and status

Independent of pins, the node remembers per server the certificate and root it was last believed
with, and since when, across restarts. A server that shows another certificate than before is
logged as a warning and reported as `NameServerCertificateChanged`, even when no pin forbids it.

| OCPP 2.x (`DNSServerController[id].`, read only) | Meaning |
|---|---|
| `CertificateStatus` | The verdict of the last handshake: `Accepted`, `Recorded`, `Tolerated`, `PinMismatch`, `Untrusted`, `WrongName`, `NoCertificate`; empty before the first and for clear text transports. |
| `CertificateFingerprint` | The fingerprint of the certificate shown at the last handshake. |
| `RootFingerprint` | The fingerprint of the root its chain ended at. |
| `KnownSince` | Since when the server is believed with its current certificate. |
| `Problem` | `true` while the last handshake was refused. Meant to be monitored. |

A CSMS that wants to pin a server it has not pinned yet can read `CertificateFingerprint` or
`RootFingerprint` and write it back as a pin.


### 4.7 Revocation

Where a certificate of the chain names a CRL distribution point or an OCSP responder, revocation is
checked, whatever root the chain ends at, within 3 seconds. A certificate known to be revoked is
refused (`Untrusted`); a status that cannot be obtained is not held against the certificate, as an
attacker who can intercept the handshake can usually block the fetch as well. Root groups and pins
are the stronger protection.


## 5. Name servers over SSH

### 5.1 A connection of its own

A server with `"transport": "SSH"` is asked over the subsystem `dns@open.charging.cloud` of
[DNS over SSH](DNS-over-SSH.md). Its settings are an object `ssh` in its entry - the same
words a time server whose key exchange goes over SSH uses
([NTS over SSH](../SecureTimeSync/NTS-over-SSH.md), section 7):

| Configuration file (`dns.servers[n].ssh.`) | OCPP 2.x (`DNSServerController[id].`) | OCPP 1.6 | Meaning |
|---|---|---|---|
| `port` (or the server's `port`) | `Port` | `dns.ports` | The SSH port, 22 by default. |
| `user` | `SSHUserName` | `dns.sshUserNames` | The login, at most 32 characters. Empty: the name the node calls itself (`SecurityCtrlr.Identity`). |
| `hostKeyPins` | `SSHHostKeyPins` | `dns.sshHostKeyPins.`*n* | The host keys the server may show, up to 16, as SHA-256 fingerprints in the notation of `ssh-keygen -l`: `SHA256:` and 43 characters of base64. MD5 fingerprints are refused. |
| `hostCAs` | `SSHHostCAs` | `dns.sshHostCAs.`*n* | SSH CA keys that may sign the server's host certificate, up to 4, in the same notation. The certificate must name the address dialled as a principal. |
| `onMismatch` | `OnPinMismatch` | `dns.onPinMismatch` | `Refuse` *(default)*, `Record`, `Accept`; see below. |
| `connection` | `SSHConnection` | `dns.sshConnection` | `dedicated` *(default)* or `shared` (section 5.2). |

- **A server nobody could believe is never stored.** A server over SSH with neither a host key pin,
  nor a host CA, nor a shared connection is refused when it is written, in the file as over OCPP
  (`reasonCode` `InvalidSSHHostKeyConfig`).
- **The host key is the only check.** There is no name, no chain and no clock to check, so
  `Record` and `Accept` let in **any** server that answers at that address. They are meant for
  test benches and for moving to a new host key that is not pinned yet, not for the field. A host
  key used that nothing vouched for is reported as `InvalidNameServerHostKey` every time the
  verdict changes.
- **Nothing is learned on first use.** `TrustOnFirstUse` stays `None` for a server over SSH:
  unlike over TLS (section 4.5), a learned host key would narrow nothing, it would be the whole
  check. A host key is pinned by the CSMS, at commissioning, or taken from the `hostKeys` of an
  `InstallSSHKey` response ([DNS over SSH](DNS-over-SSH.md), section 7.3).
- **SSHFP records** authenticate nothing here: they would have to be resolved through a resolver
  that is already trusted.
- `CertificatePins`, `RootPins`, `RootCAs` and `TrustOnFirstUse` do not apply to a server over SSH
  and are refused.

**The node's key.** The node signs in with an Ed25519 key of its own for the purpose `DNS`
(`SSHClientController.ClientPublicKey[DNS]`, read through `DNSServerController.SSHClientPublicKey`),
not with the key that opens its OCPP connection. The resolver is given that key.


### 5.2 A channel of the connection to an SSH peer

With `"ssh": { "connection": "shared" }` (`SSHConnection` = `Shared`), the subsystem is one more
channel of the SSH connection the node already keeps to the host `address` names: the host of one
of its `ssh://` CSMS connections, or one of its SSH peers. Typical for a station behind a Local
Controller.

- `port`, `user`, `hostKeyPins`, `hostCAs` and `onMismatch` do not apply and are refused: the
  channel is held to what **that connection** is held to.
- That connection may be pinned, signed by a host CA, or learn its host key on first use: with
  `TrustOnFirstUse` = `HostKey` on probation until a signed pin set confirms it
  ([OCPP over SSH](../SecureConnections/SSH-Transport.md), section 10.4), or with `Ask` until an
  administrator confirms it, the default for a host under `.local` (section 7). So a name server
  on a shared connection can, indirectly, be one whose key was learned - by the stricter rules of
  the connection it shares.
- A server on a shared connection does not count for resolving the name of that very connection:
  a change after which a CSMS connection's host name would only resolve through itself is refused
  (`CSMSUnreachable`).


### 5.3 Status

| OCPP 2.x (`DNSServerController[id].`, read only) | Meaning |
|---|---|
| `SSHStatus` | The outcome of the last attempt: `Accepted`, `PinMismatch`, `Untrusted` (invalid host certificate), `WeakAlgorithms` (no strict KEX, or only algorithms the node must not use), `AuthenticationFailed`, `SubsystemRefused`, `NoSSHPeer`. |
| `SSHHostKeyFingerprint` | The host key shown at the last handshake. OCPP 1.6: `dns.sshHostKeyFingerprints`. |
| `KnownSince` | Since when the server is believed with its current host key; a new one is reported as `NameServerHostKeyChanged`. |
| `Problem` | `true` while `SSHStatus` is anything but `Accepted`. |


## 6. TLS and SSH side by side

| | TLS, HTTPS | SSH, connection of its own | SSH, shared connection |
|---|---|---|---|
| What is checked always | name or address in the certificate, chain to a trusted root, validity | nothing but the host key | as the shared connection |
| Trust anchors | roots of the OS, roots for `dns`, roots without a purpose, a group `dnsca-<g>` | host key pins, SSH host CAs | as the shared connection |
| Pins | certificate and root, as fingerprint or key pin, up to 16 each | host keys up to 16, CAs up to 4 | - |
| Pinning narrows or replaces | narrows | replaces: it is the check | - |
| Trust on first use | `Root`, `Certificate`; no probation | never | `HostKey` with probation, or `Ask` |
| `OnPinMismatch` | `Refuse`, `Record`, `Accept` | `Refuse`, `Record`, `Accept` - the latter two let in anyone | - |
| Needs a correct clock | yes (validity, revocation) | no (pins); only for host certificates with a limited validity | as the shared connection |
| Needs the name or address dialled | yes | no (pins); yes (host certificates) | - |
| The node proves itself | not at all (anonymous) | its key for the purpose `DNS` | as on the shared connection |

A resolver dialled by its IP address with a pinned host key needs nothing but that address and the
key: no certificate authority, no clock, no name. That makes DNS over SSH the transport of choice
for a station without a real-time clock, and for a station whose names come from its Local
Controller.


## 7. Multicast DNS

Names under `.local` are asked for by Multicast DNS (RFC 6762), when it is switched on:

| Configuration file (`dns.multicast.`) | OCPP 2.x (`DNSClientController.`) | OCPP 1.6 | Default | Meaning |
|---|---|---|---|---|
| `enabled` | `MulticastEnabled` | `dns.multicast.enabled` | `false` | Whether names under `.local` are asked for. Off, no socket is opened on port 5353 and a name under `.local` is answered `NXDOMAIN`; it is never sent to a unicast name server. |
| `interfaces` | `MulticastInterfaces` | `dns.multicast.interfaces` | all that are up and can multicast | The network interfaces asked on, by the names the operating system gives them. |
| `ipv4`, `ipv6` | `MulticastIPv4`, `MulticastIPv6` | `dns.multicast.ipv4`, `dns.multicast.ipv6` | both | Whether the groups 224.0.0.251 and ff02::fb are asked. |
| `responder.enabled`, `responder.hostName` | `MulticastResponderEnabled`, `MulticastHostName` | `dns.multicast.responder`, `dns.multicast.hostName` | off | Whether the node answers for a name of its own, one DNS label. |

**An answer of Multicast DNS authenticates nothing**: anybody on the link can answer. A name
under `.local` is also never a name a public certificate authority vouches for. Therefore a
connection (`ssh://` or `wss://`) to a host under `.local` that has neither pins nor a setting of
trust on first use defaults to trust on first use **`Ask`**: the key of the first handshake is
kept, nothing is sent, and the connection waits until an administrator confirms or rejects the key
on the node's Connections page, through its API or on its command line. A key that is already
pinned is checked as usual, and a mismatch follows `OnPinMismatch`; nobody is asked.


## 8. Changing the configuration safely

The rules of [Secure Name Resolution](README.md), section 3.1.3, and of
[DNS over SSH](DNS-over-SSH.md), section 7.2, in short:

- **Dependent settings in one change.** A pin needs an encrypted transport, `OnPinMismatch` a pin,
  the SSH settings the transport `SSH`. With the *DataConsistencyModel* `ACID` (or `BASE`) of
  [Safe & Secure Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md) a request is
  checked and applied as one change. Without it (`IndependentRequests`, and always in OCPP 1.6),
  each entry is checked against the configuration as it is after the entries before it: set the
  transport before the pins, and remove the pins before switching back to clear text. A new server
  needs its `Address` in the same change, so it can only be added with `ACID` or `BASE`.
- **A CSMS must not cut itself off.** Before a change is put into effect, the host names of the
  node's CSMS connections are resolved through the configuration as it would be after it. A name
  that resolves now and would not afterwards refuses the change (`CSMSUnreachable`), and so does
  the deletion of a root CA it depends on.
- **The legal time must not lose its NTS-KE servers.** The same check for the NTS-KE servers of the
  legal time source refuses a change after which none of them would resolve (`NTSKEUnreachable`).
- **`EncryptedOnly`** refuses a new or changed clear text server, and a change after which no
  encrypted server is left. Clear text servers already configured stay and are no longer asked.
- **Never empty.** A list of servers that names none is refused.
- **What could not be persisted is not put into effect** (`InternalError`).
- **Every change is logged**, and one made by anybody but the CSMS - on the web interface, by a
  learned pin - is reported to the CSMS (section 9).


## 9. Security events

They are sent over OCPP 2.x and OCPP 1.6 alike, not back to a CSMS for a change it made itself,
and wait in a queue on disk while the CSMS is out of reach - which, with name resolution broken, is when they matter.

| Security event | Transport | When |
|---|---|---|
| `InvalidNameServerCertificate` | TLS, HTTPS | A handshake was refused: wrong name, untrusted chain, no certificate, or a pin mismatch with `Refuse`. Once per change of the verdict. |
| `NameServerPinMismatchTolerated` | TLS, HTTPS | A server was used despite a pin mismatch (`Record`, `Accept`). |
| `NameServerCertificateChanged` | TLS, HTTPS | A server was believed with another certificate or root than before. |
| `InvalidNameServerHostKey` | SSH | A host key nothing vouches for, or an invalid host certificate. Once per change of the verdict. |
| `NameServerHostKeyChanged` | SSH | A server was believed with another host key than before. |
| `NameServerAuthenticationFailed` | SSH | The server did not take the node's key. |
| `InvalidSSHAlgorithms` | SSH | The server offered no strict KEX, or only algorithms the node must not use. |
| `ReconfigurationOfSecurityParameters` | all | The DNS configuration changed other than by the CSMS, or a pin was learned on first use. |

The `techInfo` names the server, e.g. `tls://192.0.2.53:853` or `ssh://192.0.2.53:22`, and the
fingerprints involved, cut at 255 characters; the log keeps all of it.


## 10. Examples

### 10.1 The configuration file

Four name servers, one of each kind:

- `cpo-1`: the CPO's resolver over DNS over TLS, with a certificate for its IP address from the
  CPO's own root CA, installed as `NameServerRootCertificate` in the group `cpo`, and pinned to
  that root and its announced successor;
- `public-1`: a public resolver over DNS over HTTPS, held to the key of its current certificate
  and that of its next, as published in its key pin set, and learning its root on first use;
- `cpo-2`: a second resolver of the CPO over DNS over SSH, pinned with its current and its next
  host key;
- `lc`: the Local Controller the station dials over `ssh://10.10.0.1`, asked on that connection.

Only the encrypted servers are asked, and DNSSEC signatures are requested.

```json
"dns": {
  "servers": [
    { "id": "cpo-1",    "address": "192.0.2.53",    "transport": "TLS",
      "rootGroup": "cpo",
      "rootFingerprints": [ "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E",
                            "3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" ] },
    { "id": "public-1", "address": "198.51.100.53", "transport": "HTTPS",
      "certificateFingerprints": [ "sha256//x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4=",
                                   "sha256//58qRu/uxh4gFezqAcERupSkRYBlBAvfcw7mEjGPLnNU=" ],
      "trustOnFirstUse": "root" },
    { "id": "cpo-2",    "address": "203.0.113.53",  "transport": "SSH",
      "ssh": { "hostKeyPins": [ "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI",
                                "SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4" ] } },
    { "id": "lc",       "address": "10.10.0.1",     "transport": "SSH",
      "ssh": { "connection": "shared" } }
  ],
  "encryptedOnly":       true,
  "dnssecOK":            true,
  "queryTimeoutSeconds": 3
}
```

After the first handshake with `public-1`, its entry has a `"rootFingerprint"` of its own. Every
`onMismatch` is left at `refuse`, and is therefore not written.


### 10.2 The same through OCPP 2.x

*SetVariablesRequest* with `"dataConsistencyModel": "ACID"`. The root CA is installed beforehand
with *InstallCertificateRequest*, `certificateType` `NameServerRootCertificate` and
`certificateGroup` `cpo`.

```json
{
  "setVariableData": [
    { "component": { "name": "DNSClientController" },                         "variable": { "name": "Servers"         }, "attributeValue": "cpo-1,public-1,cpo-2,lc" },
    { "component": { "name": "DNSServerController", "instance": "cpo-1" },    "variable": { "name": "Address"         }, "attributeValue": "192.0.2.53" },
    { "component": { "name": "DNSServerController", "instance": "cpo-1" },    "variable": { "name": "Transport"       }, "attributeValue": "TLS" },
    { "component": { "name": "DNSServerController", "instance": "cpo-1" },    "variable": { "name": "RootCAs"         }, "attributeValue": "cpo" },
    { "component": { "name": "DNSServerController", "instance": "cpo-1" },    "variable": { "name": "RootPins"        }, "attributeValue": "9D2E4F6A8B0C1D3E5F7A9B1C3D5E7F9A0B2C4D6E8F0A1B3C5D7E9F1A2B4C6D8E,3C9D71E0A2B4C6D8E0F1A3B5C7D9E1F2A4B6C8D0E2F3A5B7C9D1E3F4A6B8C0D2" },
    { "component": { "name": "DNSServerController", "instance": "public-1" }, "variable": { "name": "Address"         }, "attributeValue": "198.51.100.53" },
    { "component": { "name": "DNSServerController", "instance": "public-1" }, "variable": { "name": "Transport"       }, "attributeValue": "HTTPS" },
    { "component": { "name": "DNSServerController", "instance": "public-1" }, "variable": { "name": "CertificatePins" }, "attributeValue": "sha256//x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4=,sha256//58qRu/uxh4gFezqAcERupSkRYBlBAvfcw7mEjGPLnNU=" },
    { "component": { "name": "DNSServerController", "instance": "public-1" }, "variable": { "name": "TrustOnFirstUse" }, "attributeValue": "Root" },
    { "component": { "name": "DNSServerController", "instance": "cpo-2" },    "variable": { "name": "Address"         }, "attributeValue": "203.0.113.53" },
    { "component": { "name": "DNSServerController", "instance": "cpo-2" },    "variable": { "name": "Transport"       }, "attributeValue": "SSH" },
    { "component": { "name": "DNSServerController", "instance": "cpo-2" },    "variable": { "name": "SSHHostKeyPins"  }, "attributeValue": "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI,SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4" },
    { "component": { "name": "DNSServerController", "instance": "lc" },       "variable": { "name": "Address"         }, "attributeValue": "10.10.0.1" },
    { "component": { "name": "DNSServerController", "instance": "lc" },       "variable": { "name": "Transport"       }, "attributeValue": "SSH" },
    { "component": { "name": "DNSServerController", "instance": "lc" },       "variable": { "name": "SSHConnection"   }, "attributeValue": "Shared" },
    { "component": { "name": "DNSClientController" },                         "variable": { "name": "EncryptedOnly"   }, "attributeValue": "true" },
    { "component": { "name": "DNSClientController" },                         "variable": { "name": "DNSSECOK"        }, "attributeValue": "true" },
    { "component": { "name": "DNSClientController" },                         "variable": { "name": "QueryTimeout"    }, "attributeValue": "3" }
  ]
}
```

The CSMS then reads `DNSServerController[cpo-2].SSHClientPublicKey` and enrolls that key at the
resolver `cpo-2`.


### 10.3 The same through OCPP 1.6

The root CA is installed beforehand with *InstallCertificate.req*, extended as in OCPP 2.x by
`NameServerRootCertificate` and `certificateGroup`. Then one *ChangeConfiguration.req* per key, in
this order, each checked against the configuration as it
would be after it. Three rules of the OCPP 1.6 lists shape it:

- A list holds one entry per server, in the order of `dns.servers`. A shorter list's last entry
  holds for the servers after it, and an **empty entry takes the entry before it** (the default for
  the first), except in `dns.ports`, `dns.queryTimeouts`, `dns.sshUserNames` and
  `dns.sshConnection`, where it is that server's own default. A group of roots for one server only
  is therefore written with that server **last**: here the servers are listed in another order
  than in sections 10.1 and 10.2.
- `dns.transports` alone cannot make a server one over SSH, which would be a server nothing
  authenticates. A key `dns.sshHostKeyPins.`*n* or `dns.sshHostCAs.`*n*, or `Shared` in
  `dns.sshConnection`, makes its server one over SSH.
- `dns.transports` taking a server away from SSH takes its SSH settings with it.

```
dns.servers             = "198.51.100.53, 203.0.113.53, 10.10.0.1, 192.0.2.53"
dns.transports          = "HTTPS, HTTPS, HTTPS, TLS"
dns.sshHostKeyPins.2    = "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI, SHA256:5xAUFY6gLcuSnCQmJPjuXZdQVcRWcgT72ayb8firQQ4"
dns.sshConnection       = ", , Shared, "
dns.certificatePins.1   = "sha256//x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4=, sha256//58qRu/uxh4gFezqAcERupSkRYBlBAvfcw7mEjGPLnNU="
dns.trustOnFirstUse     = "Root, None, None, None"
dns.rootCAs             = ", , , cpo"
dns.rootPins.4          = "9D2E4F6A…C6D8E, 3C9D71E0…B8C0D2"
dns.encryptedOnly       = true
dns.dnssecOK            = true
dns.queryTimeout        = 3
```

(Fingerprints shortened with `…` here; the keys take them in full.)


## 11. Recommended profiles

| Situation | Transport | Server authentication |
|---|---|---|
| CPO-operated resolver, own PKI | `TLS` by IP address | `rootGroup` of the CPO's name server root CA, plus root pins of it and its successor; `Refuse` |
| Public resolver | `TLS` or `HTTPS` | root pins of its CA, or key pins from its published pin set; never the bare Web PKI |
| Station without a real-time clock | `SSH` by IP address | host key pins of the current and the next key |
| Many resolvers, rotating keys | `SSH` | an SSH host CA (`hostCAs`), principals the addresses dialled |
| Station behind a Local Controller | `SSH`, `shared` | what the OCPP connection to the Local Controller is held to |
| Laboratory, commissioning | `TLS` | `trustOnFirstUse` `Root`; for SSH a host key pin taken from the server, never `Accept` |
| Rolling out pins in a fleet | any | `Record` for a few weeks, watch `NameServerPinMismatchTolerated`, then `Refuse` |

In every profile: configure name servers **by IP address** (a name server's name would have to be
resolved first), set `encryptedOnly`, and leave no clear text server beside encrypted ones.


## 12. Implementation status

Built in the reference implementation, with tests: everything above, unless listed here.

**Not implemented**

- `DNSServerController.AuthenticationName`, the authentication domain name of RFC 8310: a server
  dialled by its IP address is checked against that address.
- `DNSServerController.Enabled` and `Priority`: every configured server is asked, all in parallel.
- **The node's DNS key over OCPP.** `ClientPublicKey[DNS]` is shown, but not enrolled, rotated or
  aged over OCPP, and has no OCPP 1.6 key ([DNS over SSH](DNS-over-SSH.md), section
  10.3).
- **Discovery of encrypted resolvers** by DHCP or router advertisements (RFC 9463) or by the
  resolver itself (RFC 9462): only configured resolvers are asked.
- **A key pin for a name server over TLS without a chain**, as a CSMS connection can be key-pinned
  ([Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md)): a name server's key pin
  always narrows a CA-checked chain.

**Where the code is**

- Configuration: [`DNSConfiguration.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/DNSConfiguration.cs),
  [`ServerPins.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/ServerPins.cs),
  [`NTSServerSSH.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSServerSSH.cs) (the `ssh` object),
  [`DNSOverOCPP.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/DNSOverOCPP.cs) (the `ocpp` object),
  [`MulticastDNSConfiguration.cs`](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/MulticastDNSConfiguration.cs) in WWCP_Node.
- OCPP: [`DNSDeviceModel.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPP_Node/DNSDeviceModel.cs)
  with its `.Writing.cs` and `.Keys16.cs`, and the components
  [`DNSServerController.cs`](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/DNSServerController.cs) in WWCP_OCPP.
- Transports: [`Hermod/DNS/Client`](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS/Client).


## 13. Relation to other white papers

- [Secure Name Resolution for OCPP](README.md): why name resolution has to be secured,
  the transports DoT and DoH, the strict profile, and the full definition of `DNSClientController`,
  `DNSServerController` and the OCPP 1.6 keys. This paper follows its definitions.
- [DNS over SSH](DNS-over-SSH.md): the protocol of the transport `SSH`, the identities on
  both ends, deployment profiles and its additions to the Device Model.
- [DNS over OCPP](DNS-over-OCPP.md): DNS messages inside OCPP, to the node a station is connected
  to anyway, and the transport `OCPP` of a name server (section 3).
- [Secure Time Synchronization](../SecureTimeSync/README.md) and
  [NTS over SSH](../SecureTimeSync/NTS-over-SSH.md): the same pins, root groups, `OnPinMismatch` and
  trust on first use for time servers; [NTS Client Configuration for
  OCPP](../SecureTimeSync/NTSClientConfiguration.md) is this paper's counterpart for the time client.
- [OCPP over SSH](../SecureConnections/SSH-Transport.md) and
  [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md): how a CSMS connection is
  authenticated, which is what a name server on a shared connection inherits, and the stricter
  trust on first use with probation.
- [TLS Client/Server Configuration for OCPP v2.x](../TLSConfiguration/README.md): TLS settings in
  general; its section 1.24 asks which name servers a connection uses - in the reference
  implementation, always those of this paper.
- [Safe & Secure Device Model Updates](../AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md): `ACID` and
  `BASE` changes of dependent variables.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
