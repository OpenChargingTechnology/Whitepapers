# DNS Push Notifications for OCPP

**Version 0.4**, 2026-12-17

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS) (DNS Stateful Operations, push client and server), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (the push server of a Local Controller or a CSMS), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (Device Model, the OCPP messages)

A charging station finds more and more of its endpoints in the DNS: the HTTPS, SVCB and SRV records
by which [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md) (section 5) chooses the CSMS node, protocol and
port, the names of its NTS-KE servers and the records of
[Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md), TLSA records where
DANE is used. A station learns that such a record changed only when its time to live runs out. An
operator therefore chooses between **short TTLs** - every station asks again every few minutes, the
name servers carry the load, the names a station depends on are revealed again and again, and an
outage of the name servers hits the stations within minutes - and **long TTLs**, with which a
migration to another CSMS node takes as long as the TTL, and a failed node stays in the stations'
caches.

DNS Push Notifications ([RFC 8765](https://datatracker.ietf.org/doc/html/rfc8765)) resolve this:
a client **subscribes** to a name and type over a long-lived connection, and the server **pushes**
every change of the matching records at once. Records can then have long TTLs and still change in
seconds. This paper describes how charging stations, Local Controllers and CSMS use them:

- **Over every transport a station already has**: DNS Push over TLS as RFC 8765 defines it, DNS
  Stateful Operations ([RFC 8490](https://datatracker.ietf.org/doc/html/rfc8490)) in the channel of
  [DNS over SSH](DNS-over-SSH.md), and two OCPP messages next to `ResolveDNS` of
  [DNS over OCPP](DNS-over-OCPP.md) for stations whose only way out is their OCPP connection.
- **The Local Controller as a push proxy** for its station network: it holds one subscription
  upwards, or asks again at the end of the TTL where its upstream does not push, and pushes the
  difference to every station that subscribed.
- **What a station subscribes to**, and what it does when a record it is connected through changes:
  the next dial uses the new record; a removed target makes the station move within a random
  spread, so that ten thousand stations do not reconnect in the same second.
- **A mapping onto the Device Model** of [Secure Name Resolution](README.md): variables of
  `DNSClientController` and `DNSServerController`, and OCPP 1.6 configuration keys.

*Status*: version 0.4, built. Its thirteen questions are decided (chapter 12), and the seven steps of the
work plan are built (section 10.3), the last a node's DNS over TLS service `dns.tls` with DNS Push
on it (questions Q10 to Q13). Hermod has DNS Stateful Operations,
the push server, the push client with the subscription at the name servers it is configured with
(decision Q3) and the discovery of section 4.4, and the push proxy of section 5.3; WWCP_Node serves
`dns.push` on `ssh.dns` and `dns.tls`; a station subscribes to the names it dials at its name servers over TLS,
SSH and OCPP (`SubscribeDNS`, `PushDNS`), with the variables of chapter 7, and its connections
follow a pushed change as [DNS Push in Operation](DNS-Push-Operations.md) has them; the criteria of
chapter 11 are judged in DNSConformanceTests. Not built: DANE for the push servers a node finds by
discovery; and moves to SRV and HTTPS targets (section 10.2).


## Contents

1. [Motivation](#1-motivation)
2. [Background: DNS Stateful Operations and DNS Push](#2-background-dns-stateful-operations-and-dns-push)
3. [Design](#3-design)
4. [Transports](#4-transports)
5. [The push server on a Local Controller or a CSMS](#5-the-push-server-on-a-local-controller-or-a-csms)
6. [The station](#6-the-station)
7. [Configuration and the OCPP Device Model](#7-configuration-and-the-ocpp-device-model)
8. [Security considerations](#8-security-considerations)
9. [Alternatives](#9-alternatives)
10. [Implementation status and work plan](#10-implementation-status-and-work-plan)
11. [Test criteria](#11-test-criteria)
12. [Decisions](#12-decisions)
13. [Relation to other white papers](#13-relation-to-other-white-papers)
- [References](#references)

---


## 1. Motivation

### 1.1 Records that change

| Record | Published by | Changes when |
|---|---|---|
| HTTPS / SVCB of the CSMS host, `_<port>._https.<host>` ([RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460)) | the CSMS operator | a CSMS node is added, drained or fails; HTTP/3 is switched on; the ECH configuration rotates |
| SRV `_ocpp._tcp.<host>` | the CSMS operator | as above, where no HTTPS record is published |
| A / AAAA of a CSMS node, of a Local Controller | the operator of the node | a node moves, an address is renumbered |
| SRV, A / AAAA of NTS-KE servers | the time service | a time server is added or taken out of service |
| TXT / SRV / TLSA of [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md) | the legal time service | its policy or its keys change |
| TLSA of a TLS server ([RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698)) | the operator of the server | its certificate or key is renewed |

None of them changes often. But when one does, it matters at once: a CSMS node that is drained for
maintenance, a renumbered network, a time server that went wrong.

### 1.2 The cost of the time to live

With a TTL of 300 seconds, 10 000 stations ask for the CSMS host's HTTPS record 120 000 times a
day, and the same again for every other name they depend on, to learn nothing new on almost every
day of the year. Every query tells an observer of the resolver which station depends on which
service. And a station whose name servers are unreachable loses its names after five minutes,
unless it serves them stale ([RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767); variable
`ServeStale` of [DNS over OCPP](DNS-over-OCPP.md), section 7.4).

With a TTL of a day, the load and the exposure are gone, but a node that is to be drained has to be
kept running for a day after its records changed, and a failed node is dialled by every station
that still has it cached.

With push, the TTL can be a day, and a change still reaches every subscribed station in seconds.

### 1.3 Non-goals

- **Choosing between network connection profiles** stays OCPP's job (`SetNetworkProfile`,
  `NetworkConfigurationPriority`). DNS chooses within one profile, as EVQI section 5.2 says.
- **Privileged endpoints** are never found in the DNS (EVQI section 5.2): no push changes that.
- **Push for any name of the Internet.** A station subscribes to the few names it depends on, at
  name servers it is configured with (section 6.1). This paper does not make a Local Controller or
  a CSMS a push-capable recursive resolver for arbitrary names.
- **Zone transfers** to stations. A Local Controller may be a secondary of a zone of the CPO
  ([DNS over SSH](DNS-over-SSH.md), section 6.6); its stations subscribe to names, never to zones.


## 2. Background: DNS Stateful Operations and DNS Push

### 2.1 DNS Stateful Operations (RFC 8490)

DNS Stateful Operations (DSO) turn a DNS connection over TCP or TLS into a **session**:

- **Opcode 6** (`DSO`). A DSO message has no question and no records; its body is a list of
  type-length-value elements (TLVs). The first TLV is the *primary* one and says what the message
  is; others may follow.
- **Session establishment.** The client opens the session with a DSO request that carries a
  *Keepalive* TLV (type `0x0001`): the inactivity timeout and the keepalive interval it proposes.
  The server answers with its own values. Until then, no DSO message may be sent.
- **Retry Delay** (`0x0002`): a server that has to shed load tells a client to go away and not to
  come back for a given time.
- **Encryption Padding** (`0x0003`): padding of DSO messages, as EDNS(0) padding pads queries.
- **Acknowledged and unacknowledged messages.** A DSO request with a message ID expects a response;
  one with message ID 0 does not.
- **`DSOTYPENI`** (RCODE 11): the receiver does not know the primary TLV's type.
- DSO is never used over UDP: it needs a transport with in-order delivery and a clear end of the
  session.

### 2.2 DNS Push Notifications (RFC 8765)

DNS Push Notifications are four DSO TLVs:

| TLV | Type | Direction | Acknowledged | Meaning |
|---|---|---|---|---|
| `SUBSCRIBE` | `0x0040` | client to server | yes | Tell me every change of the records of this name, type and class. |
| `PUSH` | `0x0041` | server to client | no | These records were added, and these removed. |
| `UNSUBSCRIBE` | `0x0042` | client to server | no | Stop the subscription with this message ID. |
| `RECONFIRM` | `0x0043` | client to server | no | This record seems not to be valid any more: check it. |

- A **subscription** is one name, one type (or `ANY`) and one class. The server accepts it with
  `NOERROR` or refuses it with an error such as `REFUSED`, `NOTAUTH` or `SERVFAIL`, and then pushes
  the records that currently match. A name without records can be subscribed to: they may appear.
- A **`PUSH`** carries resource records. A record with a normal TTL is added. One with the TTL
  `0xFFFFFFFF` removes exactly that record; one with `0xFFFFFFFE` and no data removes a whole set:
  all records of the type, or with type `ANY` all records of the name.
- **While a subscription lasts, the client keeps what was pushed regardless of the TTL**: the
  server tells it when something goes away.
- **Only over TLS.** RFC 8765 requires TLS, on port 5352. A client finds the push server of a zone
  by the SRV record `_dns-push-tls._tcp.<zone>`, after it found the zone apex by asking for the
  SOA record of the name.
- **Directly to the zone's server.** RFC 8765 is built for a client that talks to the server
  responsible for the zone, typically a primary or a *Discovery Proxy*
  ([RFC 8766](https://datatracker.ietf.org/doc/html/rfc8766)), not through a recursive resolver.

### 2.3 What does not fit a charging station

- **Discovery through the Internet's DNS.** A station in a private APN or behind a Local
  Controller cannot reach the zone's servers, and an SRV record for the push server is one more
  record that must be trusted before the push channel is.
- **TLS only.** A station network authenticated by SSH (DNS over SSH, OCPP over SSH) or by its OCPP
  connection alone has no TLS server for names, and RFC 8765 defines no SRV service to find a push
  server over SSH by.
- **One session per zone.** A station that depends on names in three zones would keep three more
  connections open, besides OCPP.

The design of chapter 3 keeps the messages of RFC 8765 unchanged and replaces these three points.


## 3. Design

### 3.1 Layers

```
station                          Local Controller / CSMS                 upstream
-------                          -----------------------                 --------
DNS client with cache            push server (section 5)                 zone's push server (RFC 8765)
  | SUBSCRIBE / PUSH               | one subscription per name,             or any resolver,
  | (RFC 8765, unchanged)          |   for all its stations                 asked again at TTL end
  v                                v
DSO session over                 DSO session over TLS, SSH,
TLS, SSH, or OCPP                or OCPP, upwards
```

### 3.2 Decisions and rejected alternatives

| Alternative | Decision | Why |
|---|---|---|
| The messages of RFC 8765, unchanged, on every transport | **taken** | Hermod writes and parses one set of messages; the same conformance tests hold for every transport. |
| A push message of OCPP's own, in JSON (`NotifyEndpointsChanged`) | rejected | It would describe one use - endpoints - and need a new message for each next one. DNS already has the records, the TTLs and the signatures. |
| Discovery of the push server by `_dns-push-tls._tcp` | rejected for stations, kept for Local Controllers and CSMS | A station subscribes at the name servers it is configured with (section 6.1). A Local Controller or CSMS on the Internet may use RFC 8765 discovery upwards (section 4.4). |
| Discovery of a push server over SSH by an SRV service of its own, `_dns-push-ssh._tcp` | **taken**, for the same nodes as `_dns-push-tls._tcp` | A zone whose push servers are reached over SSH can publish them as RFC 8765 publishes those over TLS (section 4.4, decision Q9). |
| The Local Controller as a proxy that subscribes once for all its stations | **taken** | One subscription or one query per TTL upwards instead of one per station; stations need no way to the zone's servers (section 5.3). |
| Push of whole zones (zone transfer to stations) | rejected | A station needs a handful of names, not a zone; IXFR to thousands of stations is a load no one needs. |
| Push over UDP | impossible | DSO needs a session (RFC 8490, section 5.1). |

### 3.3 Where a station's subscriptions go

A station subscribes **at its configured name servers**, over the transports they are configured
with, in the order it asks them (section 6.1). A name server that does not know DSO or Push answers
`NOTIMP` or `DSOTYPENI`; the station then keeps resolving that name as before, by TTL. Push is an
optimisation: a station that cannot subscribe anywhere works exactly as it does today.


## 4. Transports

### 4.1 TLS

DNS Push over TLS as RFC 8765 defines it, on port 5352 or the port the name server's
`DNSServerController` says. The name server is authenticated as every name server over TLS:
strict usage profile, its root CA group, pins, `OnPinMismatch` ([Secure Name Resolution](README.md),
sections 2.3 and 3.1). A push server is a **name server of the station** like any other, and
`DNSServerController.Push` (section 7.1) says that the station subscribes there.

DNS over TLS on port 853 and DNS Push on port 5352 are separate services in RFC 8765. A name server
that offers DSO on its port 853 serves both on one connection; RFC 8490 allows DSO on any DNS over
TLS connection. The station tries the connection it already has first (decision Q3).

### 4.2 SSH

The channel `dns@open.charging.cloud` of [DNS over SSH](DNS-over-SSH.md) carries the byte stream
of DNS over TCP, so DSO and its TLVs work in it unchanged (DNS over SSH, section 6.6). A station
that asks a name server over SSH opens the DSO session **in the channel it already uses** for
queries, and subscribes there. The server is authenticated by its host key and the station by its
login; no further discovery, port or credential is needed.

On a shared SSH connection to a Local Controller, names, time, OCPP and push are channels of one
connection: the push server needs no connection of its own.

### 4.3 OCPP

For a station whose only way out is its OCPP connection, two messages are proposed beside
`ResolveDNS` of [DNS over OCPP](DNS-over-OCPP.md), and like it in wire format:

**`SubscribeDNS`** (from the node that dialled to the node it dialled, as `ResolveDNS`):

| Field | Type | Card. | Description |
|---|---|---|---|
| `messages` | DNS message[1..16] | 1..1 | DSO messages, each with one primary TLV: `SUBSCRIBE`, `UNSUBSCRIBE` or `RECONFIRM`, in wire format as in `ResolveDNS`. |
| `customData` | CustomDataType | 0..1 | As in every OCPP 2.x message. |

Its response has `answers`: one DSO response for every `SUBSCRIBE`, in its order. `UNSUBSCRIBE` and
`RECONFIRM` are unacknowledged in RFC 8765 and get no answer.

**`PushDNS`** (from the node that was dialled to the node that dialled, the one direction
`ResolveDNS` does not go):

| Field | Type | Card. | Description |
|---|---|---|---|
| `messages` | DNS message[1..16] | 1..1 | DSO messages with the primary TLV `PUSH`, in wire format. |
| `customData` | CustomDataType | 0..1 | As in every OCPP 2.x message. |

Its response is empty: a `PUSH` is unacknowledged in RFC 8765, and the OCPP response only says that
the message arrived.

- **The OCPP connection is the DSO session.** There is no Keepalive TLV: the WebSocket's pings and
  OCPP's heartbeats keep the connection, and its end ends every subscription.
- **Over OCPP 2.0.1 and 1.6** both travel as `DataTransfer` with the `vendorId`
  `cloud.charging.open.dns` and the `messageId` `SubscribeDNS` or `PushDNS`, as `ResolveDNS` does.
- **Rights.** `SubscribeDNS` is granted as `ResolveDNS` is: the action in the OCPP rights profile of
  a login, with the names and types beside it ([DNS over OCPP](DNS-over-OCPP.md), section 5.2). A
  name that may not be resolved may not be subscribed to.
- **One outstanding CALL.** `PushDNS` is a CALL from the server, and waits like any other for the
  station's outstanding CALL to end (DNS over OCPP, section 6.1). A server collects the changes
  that arrive meanwhile and sends them together.
- **As built** (step 5b): `PushDNS` carries, besides `PUSH`, the Retry Delay TLV with which a
  server ends the session (RFC 8490 section 7.2.1) - the one message from the server that is no
  `PUSH`. A `PushDNS` that is not answered, or answered with an error, ends the session at the
  server: the station holds records the server no longer knows it holds, and is better off
  subscribing again. A session the server ends because of an error of its own is told with a
  Retry Delay of one minute. Over OCPP 2.1 a far end that answers `SubscribeDNS` or `PushDNS`
  with `NotImplemented` or `NotSupported` is asked by `DataTransfer` from then on, for as long
  as the connection lasts; over OCPP 2.0.1 `PushDNS` goes as `DataTransfer` at once. A
  `DataTransfer` answered `UnknownVendorId` or `UnknownMessageId` is a name server that knows no
  DNS Push (T5); one answered `Rejected` is a refusal, as for `ResolveDNS` (Achim Friedland,
  2026-12-11). `SubscribeDNS` and `PushDNS` need the right `dns:run` of the OCPP rights profile
  of the login, as `ResolveDNS` does.

### 4.4 Discovery of a push server

A station does not discover push servers: it subscribes at the name servers it is configured with
(section 3.3). A Local Controller or a CSMS that subscribes upwards (section 5.3) may find the push
servers of a zone by SRV records of two services:

| Service | Transport | Port of the record | Defined in |
|---|---|---|---|
| `_dns-push-tls._tcp.<zone>` | DNS Push over TLS | 5352 by default | RFC 8765, section 6.1 |
| `_dns-push-ssh._tcp.<zone>` | DNS Push in the channel `dns@open.charging.cloud` (`dns` once registered) | the SSH server's, 22 by default | [DNS over SSH, Internet-Draft](draft-friedland-dns-over-ssh.md), section 3.8 |

- **The zone apex** is found by asking for the SOA record of the name, as RFC 8765 says; the SRV
  records of a service are asked for below it, and their targets tried in the order of their
  priorities and weights.
- **TLS or SSH** is the node's configuration (`discover`, section 7.5), not the SRV records': their
  priorities order the targets of one service, never the two services against each other.
- **The host key** of an SSH target is authenticated as every SSH name server's is: by a pin or an
  SSH host certificate authority configured for the zone, or by the target's SSHFP records where
  the node validated them itself with DNSSEC. An SSHFP record that is not validated is never used:
  whoever can forge the SRV record can forge it as well.
- **The login** at an SSH target comes from the node's configuration for the zone: an SRV record
  names no account. Without one, the SSH targets of the zone are not used.
- **The certificate** of a TLS target is checked against the target name, as RFC 8765 requires.
  Where the node validates DNSSEC and the zone's `_dns-push-tls._tcp` records are signed, DANE
  decides instead (RFC 8765 section 7.2, [RFC 7673](https://datatracker.ietf.org/doc/html/rfc7673)):
  a target must be one the signed records name, and where its address and TLSA records validate,
  its certificate must match one of its DANE-EE or DANE-TA records. A target whose records do not
  validate is skipped, and SRV records that do not validate leave the service unused: whoever can
  forge them picks the target.
- **Fallback.** A target that refuses the channel, or answers `DSOTYPENI` or `NOTIMP`, is skipped.
  With no target left, the node asks again at the end of the TTL (section 5.3).

A push server needs nothing new to be found by `_dns-push-ssh._tcp`: whoever runs the zone
publishes the records, and the server serves push in the channel as section 4.2 says (decision Q9).


## 5. The push server on a Local Controller or a CSMS

### 5.1 What it serves

A Local Controller or a CSMS serves subscriptions to the stations that sign in to it, over the
transports of chapter 4 that it offers: DSO on its DNS over TLS service, in `dns@open.charging.cloud`
on its shared SSH listener, and `SubscribeDNS` on its OCPP server.
Its DNS over TLS service is `dns.tls` (section 7.5). It answers a subscription from

1. **a zone of its own** where it has one - the names of its station network, the records of its
   own endpoints that a CSMS publishes - and pushes every change of that zone at once; or
2. **its proxy** (section 5.3) for every other name.

### 5.2 Who may subscribe to what

- Subscriptions are granted with the right to resolve: the login group's channel
  `dns@open.charging.cloud` for SSH, the action `ResolveDNS` (and `SubscribeDNS`) with its names
  and types for OCPP; for TLS the login that the client certificate names, and its group's
  `dns@open.charging.cloud`, as for SSH (section 7.5, `tls`). A session over TLS without a client
  certificate subscribes to nothing.
- **Limits per identity**: at most `maxSubscriptions` subscriptions (default 32) over all the
  sessions of an identity - for SSH the login, over all its channels. A station that asks for more
  gets `REFUSED`, and the subscriptions it has stay. The refusal carries no extended error: a DSO
  message has no additional section, and so no OPT record (RFC 8490 section 5.4). Why it was
  refused is in the node's log (section 5.4).
- **Type `ANY` is refused** for names outside the node's own zone: it would make the proxy follow
  every type of a name upstream.
- A server under load answers new `SUBSCRIBE`s with the Retry Delay TLV, and keeps the
  subscriptions it has.

### 5.3 The Local Controller as a push proxy

For a name outside its own zone, a Local Controller holds **one upstream subscription or one
upstream cache entry per name and type**, for all its stations together:

- **Upstream pushes.** Where its own name server for the name accepts a subscription (DSO over TLS
  or SSH, or `SubscribeDNS` over its OCPP connection to the CSMS), or a push server of the zone it
  found by section 4.4 does, the Local Controller subscribes there once, and passes every `PUSH`
  it gets on to its subscribed stations.
- **Upstream does not push.** Otherwise it asks again when the records' TTL has run out, compares
  the answer with what it has, and pushes the difference: records that are new are added, records
  that are gone are removed with the TTL `0xFFFFFFFF`. The polling is done once for the station
  network, and the stations keep their records without regard to the TTL.
- **The TTL pushed** is the TTL the Local Controller received, counted down, so that a station whose
  session ends keeps the records exactly as long as it may.
- **When the upstream is unreachable**, the Local Controller pushes nothing: no news is no change.
  The records stay valid at the stations while their subscription lasts; a station that loses its
  subscription falls back to TTL and `ServeStale`.
- **Chains.** A CSMS behind a Local Controller behind a gateway: every node is the push proxy of
  the nodes below it. Each holds one subscription per name upwards.

This goes beyond RFC 8765, which has a client talk to the zone's server itself. It is what lets a
station in a private network have push at all, and it turns the polling of thousands of stations
into the polling of one Local Controller (decision Q1).

### 5.4 What the node logs

Every subscription and its end, with the identity, the name and type; every `PUSH` sent, with the
number of stations it reached. Not every record pushed: they are in the zone or in the cache.


## 6. The station

### 6.1 What it subscribes to

A station subscribes **automatically** to the names it dials (decision Q2):

- the host of the URL of its active network connection profile: HTTPS, and SRV `_ocpp._tcp` where
  it uses SRV, and A and AAAA of the targets it has;
- its NTS-KE servers' names, with A and AAAA;
- the names of [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md)
  where it uses them;

and to the names of `DNSClientController.PushNames` (section 7.2), at most 16 in all. It subscribes
at the first of its name servers that accepts subscriptions, in the order of `DNSClientController.Servers`,
and moves its subscriptions to the next when that one's session ends.

### 6.2 What a push changes

A pushed record replaces the cached one at once. What depends on it changes as follows:

| Change | The station |
|---|---|
| A record that is not in use now (another node's address, an alternative target) | uses the new records at the next dial. |
| The HTTPS / SRV / A / AAAA records of the target it is connected to now are **removed** | moves to another target within a random time of up to `DNSClientController.PushMoveSpread` (default 600 s): it dials the new target, and hangs up the old connection once the new one is up (EVQI section 8). |
| New targets with a better priority | uses them at the next dial; does not hang up for them. |
| A TLSA record of a server it is connected to | checks the server's certificate against the new records at the next handshake. |
| The names of an NTS-KE server | uses them at the next key exchange. |

The spread is what makes push safe for a large network: a node that is drained is left by its
stations over ten minutes, not in one second. A CSMS that needs them faster still has OCPP
(`Reset`, `SetNetworkProfile`).

### 6.3 Losing a subscription

When a DSO session ends - the connection breaks, the server sends a Retry Delay, the OCPP
connection is lost - the station keeps every record it has and counts their TTL from the moment the
session ended, as if it had just received them. It subscribes again as soon as a name server
accepts, and the server's first `PUSH` brings it up to date. Nothing that changed meanwhile is lost:
the first `PUSH` of a subscription has everything that currently matches.

### 6.4 DNSSEC

A station that validates DNSSEC for a zone does not take pushed records of that zone as they are: a
`PUSH` for such a name only **invalidates** its cache entry, and the station asks for the records
with the DO bit and validates the answer before it uses it. A push server can then not hand it
anything a validating resolver would not have. For names the station does not validate, the
authentication of the push channel is what protects the records, as it protects every answer from
that name server (section 8.1).


## 7. Configuration and the OCPP Device Model

### 7.1 `DNSServerController`

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| `DNSServerController.Push` | optional | rw | boolean | `false` | | Whether the station subscribes at this name server (section 6.1). Over SSH and OCPP in the session it already has, over TLS on the connection it asks on, or in a DSO session on `PushPort` where that connection takes none (decision Q3). |
| `DNSServerController.PushPort` | optional | rw | integer | 5352 | 1 .. 65535 | Over TLS alone: the port of DNS Push, dialled where the connection for queries takes no subscription. Empty for the default. |
| `DNSServerController.PushStatus` | optional | R | OptionList | | `Off`, `Subscribed`, `NotSupported`, `Refused`, `RetryLater`, `NotConnected` | What became of the last attempt. |
| `DNSServerController.PushSubscriptions` | optional | R | integer | | 0 .. 64 | How many subscriptions the station holds there. |

### 7.2 `DNSClientController`

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| `DNSClientController.PushNames` | optional | rw | string | | at most 16 entries of `<name>/<type>`, comma separated | Names the station subscribes to besides those it dials (section 6.1), e.g. `_ntske._tcp.time.example.org/SRV`. A type of a query alone (`ANY`, `AXFR`, `IXFR`, `OPT`) is refused. A string rather than a MemberList, whose members would be a fixed list of values. |
| `DNSClientController.PushMoveSpread` | optional | rw | integer | 600 | 0 .. 86400 (s) | Within how many seconds, chosen at random, a station leaves a target whose records were removed (section 6.2). `0`: at once. |

### 7.3 Security events

| Event | When |
|---|---|
| `DNSPushRefused` | A name server refused a subscription the station holds the right to (`REFUSED`, `NOTAUTH`). Once per name server and name, not per attempt. |
| `DNSPushMovedTarget` | A push removed the target the station was connected to, and the station moved (section 6.2). |

### 7.4 OCPP 1.6

`dns.push` and `dns.pushPorts`, one entry per server in the order of `dns.servers`, with the list
semantics of the other lists ([DNS Client Configuration](DNSClientConfiguration.md#103-the-same-through-ocpp-16),
section 10.3) - an empty entry of `dns.pushPorts` is that server's own default, as in `dns.ports`;
`dns.pushStatus` and `dns.pushSubscriptions`, read only, the same way; and `dns.pushNames` (comma
separated) and `dns.pushMoveSpread`. `SubscribeDNS` and `PushDNS` travel as `DataTransfer`
(section 4.3).

```
dns.servers    = "192.0.2.53, 198.51.100.53"
dns.transports = "TLS, TLS"
dns.push       = "true, false"
dns.pushPorts  = "8853, "
dns.pushNames  = "_ntske._tcp.time.example.org/SRV"
```

### 7.5 The node's configuration file

```json
"dns": {
  "tls": {
    "enabled":           true,
    "port":              853,
    "clientCertificate": "required"
  },
  "push": {
    "enabled":          true,
    "maxSubscriptions": 32,
    "upstream":         "subscribe",
    "discover":         [ "ssh", "tls" ],
    "zones": {
      "example.org": {
        "user":        "lc-0815",
        "hostKeyPins": [ "SHA256:..." ]
      }
    }
  }
}
```

- `enabled`: whether the node serves subscriptions on the transports it serves names on: DNS over
  TLS, `ssh.dns`, and `SubscribeDNS` where its OCPP rights profile grants it. Off where absent;
  a `SUBSCRIBE` is then answered `DSOTYPENI`, as by a name server that does not know DNS Push
  (T5). DNS over TLS is `tls` below. Over OCPP the
  node serves only where it serves `ResolveDNS` (`ocppResolver` of
  [DNS over OCPP](DNS-over-OCPP.md)); a subscription is granted as a query of the same name and
  type would be, by the login's names and types, and its own zone is pushed at once when it
  changes.
- `maxSubscriptions`: per identity (section 5.2), 1 to 1024.
- `upstream`: `subscribe` - subscribe upwards where the node's name server accepts it, otherwise
  ask again at TTL end; `poll` - always ask again at TTL end; `none` - push only the node's own
  zone, and refuse (`REFUSED`) a subscription to any other name. `ssh.dns` passes names on and
  has no zone of its own: with `none`, it refuses every subscription.
- `discover`: the SRV services the node looks up for a zone (section 4.4), in the order it
  prefers them: `tls` for `_dns-push-tls._tcp`, `ssh` for `_dns-push-ssh._tcp`, each at most
  once. Empty or absent: no discovery; the node subscribes only at the name servers it is
  configured with.
- `zones`: per zone, what its SSH targets are held to, in the words of the object `ssh` of a name
  server ([DNS over SSH](DNS-over-SSH.md), section 7.6): the login `user`, the host key pins
  `hostKeyPins` or SSH host certificate authorities `hostCAs`, and `sshfp` (`dnssec`, the
  default, or `off`). The key it signs in with is the node's key for its name servers
  ([DNS over SSH](DNS-over-SSH.md), section 7.3), not one per zone. Where neither pins nor CAs are
  given, only SSHFP records validated with DNSSEC authenticate a target. A zone not listed has its
  SSH targets left unused. Refused in a zone: no `user`, a `port` (the SRV record's is used),
  `connection` `shared` (an SRV target is no SSH peer of the node), an `onMismatch` other than
  `refuse`, an `sshfp` other than `dnssec` or `off`, and pins adopted from SSHFP
  (`sshfpHostKeyPins`).

`tls` is the node's DNS over TLS service ([RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858);
decisions Q10 to Q12), one of the transports on which `push.enabled` serves subscriptions:

- `enabled`: off where absent. On, the node listens on `port`, 853 where absent, and passes on the
  names it is asked as `ssh.dns` does ([DNS over SSH](DNS-over-SSH.md), section 6.4): through its
  own `DNSClient`, never authoritative, the AD bit clear.
- `clientCertificate`: `required`, the default, or `optional`. A client certificate names the
  login as at the node's WebSocket port: by a key pin listed for a login, or by a certificate that
  leads to a chain the node accepts for its logins, whose common name is the login where one is
  listed. A listed login's group has to give it `dns@open.charging.cloud`, the right of `ssh.dns`;
  `maxSubscriptions` counts per login. A session without a certificate, where `optional` lets it
  in, resolves names and nothing else: its `SUBSCRIBE` is answered `DSOTYPENI`, as on any session
  that is not authenticated (section 8.1), and the node's log knows it by its address.
- The certificate it shows is a `tlsServerIdentity` of the node chosen for the listener
  `dns-tls` (a listener's name takes no dot), as for HTTPS: with its time windows, and changed without a restart. Without one the
  service does not start, and the node says why.
- The DNS page of the web interface has a card for it. The Device Model has no variable for it,
  as it has none for `ssh.dns`.

A node below that asks there, such as a station, names in its own `dns.servers` the client
certificate it shows:

```json
"dns": {
  "servers": [
    {
      "address":       "192.0.2.1",
      "port":          853,
      "transport":     "TLS",
      "push":          true,
      "certificateId": "0123456789abcdef"
    }
  ]
}
```

- `certificateId`: the id of a `tlsIdentity` in the node's certificate store, as a connection names
  one; only for a name server asked over TLS. An identity switched off or taken out is shown no
  more: the node asks without one, its log says so, and `dns.tls` answers as `clientCertificate`
  has it for a session without a certificate.
- It is set on the DNS page, in the file or by the JSON API; the Device Model has no variable for
  it. The page sends it only where it was changed there or the server got another address or port,
  so that a page open during a renewal does not take the new certificate back.
- Where the identity is renewed over OCPP, the name servers that are shown the old one follow by
  themselves. Each is asked first, on a connection of its own that shows the new certificate, and
  moved to it once it answers; until then it is shown the old one, and asked again after a minute,
  doubling to an hour. A Local Controller that lists pins of keys is therefore given the new pin
  before the old certificate runs out; one that accepts a chain needs nothing. What was not done
  when a station stopped is done when it connects, within thirty days of the end of the old
  certificate. The CSMS is told by `ReconfigurationOfSecurityParameters`.
- An identity that name servers alone are shown is renewed as well: the station asks its CSMS for a
  `DNSClientCertificate` within thirty days of its end - as a Local Controller does for its own -, and a CSMS gives a name server its first one
  by `EnrollCertificate` ([Certificate Enrollment over OCPP](../CertificateEnrollment/README.md),
  section 6.4). They follow to it in the same way.

A change of the section takes effect at once. The server of the channel `dns@open.charging.cloud`
is made anew. The DSO sessions of the old one are ended with a Retry Delay (RFC 8490 section
7.2.1), so that their stations subscribe again at the new one and keep nothing that nobody serves
any more.


## 8. Security considerations

### 8.1 Authentication

A push changes what thousands of stations dial, at once: a forged `PUSH` would be a redirection at
scale. Push is therefore **only accepted on authenticated sessions**: DSO over TLS with the strict
usage profile, over SSH with a pinned or certified host key, over OCPP on the authenticated OCPP
connection. A station never accepts a push over an opportunistic or unauthenticated connection, and
never over plain TCP. What a push can redirect is bounded as every DNS answer's is: the station
still checks the TLS certificate of the CSMS against the configured name (EVQI section 5.2, step 5),
so a forged push can cause an outage, not a connection to a foreign server.

### 8.2 Amplification and load

- A push server holds state per subscription: the limits per identity (section 5.2) bound it.
- One change pushes to every subscribed station. The server sends at its own pace, and the
  stations' `PushMoveSpread` spreads what they do about it.
- A Local Controller polling upstream asks once per name and TTL, never more often than its
  stations would have asked together.

### 8.3 Privacy

A subscription says which names a station depends on, once, for as long as it lasts, where queries
said it every TTL. It is sent over the same encrypted channel, to the same name server. The
Encryption Padding TLV pads DSO messages as EDNS(0) padding pads queries
([DNS over SSH](DNS-over-SSH.md), decision 9: recommended).

### 8.4 Downgrade

A name server that answers `NOTIMP` or `DSOTYPENI` costs the station push, not names: it resolves
by TTL as before. An attacker who can make the answer fail can do as much by blocking the name
server. `PushStatus` and `DNSPushRefused` let an operator see it.


## 9. Alternatives

| Alternative | Why not, or not alone |
|---|---|
| **Short TTLs** | The load, the exposure and the dependence on reachable name servers of section 1.2. |
| **OCPP alone**: `SetNetworkProfile`, `SetVariables` of the CSMS URL | Changes the configuration of each station, one at a time, and only from the CSMS the station is connected to. Push changes a record once for all, and also for names OCPP does not configure (time, TLSA). Both stay: OCPP for configuration, DNS for what lies within it. |
| **The EVQI control channel announces endpoints** | Right for privileged endpoints (EVQI section 5.2), which are never in the DNS. For the public endpoints it would duplicate the DNS's records in a second form. |
| **DNS NOTIFY** ([RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996)) | Tells a secondary server that a zone changed, over UDP to its port 53. A station has no listening port and no zone. |
| **Multicast DNS** continuous queries ([RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762)) | Announcements reach the local link only, unauthenticated; [DNS Client Configuration](DNSClientConfiguration.md) admits mDNS hosts only by confirmation. |
| **Long polling over DNS over HTTPS** | Not specified anywhere; DSO is. |


## 10. Implementation status and work plan

### 10.1 What exists to build on

| Where | What |
|---|---|
| Hermod, `Hermod/DNS/Server/DNSServer.cs` | the framed stream of DNS over TCP, TLS and SSH that DSO runs in (`HandleFramedDNSStreamAsync`, `ServeSSHSubsystemAsync`) |
| Hermod, `Hermod/DNS/Client` | `DNSStreamPipeline`: pipelined queries on one stream, the base of a DSO session on the client side |
| Hermod, `Hermod/DNS/Server/InMemoryDNSZone.cs` | a zone a push server can watch for changes |
| Hermod, `Hermod/DNS/Server/ForwardingDNSRequestHandler.cs` | the forwarder of a Local Controller ([DNS over SSH](DNS-over-SSH.md), section 6.4), the base of the push proxy |
| WWCP_Node, `ssh.dns` | `dns@open.charging.cloud` on the shared SSH listener |

### 10.2 What is built

In Hermod, as of 2026-12-11:

| What | Where |
|---|---|
| The DSO message and its TLVs Keepalive, Retry Delay and Encryption Padding | [Vanaheimr/Hermod#429](https://github.com/Vanaheimr/Hermod/pull/429) |
| DSO sessions on the server, on TCP, TLS and the SSH channel: establishment, timers, Retry Delay when the server stops | [Vanaheimr/Hermod#432](https://github.com/Vanaheimr/Hermod/pull/432) |
| DSO sessions on the client, in `DNSTCPClient` and `DNSTLSClient` | [Vanaheimr/Hermod#443](https://github.com/Vanaheimr/Hermod/pull/443) |
| A zone that tells what changes in it (`IDNSZoneChangeNotifier`) | [Vanaheimr/Hermod#446](https://github.com/Vanaheimr/Hermod/pull/446) |
| The push server: `SUBSCRIBE`, `PUSH`, `UNSUBSCRIBE`, `RECONFIRM`, over TLS and the SSH channel, over plain TCP only by option | [Vanaheimr/Hermod#451](https://github.com/Vanaheimr/Hermod/pull/451) |
| The push client (`DNSPushClient`), over TLS, the SSH channel and plain TCP: subscriptions kept across lost sessions, retries by Retry Delay and backoff, records aging after a loss (RFC 8765 section 6.3.1) | [Vanaheimr/Hermod#455](https://github.com/Vanaheimr/Hermod/pull/455) |
| A session aborted between two messages ends with a reset, not a graceful close (RFC 8490 section 5.3) | [Vanaheimr/Hermod#457](https://github.com/Vanaheimr/Hermod/pull/457) |
| The discovery of section 4.4 by `_dns-push-tls._tcp` and `_dns-push-ssh._tcp`, TLS or SSH in the order of the configuration, SSH only with a login from it; polling by TTL where no push server takes the subscription (RFC 8765 section 6.8); the DNS client answers pushed names from what was pushed, not for a client that validates DNSSEC (section 6.4) | [Vanaheimr/Hermod#460](https://github.com/Vanaheimr/Hermod/pull/460) |
| The push proxy of section 5.3 (`DNSPushProxy`): one watch upstream per name and type for all subscribers, subscribed at the zone's push server or polled by TTL, every change pushed on; TTLs of polled records counted down, of pushed ones kept; nothing pushed when upstream does not answer; type `ANY` and classes other than IN refused outside the node's zone (section 5.2). A `SUBSCRIBE` is answered at once with what the proxy has, the rest follows by `PUSH`. The zone behind a forwarding server's local handler is pushed as well | [Vanaheimr/Hermod#464](https://github.com/Vanaheimr/Hermod/pull/464) |
| The subscription at the node's own name servers first (decision Q3, section 4.1): at those it asks over TLS or the SSH channel, in their order, on the very connection it asks them on; discovery only where none of them takes it, and none at all for a station (section 3.3). A name server that refuses is left for its Retry Delay, and queries go on as before; when the DNS client lets go of its connection, the subscription moves to the new one. Also: after a lost session that the push client mended, the DNS client is answered from what is pushed again | [Vanaheimr/Hermod#468](https://github.com/Vanaheimr/Hermod/pull/468) |
| DANE for the TLS push servers found by discovery (section 4.4; RFC 8765 section 7.2, RFC 7673), by option and with a DNS client of its own that asks with the DNSSEC OK bit: SRV records that do not validate leave the service unused; a target that the signed SRV records do not name, or whose address or TLSA records do not validate, is skipped; a certificate is matched against the DANE-EE and DANE-TA records (DANE-TA with the name of the target or the zone) and nothing else is asked. Unsigned zones and targets without usable TLSA records are checked as before | [Vanaheimr/Hermod#469](https://github.com/Vanaheimr/Hermod/pull/469) |
| What a node needs to serve it: the limits per identity of section 5.2, counted over all sessions of an identity (for the SSH channel the login); events for every `SUBSCRIBE`, its answer and why it was refused, every end of a subscription and every change the proxy passes on (section 5.4); the SSH login for a push server found by discovery, asked per zone; a server that serves SSH channels alone ends its DSO sessions with a Retry Delay when it is replaced | [Vanaheimr/Hermod#477](https://github.com/Vanaheimr/Hermod/pull/477) |
| The DSO session carried by another protocol (section 4.3): on the client a delegate that sends DSO messages in batches and takes what is pushed, on the server a session per connection that answers `SUBSCRIBE`, `UNSUBSCRIBE` and `RECONFIRM` in batches and pushes `PUSH` and the Retry Delay; a subscription admitted per name and type, as a query would be; no Keepalive, as the connection keeps itself; a session whose push does not arrive is ended. A watch subscribes at once when the connection that carries its session is ready again | [Vanaheimr/Hermod#482](https://github.com/Vanaheimr/Hermod/pull/482) |
| The upstreams of the push proxy - each name and type with its subscribers, how it is held and the last change -, and a watch held to the name servers it picks (`SubscribeOnlyAt`), for the inventory and the test of [DNS Push in Operation](DNS-Push-Operations.md), chapter 5 | [Vanaheimr/Hermod#490](https://github.com/Vanaheimr/Hermod/pull/490), [Vanaheimr/Hermod#492](https://github.com/Vanaheimr/Hermod/pull/492) |
| What a station needs for the names it dials (section 6.1): the name servers subscribed at chosen one by one (`SubscribeAt`), and asked again after a change; over TLS the port of DNS Push, dialled in a DSO session of its own where the connection for queries answers `NOTIMP` or `DSOTYPENI` (decision Q3); what each attempt at a name server came to - `Subscribed`, `NotSupported`, `Refused`, `RetryLater`, `NotConnected` - and how many subscriptions are held there; a push proxy that whoever runs it watches names of its own through | [Vanaheimr/Hermod#479](https://github.com/Vanaheimr/Hermod/pull/479) |
| A watch that takes the push client of a DSO session carried by OCPP while the last one is let go of is no longer told `NotConnected`: the push client is let go of before the session can be taken again | [Vanaheimr/Hermod#495](https://github.com/Vanaheimr/Hermod/pull/495) |
| The client certificate shown to a name server over TLS (`WithTLSClientCertificate` of a name server's configuration), on the connection for queries and on that of DNS Push; the pooled connection is let go of when it changes | [Vanaheimr/Hermod#532](https://github.com/Vanaheimr/Hermod/pull/532) |

In WWCP_Node, as of 2026-12-27:

| What | Where |
|---|---|
| `dns.push` of section 7.5 on `ssh.dns`: subscriptions in the channel `dns@open.charging.cloud`, at most `maxSubscriptions` per login; one push proxy on the node's DNS client for all logins, subscribed upwards, polled by TTL or none; discovery by `discover`, the SSH targets of a zone held to its pins, SSH CAs or SSHFP records validated with DNSSEC, signed in to with the node's key for name servers; the log of section 5.4; a change of the section in effect at once | [WWCP_Node 79cd43b](https://github.com/OpenChargingCloud/WWCP_Node/commit/79cd43b) |
| Step 5a for the names a node dials: `push` and `pushPort` per name server, `pushNames` and `pushMoveSpread`; subscribed at the name servers over TLS and SSH whose `push` is true to the hosts of the OCPP connections it makes by itself (HTTPS over `wss://`, A, AAAA), its NTS-KE servers (A, AAAA) and `pushNames`, at most 16; through the push proxy where it serves DNS Push to its logins; the status per name server, and a refusal told once per name server and name | [WWCP_Node 8b336fd](https://github.com/OpenChargingCloud/WWCP_Node/commit/8b336fd) |
| Step 5b: a name server over an OCPP connection (`transport` `OCPP`) takes subscriptions in the DSO session of that connection, which is ready once its back end accepted the node and ends with it; `SubscribeDNS` served to the connections a node is dialled over where it serves `ResolveDNS`, one session per connection, with the push proxy of the node for names outside its zone; its own zone pushed at once when it changes | [WWCP_Node bbc9c57](https://github.com/OpenChargingCloud/WWCP_Node/commit/bbc9c57) |
| Step 5c: `dnsChanges` per peer ([DNS Push in Operation](DNS-Push-Operations.md), section 6.1); a WebSocket connection dialled by a name follows a pushed change of its addresses as its peer says - moved make-before-break within the spread, or hung up and dialled under `Reconnect`, staying where nothing is left or the new node refuses -, within its budget of moves; the Connections page shows and writes it. The hosts of the OCPP connections are subscribed to by a node that makes its connection store itself as well | [WWCP_Node 37f7169](https://github.com/OpenChargingCloud/WWCP_Node/commit/37f7169) |
| The inventory and the test of [DNS Push in Operation](DNS-Push-Operations.md), chapter 5: what the DNS client holds, the connections dialled by a name and what the push proxy holds for others; a probe subscribed to and told as it goes; `dnsSubscriptions` and `testDNSPush` on the command line and the JSON API, the inventory on the DNS page | [WWCP_Node 1303ad4](https://github.com/OpenChargingCloud/WWCP_Node/commit/1303ad4) |
| Step 5c over SSH: an `ssh://` connection dialled by a name follows a pushed change as a WebSocket connection does, and its whole SSH connection moves ([DNS Push in Operation](DNS-Push-Operations.md), section 3.7) - make-before-break, held to the pins of the connection, the new SSH connection the peer's once OCPP is accepted on it | [WWCP_Node 335eb9f](https://github.com/OpenChargingCloud/WWCP_Node/commit/335eb9f) |
| Step 7: `dns.tls` of section 7.5, and DNS Push on it for the logins its client certificates name | [WWCP_Node 08cbb0a](https://github.com/OpenChargingCloud/WWCP_Node/commit/08cbb0a), [WWCP_Node 24ea4b5](https://github.com/OpenChargingCloud/WWCP_Node/commit/24ea4b5) |
| Step 7c: `certificateId` of a name server over TLS (section 7.5) | [WWCP_Node 62bc95d](https://github.com/OpenChargingCloud/WWCP_Node/commit/62bc95d) |
| Name servers over TLS follow a renewed identity (section 7.5) | [WWCP_Node 7b2f088](https://github.com/OpenChargingCloud/WWCP_Node/commit/7b2f088), [ChargingStation dcd4f90](https://github.com/OpenChargingCloud/ChargingStation/commit/dcd4f90) |
| `certificateId` on the DNS page (section 7.5) | [WWCP_Node 20ab728](https://github.com/OpenChargingCloud/WWCP_Node/commit/20ab728) |
| An identity name servers alone are shown is renewed and enrolled (section 7.5) | [WWCP_OCPP f436876f](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/f436876f), [WWCP_Node 3ded2df](https://github.com/OpenChargingCloud/WWCP_Node/commit/3ded2df), [ChargingStation 3437c17](https://github.com/OpenChargingCloud/ChargingStation/commit/3437c17) |

In WWCP_OCPP, as of 2026-12-11:

| What | Where |
|---|---|
| Step 5a: the variables of sections 7.1 and 7.2, the OCPP 1.6 keys of section 7.4 and the security event `DNSPushRefused` of section 7.3 (OCPP 2.1 and 1.6); a `Transport` away from TLS and SSH refused while `Push` is true, unless the same request sets it false | [WWCP_OCPP d402b6e0](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/d402b6e0) |
| Step 5b: `SubscribeDNS` and `PushDNS` of section 4.3 as OCPP 2.1 messages and as `DataTransfer` over 2.0.1 and 1.6, sent and served by the station, a Local Controller and a CSMS beside `ResolveDNS`; the right `dns:run`; both in the OCPP log as DNS | [WWCP_OCPP d3ad14d3](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/d3ad14d3) |
| Step 5c, the continuity token: given with the `101` over TLS, presented on the next connection, replacing the identity's current connection at once; `TokenGrace`, `PreferPreviousHolder`; kept by a node per endpoint on disk and presented by every client it dials, the move included | [Hermod #488](https://github.com/Vanaheimr/Hermod/pull/488), [WWCP_Core 9fa5754](https://github.com/OpenChargingCloud/WWCP_Core/commit/9fa5754), [WWCP_Node 613a340](https://github.com/OpenChargingCloud/WWCP_Node/commit/613a340) |
| `GetDNSSubscriptions`, `TestDNSPush` and `NotifyDNSPushTestResult` of [DNS Push in Operation](DNS-Push-Operations.md), chapter 5, for OCPP 2.1 and 1.6, answered by every node and a Local Controller, sent by the CSMS and the central system; `diagnostics:read` | [WWCP_OCPP 1f1862a0](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/1f1862a0) |
| Step 5c: the variables of `OCPPPeerController` and the 1.6 keys `MultiHoming.<peer>.*` of [DNS Push in Operation](DNS-Push-Operations.md), section 6.1; the security events `DNSPushMovedTarget`, `DNSChangeMoveFailed`, `DNSChangeNoTarget` and `DNSChangeMoveBudget`; the CALLs outstanding to a peer waited for before its old connection is closed | [WWCP_OCPP 02a265cf](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/02a265cf) |

Not built: DANE for the TLS
push servers a node finds by discovery, which Hermod offers
([Vanaheimr/Hermod#469](https://github.com/Vanaheimr/Hermod/pull/469)) and WWCP_Node does not
switch on yet; of section 6.1 the SRV records `_ocpp._tcp` and the targets they name, and the names
of Critical Legal Time Services; of step 5c moves to SRV and
HTTPS targets (`MoveToBetter` acts as `MoveOnRemoval` until then).
Section 6.4 is built for the changes that move connections, in the node rather than the DNS client
([WWCP_Node 2e1e750](https://github.com/OpenChargingCloud/WWCP_Node/commit/2e1e750); [DNS Push in Operation](DNS-Push-Operations.md), chapter 8). T3 is tested end to end in [ChargingStation 1469579](https://github.com/OpenChargingCloud/ChargingStation/commit/1469579) (`DNSPushMoveEndToEndTests`), and over SSH in [ChargingStation c3fd6d5](https://github.com/OpenChargingCloud/ChargingStation/commit/c3fd6d5) (`DNSPushMoveOverSSHEndToEndTests`). T13 and T14 are tested end to end in
[ChargingStation 92f54ef](https://github.com/OpenChargingCloud/ChargingStation/commit/92f54ef) (`DNSPushOverOCPPEndToEndTests`), and T5 over OCPP 1.6 against a central system that
answers `UnknownVendorId`.

### 10.3 Work plan

1. Hermod: DSO - opcode 6, the TLVs Keepalive, Retry Delay and Encryption Padding, session
   establishment and its timers, on the framed stream of TCP, TLS and SSH. *Built.*
2. Hermod: DNS Push - `SUBSCRIBE`, `PUSH`, `UNSUBSCRIBE`, `RECONFIRM`; a server that serves a
   zone's changes; a client that keeps subscriptions in its cache, over TLS and the SSH channel;
   the subscription at the configured name servers first (decision Q3); the discovery of section
   4.4 by both SRV services, with DANE for its TLS targets. *Built.*
3. Hermod: the push proxy (section 5.3) beside `ForwardingDNSRequestHandler`. *Built.*
4. WWCP_Node: `dns.push` (section 7.5) on DNS over TLS and `ssh.dns`. *Built on `ssh.dns`; on DNS
   over TLS as step 7.*
5. The station (decided by Achim Friedland on 2026-12-11: first without moving, first TLS and SSH):
   - 5a. The variables of sections 7.1, 7.2 and 7.4 and the security event `DNSPushRefused`;
     the subscriptions of section 6.1 at the name servers over TLS and SSH whose `Push` is true -
     the hosts of the OCPP connections the station makes by itself (HTTPS over `wss://`, A,
     AAAA), its NTS-KE servers (A, AAAA) and `PushNames`, at most 16. A pushed record answers the
     station's DNS client at once and is used at the next dial. *Built.*
   - 5b. The transport OCPP: `SubscribeDNS` / `PushDNS` over OCPP 2.1 and as `DataTransfer`
     over 2.0.1 and 1.6, served by a Local Controller and a CSMS, together with `ResolveDNS`.
     *Built.*
   - 5c. The station's reactions of section 6.2 and [DNS Push in Operation](DNS-Push-Operations.md),
     section 3: the move within `PushMoveSpread`, all four modes of `onDNSChange`, and
     `DNSPushMovedTarget`. *Built for WebSocket and SSH connections - over SSH the whole SSH
     connection moves - and following addresses (decided by Achim Friedland on 2026-12-11), with the
     continuity token of WebSocket connections.*
6. [DNSConformanceTests](https://github.com/Vanaheimr/DNSConformanceTests): the criteria of chapter
   11 for client and server, against a scripted peer and against an independent implementation of
   RFC 8765 where one can be found. *Built*, in
   [DNSConformanceTests 807907f](https://github.com/Vanaheimr/DNSConformanceTests/commit/807907f),
   whose PLAN.md, section 4.10, says where each criterion is judged:
   - 15 in the suite, over DNS over TLS, SSH and a DSO session that another protocol carries;
   - T3 and T14 in the station (above);
   - T4 in [WWCP_Node 852c47a](https://github.com/OpenChargingCloud/WWCP_Node/commit/852c47a)
     (`DNSMoveSpreadTests`): a thousand connections whose target is pushed away, on a clock of the
     test's own. None moves before the push, and each tenth of the 600 s spread takes between 50 and
     150 of them.

   The independent implementation is Apple's Discovery Proxy (`dnssd-proxy` of mDNSResponder
   2881.0.25, under WSL). T1 and T2 pass against it, a service on the link pushed as it appears and
   as it goes. It needs a patch of its own: unpatched, it answers a `SUBSCRIBE` only when the client
   hangs up, if the length and the message come in one TLS record, as RFC 7766, section 8, has them
   sent. The criteria found one fault in Hermod: the records of a push session that ended answered
   nothing, and were not served stale (T8, the suite's finding 118). Since [Hermod #494](https://github.com/Vanaheimr/Hermod/pull/494)
   they answer for their TTL from the end of the session, then stale.
7. WWCP_Node: a node that serves DNS over TLS, `dns.tls` of section 7.5, and DNS Push on it
   (decisions Q10 to Q13, Achim Friedland, 2026-12-17):
   - 7a. The service: a port of its own, 853 by default, off where the file says nothing; names
     passed on as on `ssh.dns`; a `tlsServerIdentity` chosen for the listener `dns-tls`; who signs in as
     `clientCertificate` says; a card on the DNS page. *Built*, in
     [WWCP_Node 08cbb0a](https://github.com/OpenChargingCloud/WWCP_Node/commit/08cbb0a)
     (`DNSOverTLSTests`).
   - 7b. DNS Push on it, where `dns.push` is on: subscriptions only on a session whose client
     certificate named a login, at most `maxSubscriptions` per login. *Built*, in
     [WWCP_Node 24ea4b5](https://github.com/OpenChargingCloud/WWCP_Node/commit/24ea4b5):
     the push proxy is the one of the SSH logins and the connections over OCPP; a session
     without a certificate is answered `DSOTYPENI`; a change of `dns.push` ends the connections
     of the logins, which find it as it is now when they connect again.
   - 7c. The station end to end: it subscribes at a Local Controller's `dns.tls`, with `Push`
     true for that name server, and follows a pushed change. *Built*, in
     [WWCP_Node 62bc95d](https://github.com/OpenChargingCloud/WWCP_Node/commit/62bc95d)
     (`certificateId` of a name server; it needs [Vanaheimr/Hermod#532](https://github.com/Vanaheimr/Hermod/pull/532)) and
     [ChargingStation a77c86b](https://github.com/OpenChargingCloud/ChargingStation/commit/a77c86b)
     (`DNSPushMoveEndToEndTests`): the Local Controller requires a client certificate, the station
     subscribes under the login its certificate names, and moves to the other node of its CSMS as
     the address it is connected to goes.


## 11. Test criteria

| # | Situation | Expected |
|---|---|---|
| T1 | A station with `Push` set subscribes over SSH to the HTTPS record of its CSMS host. | One `SUBSCRIBE`, `NOERROR`, a first `PUSH` with the current records; `PushStatus` `Subscribed`. |
| T2 | The record changes at the server. | A `PUSH` reaches the station within a second; its cache has the new records. |
| T3 | The target the station is connected to is removed. | The station dials another target within `PushMoveSpread`, and hangs up the old connection once the new one is up. |
| T4 | 1000 stations, one removed target, `PushMoveSpread` 600. | Their new connections spread over the 600 s; none dials before the push. |
| T5 | The name server does not know DSO. | `NOTIMP`/`DSOTYPENI`; `PushStatus` `NotSupported`; the name is resolved by TTL as before. |
| T6 | A `PUSH` over a session whose server failed authentication. | Never: the session is not established (section 8.1). |
| T7 | The session ends; the record changes meanwhile; the session comes back. | The first `PUSH` of the new subscription brings the change. |
| T8 | The session ends and does not come back. | The records live for their TTL from the end of the session, then `ServeStale`. |
| T9 | A station validates DNSSEC for the zone; a `PUSH` with a record without a valid signature. | The record is not used; the station queries and validates. |
| T10 | 100 stations subscribe to the same name at a Local Controller whose upstream does not push. | One upstream query per TTL; a change upstream reaches all 100 by `PUSH`. |
| T11 | A station subscribes to a name its login may not resolve. | `REFUSED` (without an extended error: section 5.2); `DNSPushRefused` once. |
| T12 | A station asks for more than `maxSubscriptions`. | `REFUSED` for the rest; the ones it has stay. |
| T13 | `SubscribeDNS` over OCPP 2.1, a change, `PushDNS`. | As T1 and T2, with the DSO messages in the OCPP messages. |
| T14 | `SubscribeDNS` over OCPP 1.6 as `DataTransfer`. | As T13. |
| T15 | A server under load. | Retry Delay TLV; the station tries again after it, and resolves by TTL meanwhile. |
| T16 | A Local Controller with `discover` `["ssh"]` and a login for the zone subscribes upwards to a name of a zone that publishes `_dns-push-ssh._tcp` and signed SSHFP records of the target. | It dials the SRV target at the record's port, authenticates the host key by the validated SSHFP record, opens the channel with the zone's login and subscribes. |
| T17 | As T16, but the SSHFP record does not validate, and no pin or host CA is configured. | The target is not used; the Local Controller asks again at TTL end. |
| T18 | A zone publishes both services, the SSH targets with the better SRV priority; `discover` is `["tls", "ssh"]`. | The TLS targets are tried first; the SSH targets only when no TLS target accepts. |


## 12. Decisions

Decided by Achim Friedland on 2026-12-06, all as recommended in version 0.1; Q9 on 2026-12-07; Q10
to Q13 on 2026-12-17, as recommended but for Q11, where a switch was chosen over certificates only.

| # | Question | Decision |
|---|---|---|
| Q1 | May a Local Controller act as a push proxy for names outside its zone (section 5.3), beyond RFC 8765? | Yes: without it, a station in a private network has no push, and the polling of all stations becomes the polling of one Local Controller. |
| Q2 | Does a station subscribe automatically to the names it dials, or only to configured names? | Automatically, plus `PushNames`: the names it dials are those whose change matters, and an operator should not have to list them twice. |
| Q3 | Over TLS: DSO on the DNS over TLS connection (port 853) first, or always RFC 8765's port 5352? | The existing connection first, 5352 where it refuses DSO: one connection fewer. |
| Q4 | `SubscribeDNS` and `PushDNS` as two OCPP messages, or DSO messages inside `ResolveDNS` and one new message for the push? | Two messages: `ResolveDNS` stays queries only, as DNS over OCPP decided, and the rights for subscriptions can be granted on their own. |
| Q5 | Does a removed current target make the station move (section 6.2), or only the next dial use the new records? | Move, within `PushMoveSpread`: draining a node is the main use, and a station that stays until its connection breaks defeats it. Since [DNS Push in Operation](DNS-Push-Operations.md) (decision Q1) a setting per connection, `onDNSChange`, whose default this is for connections to a CSMS or a Local Controller. |
| Q6 | Default of `PushMoveSpread`? | 600 s. |
| Q7 | Default of `DNSServerController.Push`? | `false` for now; `true` once the reference implementation's Local Controller serves push. |
| Q8 | An Internet-Draft for DSO and DNS Push over SSH, together with the one of DNS over SSH (its decision 11)? | Yes, as a section of that draft: the SSH part is the subsystem, and DSO in it needs no definition of its own. |
| Q9 | An SRV service `_dns-push-ssh._tcp` for push servers over SSH, beside RFC 8765's `_dns-push-tls._tcp`? | Yes: specified in the Internet-Draft of DNS over SSH (its section 3.8) and used where `_dns-push-tls._tcp` is (section 4.4). Host keys by pin, host CA, or SSHFP validated with DNSSEC; the login from the configuration; TLS or SSH chosen by the configuration, not by SRV priorities. |
| Q10 | Where does a node serve DNS over TLS, and what does it answer? | `dns.tls` (section 7.5), off where absent, on port 853: it passes names on as `ssh.dns` does, and serves push where `dns.push` is on. A card on the DNS page; no variable of the Device Model. |
| Q11 | Who may sign in at it? | As `clientCertificate` says: `required` by default, or `optional`. A certificate names the login as at the node's WebSocket port, and the login's group gives `dns@open.charging.cloud`; a session without one resolves names and subscribes to none. |
| Q12 | Which certificate does it show? | A `tlsServerIdentity` of the node chosen for its listener, as HTTPS does: time windows, a change without a restart. Without one the service does not start. |
| Q13 | In which steps is it built? | The paper first; then the service, DNS Push on it, and a station end to end (work plan step 7), a commit each. |


## 13. Relation to other white papers

- [DNS Push in Operation](DNS-Push-Operations.md): the companion that puts this paper to work -
  roles in a station network, a setting per connection for following a change (decision Q5 here
  becomes its default), DNSSEC for pushed records, and tests of subscriptions from the CSMS.
- [Secure Name Resolution for OCPP](README.md): the name servers, their authentication and
  `DNSServerController`, which this paper adds `Push` to.
- [DNS over SSH](DNS-over-SSH.md): the channel DSO runs in on SSH (section 6.6 there); its decision
  10 gave DNS Push this paper. Its [Internet-Draft](draft-friedland-dns-over-ssh.md) specifies
  `_dns-push-ssh._tcp` (section 3.8 there).
- [DNS over OCPP](DNS-over-OCPP.md): `ResolveDNS`, its rights and its wire format, which
  `SubscribeDNS` and `PushDNS` follow; `ServeStale`, which a station falls back to when it loses a
  subscription.
- [DNS Client Configuration for OCPP](DNSClientConfiguration.md): every setting of the DNS client as
  built.
- [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md): the HTTPS and SRV records of its section 5 are what
  stations subscribe to first.
- [CSMS Migration with EVQI Transport Extensions](../SecureConnections/CSMSMigration.md): moving stations to
  another CSMS node is what the move of section 6.2 makes fast.
- [Secure Time Synchronization](../SecureTimeSync/README.md) and
  [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md): the names and
  records of time servers.
- [QueryDNS](QueryDNS.md): lets a CSMS see what a station resolves, and so whether a push reached it.


## References

- [RFC 1996: A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY)](https://datatracker.ietf.org/doc/html/rfc1996)
- [RFC 2782: A DNS RR for specifying the location of services (DNS SRV)](https://datatracker.ietf.org/doc/html/rfc2782)
- [RFC 4035: Protocol Modifications for the DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4035)
- [RFC 4255: Using DNS to Securely Publish Secure Shell (SSH) Key Fingerprints](https://datatracker.ietf.org/doc/html/rfc4255)
- [RFC 6698: The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA](https://datatracker.ietf.org/doc/html/rfc6698)
- [RFC 6762: Multicast DNS](https://datatracker.ietf.org/doc/html/rfc6762)
- [RFC 7673: Using DNS-Based Authentication of Named Entities (DANE) TLSA Records with SRV Records](https://datatracker.ietf.org/doc/html/rfc7673)
- [RFC 8490: DNS Stateful Operations](https://datatracker.ietf.org/doc/html/rfc8490)
- [RFC 8765: DNS Push Notifications](https://datatracker.ietf.org/doc/html/rfc8765)
- [RFC 8766: Discovery Proxy for Multicast DNS-Based Service Discovery](https://datatracker.ietf.org/doc/html/rfc8766)
- [RFC 8767: Serving Stale Data to Improve DNS Resiliency](https://datatracker.ietf.org/doc/html/rfc8767)
- [RFC 8914: Extended DNS Errors](https://datatracker.ietf.org/doc/html/rfc8914)
- [RFC 9460: Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records)](https://datatracker.ietf.org/doc/html/rfc9460)


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
