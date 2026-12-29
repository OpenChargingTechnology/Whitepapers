# DNS Push in Operation: Station Networks, Moving Connections, DNSSEC and Tests from the CSMS

**Version 0.3**, 2026-12-14

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS) (DNS Stateful Operations and DNS Push), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (connections, push server and proxy of every node), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (Device Model, the OCPP messages)

[DNS Push Notifications for OCPP](DNS-Push.md) defines how a charging station subscribes to the
records it depends on: DNS Stateful Operations ([RFC 8490](https://datatracker.ietf.org/doc/html/rfc8490))
and DNS Push Notifications ([RFC 8765](https://datatracker.ietf.org/doc/html/rfc8765)) over TLS, SSH
and OCPP, the Local Controller as a push proxy, and the variables of the Device Model. This paper is
its companion for **putting it to work**. Hermod has DSO and DNS Push, and four
questions decide whether the result helps an operator or only adds a moving part:

1. **Who does what** in a real station network: which node subscribes, which serves, where the
   authoritative records come from, and how the layers of the implementation fit together
   (chapter 2).
2. **Whether a connection follows a change**: when a pushed record says the node a station is
   connected to is gone, or a better one is there, does the station hang up and dial the new one,
   and how does it do so without losing a message, without a storm, and without being locked out by
   the CSMS's rules for duplicate connections? The answer is a **setting per connection** (chapter 3).
3. **DNSSEC and pushed records**: what a push can and cannot prove, why a removal is the dangerous
   case, and how signatures, validity periods and key rollovers meet subscriptions that last for
   months (chapter 4).
4. **Tests from the CSMS**: how an operator sees which stations hold which subscriptions, and how
   it proves end to end, through Local Controllers and gateways, that a change reaches a station and
   that the station does what its connections are set to do (chapter 5).

*Status*: version 0.3, built. Its ten questions are decided (chapter 10). Built (chapter 8): the
station's reactions of chapter 3 for WebSocket and SSH connections, with the continuity token; the
DNSSEC of chapter 4, validated in the node for moves; and the inventory and the test from the CSMS
of chapter 5. The push server on DNS over TLS of section 2.1 is built as well
([DNS Push for OCPP](DNS-Push.md), section 7.5, `dns.tls`). Not built: TLSA (section 4.5); the
endpoint zone a CSMS serves and draining a node as one operation (section 2.3); moves to SRV and
HTTPS targets; and of the tests, O19 in P2 and P3, the probe zone of the reference CSMS, and O22.

## Contents

1. [Starting point](#1-starting-point)
2. [Roles in a station network](#2-roles-in-a-station-network)
3. [Following a change: connections](#3-following-a-change-connections)
4. [DNSSEC and pushed records](#4-dnssec-and-pushed-records)
5. [Testing subscriptions from the CSMS](#5-testing-subscriptions-from-the-csms)
6. [Configuration and the Device Model](#6-configuration-and-the-device-model)
7. [Security considerations](#7-security-considerations)
8. [Implementation plan](#8-implementation-plan)
9. [Test criteria](#9-test-criteria)
10. [Decisions](#10-decisions)
11. [Relation to other white papers](#11-relation-to-other-white-papers)
- [References](#references)

---


## 1. Starting point

What [DNS Push Notifications for OCPP](DNS-Push.md) decided, and this paper builds on:

- The messages of RFC 8765 are used unchanged on every transport: DSO over TLS, in the channel of
  [DNS over SSH](DNS-over-SSH.md), and inside the OCPP messages `SubscribeDNS` and `PushDNS` beside
  `ResolveDNS` of [DNS over OCPP](DNS-over-OCPP.md) (its section 4).
- A station subscribes automatically to the names it dials, plus `DNSClientController.PushNames`
  (its decision Q2), at the first of its configured name servers that accepts subscriptions.
- A Local Controller is a push proxy for its stations: one subscription or one query per TTL
  upwards, for all of them (its decision Q1).
- A station leaves a target whose records were removed, within a random time of up to
  `PushMoveSpread`, 600 s by default (its decisions Q5 and Q6).
- A station that validates DNSSEC for a zone takes a push for it only as a reason to ask again
  (its section 6.4).

What it left open, and this paper takes up: decision Q5 holds for every connection of a station
alike, while an energy manager on the local network, a CSMS in a parallel run and the uplink of a
Local Controller need different answers; the move itself (in which order, with which proof towards
the CSMS) is one sentence there; DNSSEC is one paragraph; and its test criteria are run at the
station, not by the operator who wants to know whether push works in the field.

Three things are true of RFC 8765 that shape what follows:

- **TLS is required for every connection** of DNS Push (RFC 8765, section 5). DSO in the channel of
  DNS over SSH and inside OCPP replaces TLS by the authentication of SSH or of the OCPP connection
  ([DNS Push](DNS-Push.md), section 8.1).
- **A `SUBSCRIBE` names a name, a type and a class, and nothing else**: its count fields are zero
  (RFC 8765, section 6.2.1). It has no OPT record and so no DO bit; whether signatures come along
  is not something a client can ask for (chapter 4).
- **A server does not answer `NXDOMAIN` to a subscription** for a name in its zones that does not
  exist: it accepts it, and pushes when records appear (RFC 8765, section 6.2.1). A subscription to
  type `CNAME` matches only `CNAME` records, and wildcards are not supported (same section).


## 2. Roles in a station network

### 2.1 What each node does

| Node | Subscribes | Serves subscriptions | Has a zone of its own |
|---|---|---|---|
| **Charging station** | to the names it dials and `PushNames`, at its name servers | no | no |
| **Local Controller** | upwards, once per name for all its stations (proxy), and for its own uplink | to its stations, over DSO on its DNS over TLS service, `ssh.dns` and `SubscribeDNS` | optional: names of the station network (e.g. its own services) |
| **Gateway** | as a Local Controller | as a Local Controller | rarely |
| **CSMS** | rarely: names of services it uses itself | to stations and Local Controllers connected to it, over the same three transports | **yes**: the endpoint zone of its nodes (section 2.3) |
| **The operator's DNS** | - | DNS Push over TLS (RFC 8765) where its software offers it | the CPO's zones |

A station never serves subscriptions: it has no listening port that matters to anybody else, and
the records it knows are those of its name servers. A Local Controller is the node that makes push
pay off: without it every station holds its own subscription upwards, with it one subscription
serves a whole site.

### 2.2 Deployment profiles

| Profile | The station's name servers | Push |
|---|---|---|
| **P1 Station on the Internet** | DNS over TLS to the CPO's resolver, or DNS over SSH to the CSMS | DSO on the existing DoT connection, or in the SSH channel; the CSMS answers from its endpoint zone |
| **P2 Station behind a Local Controller** | the Local Controller, over SSH or TLS | the Local Controller is the push proxy; it subscribes upwards at the CSMS or polls at TTL end |
| **P3 Station whose only way out is OCPP** | `transport: OCPP` ([DNS over OCPP](DNS-over-OCPP.md)) | `SubscribeDNS` / `PushDNS` over the same OCPP connection |
| **P4 Station with public resolvers only** | public DoT/DoH | none: public resolvers do not offer DSO; TTLs as before. Push is an optimisation, and this profile works without it |

Profiles mix: a station of P2 whose Local Controller is of P3 towards the CSMS has push end to end,
with two DSO sessions of different transports in between. Every hop is authenticated on its own,
and DNSSEC is what is authenticated across all of them (chapter 4).

### 2.3 Where the records come from

Push is only as fast as the change behind it. The records a station follows are mostly those
[EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md) (section 5) dials by: the HTTPS (or SRV) records of the
CSMS host, and the A/AAAA records of their targets. Two ways to publish them:

- **The CSMS serves the endpoint zone itself** (recommended). The CSMS software knows which of its
  nodes are up, which are draining and which are new; it keeps the zone (e.g. `ocpp.cpo.example`)
  in memory, serves it to its stations and Local Controllers with push, and to the rest of the
  world through its operator's secondary servers. A drain is one operation: the node is marked
  draining, its target leaves the HTTPS records, and every subscriber learns it at once.
- **The operator's DNS holds the zone**, and the CSMS changes it with DNS UPDATE
  ([RFC 2136](https://datatracker.ietf.org/doc/html/rfc2136)) or an API. Push then reaches stations
  only where that DNS software serves DSO, or where a Local Controller polls it at TTL end, which is
  as slow as the TTL. Operators with this setup gain little from push towards their stations
  unless the CSMS serves at least a delegated sub-zone itself.

**Steering names.** Where every station dials a name of its own, or a name of its group (e.g.
`cs001.ocpp.cpo.example`, an alias of the group's or the node's records), the operator can move one
station or one group by changing one record, and test a move on a single station (section 5.4).
The price is a name per station in the DNS, which reveals the station's existence to whoever can
enumerate the zone: the steering names belong into a zone that is served only to the CSMS's own
clients (split horizon), and in a signed zone with NSEC3 and opt-out or with minimally covering
NSEC records (decision Q7).

### 2.4 Layers of the implementation

```
connections (section 3)      DNS client and cache            push server / proxy
-----------------------      ---------------------           -------------------
policy per connection        subscriptions held in the       zone watch (own zone)
"what did I dial through"    cache: a pushed record           upstream: subscribe or
move: make before break      replaces the cached one          poll at TTL end
          ^                           ^                                ^
          |  change events            |  SUBSCRIBE / PUSH              |
          +---------------------------+--------------------------------+
                                      |
                       DNS Push (RFC 8765): SUBSCRIBE, PUSH, UNSUBSCRIBE, RECONFIRM
                                      |
                       DSO session (RFC 8490): establishment, Keepalive, Retry Delay,
                       Encryption Padding; inactivity and keepalive timers
                                      |
          +---------------------------+---------------------------+
          |                           |                           |
   framed stream: TCP, TLS     channel dns@open.charging.cloud    OCPP: SubscribeDNS / PushDNS
                               of DNS over SSH                    (the connection is the session)
```

- **The codec** of the DSO message and its TLVs is the first piece, and Hermod is writing it now.
- **The session** belongs to the transport: on TCP, TLS and SSH it is the framed stream with
  RFC 8490's timers; over OCPP the OCPP connection is the session, without Keepalive TLV
  ([DNS Push](DNS-Push.md), section 4.3). The delegated transport that carries `ResolveDNS` today is
  request and response only; push needs a **delegated session** that can also *receive*: the OCPP
  side hands a `PushDNS` it received to the session of that connection, and the end of the
  connection ends the session.
- **The DNS client** keeps subscriptions in its cache and raises a **change event** per name and
  type with the records before and after. It knows nothing of connections.
- **The connections** subscribe to the events of the names they dialled through (section 3.2), and
  decide what to do.
- **The push server and the proxy** are one component with two sources: the node's own zone, whose
  changes it pushes, and the upstream, whose pushes it passes on or whose TTL-end answers it
  compares.

The cut matters for tests: the DNS client and the server are tested against each other and against
[DNSConformanceTests](https://github.com/Vanaheimr/DNSConformanceTests) without any OCPP; the
connections are tested with a scripted change event, without any DNS.


## 3. Following a change: connections

### 3.1 What a change can mean for a connection

| # | Change | Example | What it says about the open connection |
|---|---|---|---|
| C1 | The address the connection runs to is **gone** from the A/AAAA records of its target | a node got a new address | the old address may still work, but is on its way out |
| C2 | The **target** is gone from the HTTPS or SRV records | a node is drained | the operator wants stations to leave it |
| C3 | **All** targets are gone, or the name has no records any more | a mistake, or an attack | nothing to move to |
| C4 | A target of a **better priority** appears | failback after a disaster recovery site took over | the operator prefers another node, but the current one works |
| C5 | The HTTPS record's **parameters** change: `alpn`, `port`, `ech` | HTTP/3 added, ECH key rotated | the next connection would be dialled differently |
| C6 | A **TLSA** record of the current server changes | certificate renewal, or revocation of a key | only meaningful with DNSSEC (section 4.5) |
| C7 | A record the connection does **not** depend on changes | another node's address | nothing |

The station knows which of these a change is only if it knows **what it dialled through**: the
origin name of the URL, the HTTPS or SRV record and target it chose, the alias chain it followed, the
address it connected to, and the TLSA records it checked. Every connection keeps that chain from its
last dial (`DialledThrough`, section 6.1) and subscribes to each link of it. An alias (CNAME) is
followed by subscribing to the alias's `CNAME` and to the target's records, since a subscription to
one type does not follow aliases on its own.

### 3.2 Why not always reconnect, and why not never

A WebSocket or SSH connection of a charging station lives for weeks. **Never** following a change
means that a drained node keeps its stations until the connection breaks by itself; an operator then
closes the connections from the server side, all at once, and gets the reconnect storm that push was
meant to avoid. **Always** following means:

- a reconnect for changes that do not concern the connection (C5, C7), or that the server would
  rather not have acted on (C4 during a flapping failover);
- a forged or mistaken push is a mass reconnect: one record changed, ten thousand stations move.
  Without DNSSEC (chapter 4), anybody who can make a push server push can make the fleet move;
- for connections where DNS says nothing useful (an energy manager at an IP address, a peer in a
  parallel run whose operator does not use push), surprises.

Neither is right for all connections, so the answer is a **setting per connection**, with the
decision Q5 of [DNS Push](DNS-Push.md) as its default.

### 3.3 The setting `onDNSChange`

| Value | C1/C2 removed | C3 all gone | C4 better | C5 parameters | C6 TLSA (validated) |
|---|---|---|---|---|---|
| `Ignore` | next dial | next dial | next dial | next dial | next handshake |
| `MoveOnRemoval` **(default)** | **move** within the spread | stay, warn | next dial | next dial | per section 4.5 |
| `MoveToBetter` | **move** within the spread | stay, warn | **move** after `settle`, within the spread | next dial | per section 4.5 |
| `Reconnect` | hang up, then dial, within the spread | stay, warn | next dial | next dial | per section 4.5 |

- **Next dial** means the connection is left alone, and the new records are used when it is dialled
  again for any reason.
- **Move** is make-before-break (section 3.4): the new connection is up and accepted before the old
  one is closed. A station that moves is never offline because of a push.
- **`Reconnect`** is break-before-make, for peers that refuse a second connection of the same
  identity (section 3.5) and for small devices that cannot hold two. It costs an offline gap of one
  dial.
- **C3 never moves.** A station without a target to go to keeps the connection it has, raises
  `DNSChangeNoTarget` once and serves its records stale where it must dial again. Hanging up on an
  empty answer would turn every zone mistake into an outage.
- **No answer is not an empty answer.** Where no name server answers when a change is looked at, or
  when a move is due, nobody said that the target is back or that none is left: a planned move stays
  planned, no `DNSChangeNoTarget` is raised, and the name is asked again until it is answered. `A` and
  `AAAA` are two questions: a move needs the answer for the family of the address the connection is
  at, C3 needs both. A stale answer (RFC 8767) counts as none. For a validated zone, section 4.3
  applies instead.
- **`settle`** (default 300 s): a better target must stay in the records for that long before a
  station moves to it, so that a flapping failover does not move stations back and forth.
- **The spread** is drawn per connection and per change from `[0, moveSpread]`; `moveSpread` of the
  connection, or `DNSClientController.PushMoveSpread` where the connection has none.
- **A budget**: at most `maxMovesPerHour` moves (default 3) per connection. Beyond it, changes are
  taken at the next dial, and `DNSChangeMoveBudget` is raised once. It bounds what a forged or
  looping push can do (section 7.1).

Defaults by kind of peer ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 11.3):

| Peer | Default |
|---|---|
| CSMS, primary | `MoveOnRemoval` |
| CSMS, successor or observer (parallel run) | `MoveOnRemoval` |
| Local Controller or gateway (the station's uplink) | `MoveOnRemoval` |
| Energy manager, service, custom | `Ignore` |
| a URL with an IP address, or `.local` (mDNS) | not applicable: nothing to follow |

### 3.4 The move, step by step

1. **Choose the new target** from the new records by the procedure of
   [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md) (section 5.2): priority, weight, Happy Eyeballs.
   The removed target is never chosen; if nothing is left, see C3.
2. **Wait** for the drawn part of the spread. A change that is undone meanwhile (the target is back)
   cancels the move.
3. **Dial the new target** as the same identity, over the same transport and with the same
   credentials, and present the **continuity token** of the old connection
   ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 12.5), so that a CSMS whose nodes share
   their registry of connections lets the new one replace the old at once instead of probing the
   old and refusing the newcomer with `409`.
4. **Check the new connection as any other**: the TLS certificate against the configured origin
   name (EVQI section 5.2, step 5), the pins and root CA groups of the connection, the SSH host key
   pin. A target that fails is not moved to: the old connection stays, `DNSChangeMoveFailed` is
   raised once, and the next target of the records is tried at the next change or after the back-off
   of the connection.
5. **Drain the old connection**: no new CALL is sent on it; the CALL outstanding on it (OCPP-J has
   one at a time) is waited for up to its timeout; incoming CALLs on it are still answered.
6. **Switch**: queued messages go out on the new connection, in order, so that transaction events
   keep their sequence. A CSMS that closed the old one with `4000` *Superseded* meanwhile is
   ignored for the back-off of section 12.6 of EVQI, because the station holds a newer connection
   of its own.
7. **Close the old connection** with WebSocket close `1001` (*Going Away*), or over SSH with the
   channel's close; and tell the new peer: `SecurityEventNotification` `DNSPushMovedTarget`
   ([DNS Push](DNS-Push.md), section 7.3), naming the old and the new target.

A move is not a restart: no `BootNotification`. The DSO session on the old connection (profile P3)
ends with it; the station subscribes again on the new connection, and the first `PUSH` there brings
it up to date ([DNS Push](DNS-Push.md), section 6.3).

### 3.5 The CSMS side

- **Duplicate connections.** A CSMS that applies `Probe` or `KeepExisting` to a second connection
  of the same identity ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 12.3) refuses a moving
  station unless the continuity token proves it is the same client. Nodes of one CSMS therefore
  **share the registry of tokens**, or at least accept a token issued by another node of the same
  CSMS. A CSMS that cannot do this asks its stations for `Reconnect`.
- **Nodes without a shared registry** each accept the station; the station closes the old one in
  step 7. The old node sees an ordinary close, not a disconnect to alarm about.
- **Draining a node**: remove its target, wait for the spread and a margin, then close what is left
  with `1001` or `GOAWAY` (EVQI section 8.3). The stations that left within the spread are the ones
  with push; the rest are stations without it, and they are few enough to reconnect without a storm.
- **Watching a drain**: the node's connection count falls over the spread; `DNSPushMovedTarget`
  events arrive at the new nodes. Stations that stay past the spread are those to look at with the
  tests of chapter 5.

### 3.6 Local Controllers and gateways

- **The uplink** of a Local Controller follows changes as a station's connection does. It carries
  its stations' traffic, so moving it moves all of them at once - which is fine, because its
  stations' own connections end at the Local Controller and do not notice.
- **As a push proxy** the Local Controller passes changes on to its stations at once; the spread is
  the stations' business, each drawing its own.
- **A site on one name**: a Local Controller whose stations all dial `lc.site.example` and that is
  replaced by a new device can move its stations by its own zone, which it serves itself: the old
  device removes its address, pushes, and the stations move to the new one within their spread.

### 3.7 SSH and shared connections

On a shared SSH connection, OCPP, names, time and push are channels of one connection
([DNS over SSH](DNS-over-SSH.md)). A move moves the whole connection: every channel is opened again
on the new one, the DSO session included. The host key pin of the connection applies to the new
target as to the old: a node with another host key is not moved to unless the connection's pins
allow it, which is the right outcome - a push must not be able to change whom a station trusts.


## 4. DNSSEC and pushed records

### 4.1 What a push session proves, and what DNSSEC adds

A push session proves **who sent** the push: the name server authenticated by TLS, SSH or the OCPP
connection. It does not prove that the records are those the zone's owner signed. In profile P2,
a station believes its Local Controller, which believes its upstream, which believes the authoritative
server: every hop can be compromised or mistaken, and every hop's mistake reaches the stations at
once. DNSSEC is the one check that spans all hops: it proves that the zone's owner signed exactly
these records, whatever the path.

What DNSSEC does not do: it does not prove that a record is **current**. A signed record that was
replaced is still validly signed until its signature expires, so a push server that pushes an old,
signed record makes the station go back in time.

### 4.2 Signatures are not part of a subscription

A `SUBSCRIBE` has no OPT record and no DO bit (section 1). A push server may push the RRSIG records
of a name - they are records of the name - but the client cannot ask for them, and RFC 8765 does not
say that the signature of a changed record set arrives in the same `PUSH` as the record set. Three
ways out:

| Approach | How | For | Against |
|---|---|---|---|
| **A. Invalidate and ask** | A `PUSH` for a name the station validates removes the cached entry; the station asks again with the DO bit and validates the answer ([DNS Push](DNS-Push.md), section 6.4). | Works with every push server. The answer comes with signatures and, for a removal, with a proof of non-existence. | One query per change and station - to its name server, usually the Local Controller, which answers from its cache. |
| **B. Subscribe to RRSIG too** | The station subscribes to type `RRSIG` of each name it validates, and validates a pushed record set once a matching signature has arrived. | No query; push alone suffices. | A record set and its signature may arrive in separate `PUSH`es; the station holds the record set until the signature comes, and falls back to A after a timeout. Removals are still not proven. |
| **C. Signatures pushed along by agreement** | The push server adds RRSIGs to every `PUSH` of a signed zone. | Simple for the client. | Beyond RFC 8765, and only for push servers of this paper. |

**Recommendation: A** now, with the query spread over at most a few seconds so that a site's
stations do not ask their Local Controller in the same millisecond; **B** later where measurements
show the queries matter (decision Q4). C is rejected.

### 4.3 Removals need a proof

Removals are the dangerous push: a removed target makes a station **move** (section 3.3). A signed
zone can prove that a record set does not exist only with NSEC or NSEC3 records in an answer, never in
a `PUSH`. So, for a name the station validates:

- **A removal is a reason to ask, never a reason to move.** The station asks with the DO bit; it
  moves only if the answer is `Secure` and the target is not in it - either a validated new record
  set, or a validated proof that the record set is gone.
- **`Bogus` or no answer**: the station does not move, keeps its validated records until their
  signatures expire, and raises `DNSChangeBogus` once per name.
- **`Insecure`** (the zone is not signed, as proven by the chain): the station treats the name as
  one it does not validate.

A compromised push server or Local Controller can therefore at worst delay a station's move, never
cause one, for every zone the station validates.

### 4.4 Validity periods, kept records and key rollovers

- **Records kept by a subscription** are kept beyond their TTL while the subscription lasts
  ([DNS Push](DNS-Push.md), section 5.3) - but a validated record set is never kept beyond the
  expiration of its signature. At that point the station asks again, whatever the subscription says.
- **The station's clock** decides whether a signature is valid. A station whose clock is not yet
  set by a trusted time source (NTS, see [Secure Time Synchronization](../SecureTimeSync/README.md))
  cannot validate, and the names of its NTS-KE servers come from the DNS: until its clock is set, it
  treats every name as `Indeterminate`, follows no removal of a validated zone, and dials its time
  servers by the records it has. This is the bootstrapping rule of Secure Time Synchronization, applied
  to push.
- **DNSKEY and DS** of the zones a station validates are taken by their TTL, not subscribed to:
  key rollovers take days to weeks ([RFC 7583](https://datatracker.ietf.org/doc/html/rfc7583)), and a
  station that asks once per TTL sees every one. Subscribing to them would add subscriptions for no gain.
- **Trust anchors** are those of [Secure Name Resolution](README.md) (section 2.6): the root's, with the
  rollover of [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011), or a CPO's own trust anchor
  for its private zones.

### 4.5 TLSA and the connection it protects

A TLSA record ([RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698)) is only meaningful when
validated. A validated change of the TLSA records of a server the station is connected to:

- **The current certificate still matches**: nothing to do; the next handshake checks the new records.
- **The current certificate no longer matches** any TLSA record: the operator has withdrawn this key,
  most likely because it was replaced, possibly because it was compromised. The station treats this
  as C2 (removal) of the current target, regardless of `onDNSChange`, except `Ignore`: it moves - to
  the same target where it is the only one, which is then a new handshake that must match the new
  TLSA records (decision Q5).

An unvalidated TLSA change does nothing, as an unvalidated TLSA record does nothing.

*Not built* (decided by Achim Friedland on 2026-12-12): this section waits for DANE on the OCPP
connections themselves. As long as a station does not check the certificate of its CSMS against
TLSA records, a change of them has nothing to act on.

### 4.6 Signing the endpoint zone

A CSMS that serves its endpoint zone itself (section 2.3) and has it validated by its stations signs
it **online**: a drain changes the zone, and the push goes out once the changed record sets and their
signatures are both there - never the record set first. Recommended:

- a small zone of its own for the endpoints, signed by the CSMS with an online zone signing key
  (ECDSA P-256 or Ed25519, algorithms 13 and 15), the key signing key offline, and the DS in the
  parent zone;
- NSEC3 without opt-out, or minimally covering NSEC records, so that the zone cannot be walked
  where it holds steering names (section 2.3);
- signature lifetimes of days, not months, so that a pushed old record (section 4.1) stops being
  valid soon.

### 4.7 Who validates

| | The station validates | The station believes its name server |
|---|---|---|
| Protects against | every hop, including the Local Controller | an attacker on the path |
| Needs | a correct clock, trust anchors, the DO bit, and validation in the DNS client | an authenticated session to the name server |
| Cost | the queries of approach A, a few kilobytes of signatures | none |
| AD bit | not needed | not usable for pushes: RFC 8765 gives a `PUSH` no way to say that its records were validated |

Recommendation: stations validate the **zones whose records make them move or whose records they
trust for security**: the endpoint zone of their CSMS, the zones of TLSA records and of DNS-published
policies ([Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md)). A new
variable `DNSClientController.ValidateZones` lists them (section 6.2); for all other names the
station believes its authenticated name server. This turns the ToDo `RequireDNSSEC` of
[Secure Name Resolution](README.md) into a list of zones (decision Q6).

The reference implementation validates in the node, not in its DNS client: a pushed change of a
name of `ValidateZones` is validated before a connection moves (chapter 8, *As built* for chapter 4).
Resolution as such does not validate inline ([Secure Name Resolution](README.md), section 2.6): a
dial by a name of such a zone takes the answer of its authenticated name server, as every other dial.


## 5. Testing subscriptions from the CSMS

### 5.1 What an operator wants to know

- **Inventory**: which stations hold subscriptions, at which name server, over which transport, since
  when, and when the last push arrived.
- **End to end**: does a change of a record reach a given station, how fast, through every Local
  Controller and gateway on the way?
- **Reaction**: would the station move if the target it is connected to were removed, and does it,
  when one is?

The variables `PushStatus` and `PushSubscriptions` of `DNSServerController`
([DNS Push](DNS-Push.md), section 7.1) give counts per name server. A list of what is subscribed is
too dynamic for the Device Model, so two requests are proposed, as diagnostic tools of
[Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md#diagnostic-tools) beside
[QueryDNS](QueryDNS.md), and one notification.

### 5.2 `GetDNSSubscriptions`: the inventory

A CSMS asks a station (or a Local Controller, for its own and its proxy's subscriptions) what it holds.
Answered at once, in one response.

*GetDNSSubscriptionsRequest* (OCPP 2.x):

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|serverId|O|String|String *(≤ 50)*|Only the subscriptions at this name server, by the instance of its `DNSServerController`.|
|name|O|String|String *(≤ 255)*|Only the subscriptions of this name.|
|includeRecords|O|Boolean|Boolean|Whether the records currently held are included. Default: false.|
|customData|O|CustomData|Object|Optional custom data.|

*GetDNSSubscriptionsResponse*:

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|status|M|GenericStatus|String|`Accepted`, or `Rejected` with `statusInfo.reasonCode` `Disabled` (no push) or `UnknownServer`.|
|subscriptions|O|Array&lt;DNSSubscription&gt;|Array&lt;Object&gt;|At most 64.|
|connections|O|Array&lt;DNSFollowingConnection&gt;|Array&lt;Object&gt;|Every connection that dialled by name, with what it dialled through.|
|proxied|O|Array&lt;DNSProxiedSubscription&gt;|Array&lt;Object&gt;|Of a Local Controller: the names it holds upwards for its stations.|
|statusInfo|O|StatusInfo|Object|With `Rejected`.|
|customData|O|CustomData|Object|Optional custom data.|

*DNSSubscription*:

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|name|M|String|String|The name subscribed to.|
|type|M|String|String|The record type, as in QueryDNS.|
|serverId|M|String|String|The name server it is held at.|
|transport|M|String|String|`TLS`, `SSH` or `OCPP`.|
|state|M|String|String|`Subscribed`, `Pending`, `Refused`, `NotSupported`, `RetryLater`, `Ended`.|
|since|O|DateTime|String|When the subscription was accepted.|
|lastPush|O|DateTime|String|When the last `PUSH` for it arrived.|
|pushes|O|Integer|Number|How many `PUSH`es for it arrived.|
|dnssec|O|String|String|`Secure`, `Insecure`, `Bogus`, `Indeterminate` for the records held, where the zone is validated.|
|usedBy|O|Array&lt;String&gt;|Array&lt;String&gt;|The connections that dialled through this name.|
|records|O|Array&lt;DNSAnswer&gt;|Array&lt;Object&gt;|With `includeRecords`: the records held, as in QueryDNS.|

*DNSFollowingConnection*:

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|connectionId|M|String|String|The connection (peer) id.|
|onDNSChange|M|String|String|Its setting (section 3.3).|
|dialledThrough|M|Array&lt;String&gt;|Array&lt;String&gt;|The chain of its last dial: origin name, alias names, record and target, address, e.g. `csms.cpo.example HTTPS 1 node-b.ocpp.cpo.example`, `node-b.ocpp.cpo.example AAAA 2001:db8::b`.|
|current|M|Boolean|Boolean|Whether every link of the chain is still in the records held: false means a change concerns this connection.|
|pendingMove|O|DateTime|String|When a move that is waiting for its spread will start.|
|lastMove|O|DateTime|String|When it last moved.|
|movesThisHour|O|Integer|Number|Against `maxMovesPerHour`.|

`DNSProxiedSubscription` has `name`, `type`, `upstream` (`Subscribed`, `Polling`, `Unreachable`),
`subscribers` (how many stations) and `lastChange`.

### 5.3 `TestDNSPush`: a change, end to end

The CSMS has a station subscribe to a **probe name** in a zone the CSMS controls, changes the probe
record, and learns when the change arrived. Like *SyncNetworkTime* of
[Synchronization and Time Server Tests on Demand](../SecureTimeSync/SyncNetworkTime.md), the request
is answered at once, and the outcome follows in notifications with the request's `requestId`, so that
no response blocks the connection while the test runs.

```mermaid
sequenceDiagram
    participant CSMS
    participant LC as Local Controller (push proxy)
    participant CS as Charging station
    CSMS->>CS: TestDNSPush(requestId 7, name 7f3a.push-test.ocpp.cpo.example, TXT, expect "t2")
    CS-->>CSMS: Accepted
    CS->>LC: SUBSCRIBE 7f3a.push-test… TXT
    LC->>CSMS: SUBSCRIBE (upwards, once)
    CSMS-->>LC: PUSH "t1"
    LC-->>CS: PUSH "t1"
    CS->>CSMS: NotifyDNSPushTestResult(7, stage Subscribed, records "t1")
    Note over CSMS: sets the probe record to "t2"
    CSMS-->>LC: PUSH "t2"
    LC-->>CS: PUSH "t2"
    CS->>CSMS: NotifyDNSPushTestResult(7, stage Completed, outcome Received, receivedAt)
    CS->>LC: UNSUBSCRIBE
```

*TestDNSPushRequest* (OCPP 2.x):

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|Integer|Number|Chosen by the CSMS; the notifications carry it.|
|name|M|String|String *(≤ 255)*|The probe name. Must lie within the names the station may subscribe to (section 5.5).|
|type|O|String|String|The record type. Default: `TXT`.|
|expect|M|String|String *(≤ 255)*|The record, in presentation format, whose arrival completes the test, e.g. `"t2"`.|
|serverId|O|String|String *(≤ 50)*|Subscribe at this name server only. Default: as the station subscribes to anything.|
|timeout|O|Integer|Number|How long the station waits for `expect` after it subscribed, 1 to 600 s. Default: 60.|
|customData|O|CustomData|Object|Optional custom data.|

*TestDNSPushResponse*: `status` `Accepted` or `Rejected`, with `statusInfo.reasonCode` one of
`Disabled`, `UnknownServer`, `NoPushServer` (no name server accepts subscriptions), `NotPermitted`
(the name is outside what the station may subscribe to), `Busy` (a test is running: one at a time).

*NotifyDNSPushTestResultRequest* (charging station → CSMS):

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|Integer|Number|Of the request.|
|stage|M|String|String|`Subscribed` (the subscription is accepted; the CSMS may change the record now), `Completed`.|
|outcome|O|String|String|With `Completed`: `Received`, `NoPush` (subscribed, but `expect` did not arrive in time), `Refused`, `NotSupported`, `NotConnected`, `Bogus` (it arrived, but failed validation).|
|serverId|O|String|String|The name server it subscribed at.|
|transport|O|String|String|Its transport.|
|subscribedAt|O|DateTime|String|When the subscription was accepted.|
|receivedAt|O|DateTime|String|When `expect` arrived.|
|records|O|Array&lt;DNSAnswer&gt;|Array&lt;Object&gt;|The records of the first `PUSH` (with `Subscribed`) or of the last (with `Completed`).|
|dnssec|O|String|String|The validation status of the records, where the zone is validated.|
|error|O|String|String|In words, where something failed.|
|customData|O|CustomData|Object|Optional custom data.|

- **The latency** is `receivedAt` minus the time the CSMS changed the record. Both clocks are set by
  NTS on a station of [Secure Time Synchronization](../SecureTimeSync/README.md); on others the CSMS
  sees an upper bound in the arrival of the notification.
- **The path is tested**, not only the station: in P2 the Local Controller's proxy subscribes
  upwards, in P3 the OCPP messages carry it, in P1 the station's own session does. A probe that arrives
  at one station of a site but not at another tells the operator where to look.
- **Without an endpoint zone of its own**, a CSMS uses a probe zone it serves only for this:
  `push-test.ocpp.cpo.example`, with one random label per test, removed when the test ends.

### 5.4 Testing a move

A move cannot be simulated without lying to the station, so it is tested for real, on one station,
with a **steering name** (section 2.3):

1. `GetDNSSubscriptions` shows the station's connection, its `onDNSChange`, and `dialledThrough`
   ending at node A.
2. The CSMS changes the station's steering record from node A to node B.
3. Within the station's spread, node B sees the station connect with a continuity token, the old
   connection closes with `1001`, and `DNSPushMovedTarget` arrives at node B.
4. `GetDNSSubscriptions` shows `dialledThrough` ending at node B, `current` true, `lastMove` set.

With the spread set to `0` on a test station, the move follows within seconds. Without steering
names, the same test runs on a staging node that is drained.

### 5.5 Rights, logs and OCPP 1.6

- `GetDNSSubscriptions` and `TestDNSPush` are diagnostic requests: a station MAY require them to be
  signed by an entity with diagnostic rights, as *Diagnostic Control* in Advanced Diagnostics, and
  SHALL log both, with the CSMS that asked.
- A probe name must lie within the names the station may subscribe to; the probe zone is therefore
  one entry in the `names` of the rights a Local Controller or CSMS grants for `ResolveDNS` and
  `SubscribeDNS` ([DNS over OCPP](DNS-over-OCPP.md), section 5.2), e.g. `*.push-test.ocpp.cpo.example`.
  A CSMS cannot use `TestDNSPush` to make a station subscribe to names elsewhere, and a station's push
  server would refuse them anyway.
- **OCPP 1.6**: the same three messages with the same properties, `serverId` as `server` (the n-th
  name server, as QueryDNS has it) and `reasonCode` instead of `statusInfo`.
- **Local web interface and command line** of every node of the reference implementation:
  `dnsSubscriptions [<server>]` and `testDNSPush <name> <expect>` (for a test against a zone the node
  can change itself), like `queryDNS`.


## 6. Configuration and the Device Model

### 6.1 Per connection

In the connections (peers) of the node's configuration file:

```json
{
  "id":  "csms",
  "url": "wss://csms.cpo.example/ocpp/CS001",
  "dnsChanges": {
    "onDNSChange":      "MoveOnRemoval",
    "moveSpread":       600,
    "settle":           300,
    "maxMovesPerHour":  3
  }
}
```

Absent: the defaults of section 3.3 by kind of peer, and `DNSClientController.PushMoveSpread` for the
spread. The Connections page shows the setting, `dialledThrough`, `current`, and a pending move with
its time.

OCPP 2.x, on `OCPPPeerController[<peer>]` of [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md)
(section 11.7.2), or on `OCPPCommCtrlr` for the primary where the station does not have peers:

| Variable | Mutability | Type | Default | Description |
|---|---|---|---|---|
| `OnDNSChange` | rw | OptionList `Ignore`, `MoveOnRemoval`, `MoveToBetter`, `Reconnect` | by kind of peer | section 3.3 |
| `DNSMoveSpread` | rw | integer (s), 0 .. 86400 | `PushMoveSpread` | section 3.3 |
| `DNSMoveSettle` | rw | integer (s), 0 .. 86400 | 300 | for `MoveToBetter` |
| `DNSMovesPerHour` | rw | integer, 0 .. 60 | 3 | `0`: never moves |
| `DialledThrough` | R | string | | the chain of the last dial, comma separated |
| `DNSCurrent` | R | boolean | | monitorable: false while a change concerns the connection |

OCPP 1.6: `MultiHoming.<peer>.OnDNSChange`, `.DNSMoveSpread`, `.DNSMoveSettle`, `.DNSMovesPerHour`,
and for a station without peers `dns.onDNSChange` and the others for its one connection.

### 6.2 `DNSClientController`

| Variable | Mutability | Type | Default | Description |
|---|---|---|---|---|
| `ValidateZones` | rw | MemberList, at most 16 zones | empty | The zones whose answers the station validates with DNSSEC (section 4.7). Pushes of these zones are taken as approach A of section 4.2. |
| `DNSSECStatus` | R | OptionList `Off`, `Validating`, `NoTime`, `NoTrustAnchor` | | Whether validation can run: `NoTime` until the clock is set (section 4.4). |

### 6.3 Security events

| Event | When |
|---|---|
| `DNSPushMovedTarget` | *(of [DNS Push](DNS-Push.md))* a connection moved; now with the old and new target and the change that caused it |
| `DNSChangeMoveFailed` | the new target failed its checks (section 3.4, step 4); once per target |
| `DNSChangeNoTarget` | all targets of a connection were removed (C3); once per change |
| `DNSChangeMoveBudget` | `maxMovesPerHour` reached; once per hour |
| `DNSChangeBogus` | a pushed change of a validated zone failed validation (section 4.3); once per name |


## 7. Security considerations

### 7.1 A push that moves a fleet

Push with moving connections turns one record into a command to every subscribed station. What
bounds it:

- **No move without a target** that passes every check the connection makes anyway: TLS against the
  configured origin name, pins, root CA groups, SSH host keys (section 3.4). A forged push can make
  stations leave a node, not join a foreign one.
- **No move without a proof** for validated zones (section 4.3).
- **The spread** turns a mass move into a gentle one, and the **budget** stops a loop.
- **No hang-up without a new connection** except under `Reconnect`, which an operator chooses for
  peers that need it.

The residual risk, for zones a station does not validate, is that whoever controls a name server in
the path can move stations between the nodes of their CSMS, up to three times an hour. That is less
than such an attacker can do by withholding answers.

### 7.2 Tests as a lever

`TestDNSPush` makes a station subscribe, but only to names it may subscribe to, at name servers it
uses anyway, one test at a time, and with a timeout. `GetDNSSubscriptions` reveals the names a
station depends on to its CSMS, which knows them already.

### 7.3 Privacy of steering names

A name per station reveals the station to whoever can list the zone: split horizon, NSEC3 or minimally
covering NSEC, and names that carry no customer data (section 2.3).


## 8. Implementation plan

Following [DNS Push](DNS-Push.md) (section 10.3):

1. **Hermod**: the DSO codec; the session over the framed stream and in the SSH
   channel; DNS Push client and server; the cache's change events with before and after (section 2.4).
2. **Hermod**: a delegated DSO session for transports outside Hermod (OCPP), which can send and
   receive.
3. **WWCP_Node**: `dialledThrough` per connection; `dnsChanges` per connection; the move of section 3.4
   on the connection manager, with the continuity token; the Connections page.
4. **WWCP_Node**: the push server and proxy on DNS over TLS, `ssh.dns` and the OCPP session; the
   endpoint zone a CSMS serves (section 2.3), and draining a node as one operation.
5. **WWCP_OCPP**: `SubscribeDNS` / `PushDNS`; `GetDNSSubscriptions`, `TestDNSPush`,
   `NotifyDNSPushTestResult` for 2.1 and 1.6; the variables and events of chapter 6.
6. **WWCP_Node**: approach A of section 4.2 for `ValidateZones`, with Hermod's validator in the
   node (decided by Achim Friedland on 2026-12-12, instead of inline validation in Hermod's DNS
   client).
7. **Tests**: the criteria of chapter 9 over TLS, SSH and OCPP, with a station behind a Local Controller
   behind a CSMS.

**As built** (step 5c of [DNS Push](DNS-Push.md), section 10.3; decided by Achim Friedland on
2026-12-11: without the continuity token, following addresses only, the page and the Device Model
included, DNSSEC a step of its own), in [WWCP_Node 37f7169](https://github.com/OpenChargingCloud/WWCP_Node/commit/37f7169) and [WWCP_OCPP 02a265cf](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/02a265cf):

- `dnsChanges` per peer in `peers.json`, written only where it says something; the defaults of
  section 3.3 by kind of peer. Every connection of a node belongs to a peer, so `OCPPCommCtrlr` and
  `dns.onDNSChange` for a station without peers are not needed and not built.
- The move follows the **addresses** of the name a WebSocket connection is dialled by: C1/C2 when the
  address it is connected to is gone from A and AAAA, C3 when none is left. `MoveToBetter` and
  `settle` are kept and shown, and act as `MoveOnRemoval` until dialling chooses among SRV and
  HTTPS targets (step 1 of section 3.4); the new target is whatever the name resolves to then.
- Make-before-break as section 3.4, without the token: a `409` or any other refusal at the new
  node, an unreachable one, or one that fails the checks of the connection (pins, root CA groups,
  certificate) is `DNSChangeMoveFailed`, said once per target, and the old connection stays. The
  CALLs outstanding to the peer are waited for up to 30 s before the old connection is closed with
  `1001`; what waits goes out on the new one, which takes the routes as soon as it is accepted.
  `Reconnect` hangs up first and dials as any connection. A change undone during the spread
  cancels the move; the budget counts moves of the last hour.
- `OCPPPeerController` has the variables of section 6.1; OCPP 1.6 has
  `MultiHoming.<peer>.OnDNSChange`, `.DNSMoveSpread`, `.DNSMoveSettle`, `.DNSMovesPerHour`, and,
  read only, `.DialledThrough` and `.DNSCurrent` as well. The four security events of chapter 7
  for 2.1 and 1.6.
- A name that is not answered is asked again after 30 s, doubling up to 5 min, each up to a quarter
  longer at random, so that a fleet does not ask a name server that comes back all at once; the first
  time is a warning in the log, and a planned move shows the time of its next try (in
  [WWCP_Node c4eeab5](https://github.com/OpenChargingCloud/WWCP_Node/commit/c4eeab5), over SSH tested in [ChargingStation 769a9cb](https://github.com/OpenChargingCloud/ChargingStation/commit/769a9cb)).
- The Connections page shows per peer how it follows DNS changes, what its connection was dialled
  through, `current` or the pending change with the time of its move, and the moves within the hour;
  a form writes `dnsChanges`.
- An `ssh://` connection dialled by a name moves as a whole, as section 3.7 says (in
  [WWCP_Node 335eb9f](https://github.com/OpenChargingCloud/WWCP_Node/commit/335eb9f)): a new SSH connection to the name, beside the old one, with the same
  login and held to the same pins, SSH CAs or SSHFP records; OCPP opened on it as the same identity;
  once that is accepted, it is the SSH connection of the peer its host is, so that name resolution,
  the key exchange of a time server and the DSO session open their channels there when they are next
  needed; then the OCPP channel on the old connection is closed with `1001`, and the old SSH
  connection with it. A host key that is not believed, or one that waits for an admin's confirmation,
  is no target: `DNSChangeMoveFailed`, and the connection stays. `Reconnect` closes the SSH
  connection first. A connection through a jump host's tunnel knows no address of its own and does
  not move.
- The DNSSEC of chapter 4 is a step of its own (below). Tested end to end in
  [ChargingStation 1469579](https://github.com/OpenChargingCloud/ChargingStation/commit/1469579) (`DNSPushMoveEndToEndTests`): O1 and O9 against two nodes of one CSMS on two addresses,
  O2 with a node that cannot be reached and with one that answers `409`, O3, O6 with a budget of
  one, O7, and O8 against nodes without `KeepExisting`. Over SSH in
  [ChargingStation c3fd6d5](https://github.com/OpenChargingCloud/ChargingStation/commit/c3fd6d5) (`DNSPushMoveOverSSHEndToEndTests`): O1 against two nodes that share
  their host key, O2 with a node that shows another host key than the one pinned, and O8.

**As built**, the continuity token ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), section 12.5;
decided by Achim Friedland on 2026-12-11: the token with the `101`, presented on the next
connection, kept per endpoint on disk, `TokenGrace` 24 h, one registry per server), in
[Hermod #488](https://github.com/Vanaheimr/Hermod/pull/488) (merged as 8814286), [WWCP_Core 9fa5754](https://github.com/OpenChargingCloud/WWCP_Core/commit/9fa5754), [WWCP_Node 613a340](https://github.com/OpenChargingCloud/WWCP_Node/commit/613a340) and [ChargingStation dbcf322](https://github.com/OpenChargingCloud/ChargingStation/commit/dbcf322):

- Every server of Hermod gives a connection it judges by an identity a fresh token of 128 bit in
  `EVQI-Connection-Token` with its `101`, over TLS only: an upgrade over HTTP/1.1, a stream of
  HTTP/2 (RFC 8441) or of HTTP/3 (RFC 9220). A newcomer that presents the token of the identity's
  current connection in `EVQI-Previous-Connection` replaces that connection at once, closed with
  `4000`, under every policy but `Replace` (where the newest wins anyway): `ReplacedByContinuity`.
  A token works once. The token of a connection that ended is remembered for `TokenGrace`; its
  holder coming back while another client holds the identity is judged as any newcomer, with a
  critical alarm (`ChangedHandsWhileAway`), and displaces the other only with
  `PreferPreviousHolder`. `ContinuityTokens`, `TokenGrace` and `PreferPreviousHolder` are
  properties of each server, as the policy is; the section `duplicateConnections` of EVQI 12.8 is not
  read yet. Nodes of one CSMS do not share their registry (question Q9 stays open): a move to
  another node meets no connection of the identity there, and a move to the same server - another
  address of it - is the one the token is for.
- A node gives every WebSocket client it dials through a networking node the token kept for its
  endpoint (`continuityTokens.json` beside its connections, the owner's alone), and keeps the one each
  `101` gives, or forgets it where a `101` gives none. A client presents its token on every attempt,
  its reconnects included. A connection test presents none: it is not to replace the connection it
  tests.
- The move of section 3.4 presents the token of the connection it moves: a server that holds the
  old connection lets the new one in at once instead of answering `409`, and closes the old one with
  `4000`, which the station ignores as it holds the newer connection (step 6). The token is carried
  by the upgrade of a WebSocket connection over TLS; a move over SSH presents none. Also: the address a
  connection runs to is known over HTTP/3 as well, and a move that fails names the addresses it was
  decided on.
- Tested in Hermod (`WebSocketContinuityTokenTests`) and end to end in
  [ChargingStation dbcf322](https://github.com/OpenChargingCloud/ChargingStation/commit/dbcf322) (`DNSPushMoveEndToEndTests`): C1, a move to another address of the same server under
  `Probe`; C2, the same without tokens, refused with `409`; C3, the token on disk.

**As built**, the tests of chapter 5 (decided by Achim Friedland on 2026-12-11: both requests with
`diagnostics:read`, as QueryDNS; `NotPermitted` only for names nobody subscribes to, the push server
deciding the rest; answered by the station and the Local Controller, sent by the CSMS of WWCP_OCPP;
the DNS page showing the inventory), in [Hermod #490](https://github.com/Vanaheimr/Hermod/pull/490)
(merged as 1afed97a), [Hermod #492](https://github.com/Vanaheimr/Hermod/pull/492) (merged as 54dfd9c2),
[WWCP_Node 1303ad4](https://github.com/OpenChargingCloud/WWCP_Node/commit/1303ad4),
[WWCP_OCPP 1f1862a0](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/1f1862a0) and
[ChargingStation 90b38b5](https://github.com/OpenChargingCloud/ChargingStation/commit/90b38b5):

- `GetDNSSubscriptions`, `TestDNSPush` and `NotifyDNSPushTestResult` of sections 5.2 and 5.3 as OCPP
  2.1 messages and in OCPP 1.6 (section 5.5), answered by every node through its bridge and by a
  Local Controller, sent by the CSMS and the central system of WWCP_OCPP with the commands
  `getDNSSubscriptions [@server] [name] [records]` and
  `testDNSPush <name> <expect> [type] [@server] [timeout]`, which wait for `Completed`. Both requests
  need `diagnostics:read`, and so does the notification at a node that is sent one; both are logged
  with whoever asked.
- The inventory is what the node's DNS client holds: per subscription its name server by id
  (in 1.6 by its place in `dns.servers`, counted from 1; one outside the list is left out there),
  transport, state, `since`, `lastPush`, `pushes`, the connections dialled through it and, with
  `includeRecords`, the records; every connection dialled by a name with `dialledThrough`, `current`,
  a pending move, the last one and the moves of the hour; and of a node with a push proxy, `proxied`
  from the proxy's upstreams (Hermod #490). `Disabled` where the node subscribes nowhere. At most 64
  subscriptions are listed. `dnssec` says, per subscription of a validated zone, what its name
  validated as at its last change (chapter 4, below).
- `TestDNSPush` refuses, before anything is asked, `Disabled`, `UnknownServer`, `NotPermitted` (an
  address, `localhost`, a name under `.local`, no name), `InvalidRecordType`, `NoPushServer` (no name
  server over TLS, SSH or OCPP whose `push` is true, or not the one named) and `Busy` (a test running,
  one at a time, or a name the node holds itself, whose subscription the test would end). Anything
  else is for the push server to decide: its refusal is the outcome `Refused`. The watch of the probe
  is held to the name server named, or to the first that takes subscriptions (Hermod #492), with the
  node's own watcher, made for the test where the node holds nothing yet, and let go of after it.
  `Subscribed` follows the first push, with its records; `Completed` with `Received` when `expect`
  arrives (compared as presentation format, with or without quotes), `NoPush` after `timeout`,
  `NotConnected` when the session ends, `Refused` or `NotSupported` where the subscription was not
  taken; `Bogus` where `expect` arrived for a name of a validated zone and validated neither as
  `Secure` nor as `Insecure` (chapter 4, below), `dnssec` saying what it came to.
- Every node has `dnsSubscriptions` and `testDNSPush` on its command line, and
  `GET v1/configuration/dns/subscriptions`, `GET` and `POST v1/configuration/dns/pushTest` on its
  JSON API; the DNS page shows the inventory, read only.
- Tested in WWCP_Node (`DNSPushTestTests`: O17, O18 through the push proxy, O19, O20 as far as a node
  decides, O21, `Refused` for a name outside the zone, `Busy`), in WWCP_OCPP for a bare node and the
  station (`DNSPushTestTests` of the TestKit, 2.1 and 1.6), and end to end over OCPP 2.1 in
  [ChargingStation 90b38b5](https://github.com/OpenChargingCloud/ChargingStation/commit/90b38b5)
  (`DNSSubscriptionTestsEndToEndTests`): O17, O19 and O20 in P1, the station subscribed at its name
  server over SSH; on a Local Controller in
  [LocalController 5d24c0f](https://github.com/OpenChargingCloud/LocalController/commit/5d24c0f)
  (`DNSPushTestTests`): O18, its own name held through its push proxy by one subscriber, itself, and
  a probe told to the CSMS above it as `Subscribed`, then `Completed` with `Received`. O19 in P2 and
  P3, the probe zone of the reference CSMS, and O22 are not built yet.
- A watch at a name server over OCPP was told `NotConnected` where it took its push client while the
  last push client of that session was still being let go of - the DSO session of an OCPP connection
  carries one push client at a time -, and kept away for a Retry Delay; seen once in a full station
  run. Fixed in [Hermod #495](https://github.com/Vanaheimr/Hermod/pull/495) (merged as 4651b7e4):
  the push client is let go of before the next watch can take the session.

**As built**, the DNSSEC of chapter 4 (decided by Achim Friedland on 2026-12-12: validated in the
node, for moves only; the root's trust anchors built in and a CPO's own in the configuration, not
over OCPP; TLSA not now), in [WWCP_Node 2e1e750](https://github.com/OpenChargingCloud/WWCP_Node/commit/2e1e750), [WWCP_OCPP faf6dc8e](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/faf6dc8e) and
[ChargingStation 3db65ba](https://github.com/OpenChargingCloud/ChargingStation/commit/3db65ba):

- `dns.dnssec` in the node's configuration: `validateZones`, at most 16 zones, the root refused, and
  `trustAnchors`, at most 16 DS records in presentation format (`cpo.example. IN DS 12345 13 2 ...`,
  digest types 1, 2 and 4). The root's KSK-2017 and KSK-2024 are built in. The chain is walked to the
  closest anchor, so private zones under an anchor of their own and public ones under the root are
  validated side by side. No rollover of RFC 5011: a CPO's own anchor is changed in the configuration.
- A pushed change of a name at or under a validated zone is a reason to ask (section 4.3). The node
  asks its name servers in their order with the DO bit, each with a client of its own and no cache,
  and validates A and AAAA with Hermod's validator; the worse result of the two counts.
  - `Secure`: the move of section 3.4 goes on, and only to an address of that answer. A dial that
    ended elsewhere is let go of and is `DNSChangeMoveFailed`, over SSH as well.
  - `Insecure`: the name is treated as one that is not validated.
  - `Bogus`, or `Indeterminate` (no answer, no signatures): nothing moves. `DNSChangeBogus` is said
    once per name until a change validates again, with the result and why in its techInfo.
- Until its time servers have set the clock, the node validates nothing: `DNSSECStatus` is `NoTime`,
  every change of a validated zone is `Indeterminate`, and nothing moves (section 4.4, O15).
  `NoTrustAnchor` is never said, as the root's anchors are always there.
- Ordinary dials, and names outside the zones, are not validated: resolution does not validate
  inline. Records kept by a subscription are not held to the expiry of their signatures (section
  4.4); a validated answer is asked for anew at every change instead.
- OCPP 2.1: `DNSClientController.ValidateZones` and `DNSSECStatus`. `ValidateZones` is a
  comma-separated list, as `PushNames` is, since a MemberList takes its members from a ValuesList.
  OCPP 1.6: `dns.validateZones` and, read only, `dns.dnssecStatus`. Setting the zones over OCPP
  leaves the trust anchors as the configuration has them. `DNSChangeBogus` is a security event in
  2.1 and 1.6. The inventory of chapter 5 says `dnssec` per subscription of a validated zone, and
  `TestDNSPush` answers `Bogus`.
- The DNS page shows the status and edits the zones and trust anchors, one a line. The JSON API takes
  `dnssec` with the rest of the DNS configuration.
- Not built: TLSA (section 4.5, which waits for DANE on OCPP connections), approach B, and keeping
  validated records to the expiry of their signatures.
- Tested in WWCP_Node: `DNSSECPushTests` covers O12, O13, O14 (an unsigned change, then a change that
  validates), O15, a name outside the zones, the inventory and the probe; `DNSSECConfigurationTests`
  covers the configuration. In WWCP_OCPP, for a bare node and the station: the variables and the keys.
  End to end in [ChargingStation 3db65ba](https://github.com/OpenChargingCloud/ChargingStation/commit/3db65ba)
  (`DNSPushMoveEndToEndTests`): O15 against two nodes of one CSMS, with `DNSChangeBogus` told to the
  CSMS.


## 9. Test criteria

| # | Situation | Expected |
|---|---|---|
| O1 | A station's CSMS target is removed; `onDNSChange` `MoveOnRemoval`, spread 0. | The station dials the next target with the continuity token, the CSMS replaces the old connection at once, the old one is closed with `1001`, `DNSPushMovedTarget` arrives over the new one; no message is lost or reordered. |
| O2 | As O1, the new target's certificate does not match the origin name. | No move; the old connection stays; `DNSChangeMoveFailed` once. |
| O3 | All targets are removed. | The connection stays; `DNSChangeNoTarget` once. |
| O4 | A better target appears; `MoveToBetter`, settle 300 s; it disappears after 100 s. | No move. |
| O5 | As O4, it stays. | A move after 300 s plus the spread. |
| O6 | Five removals in an hour, budget 3. | Three moves; then the next dial; `DNSChangeMoveBudget` once. |
| O7 | `Ignore`; the target is removed. | Nothing until the connection breaks; then the new records. |
| O8 | `Reconnect`; a CSMS with `KeepExisting`. | The station hangs up, then dials; it is accepted. |
| O9 | `MoveOnRemoval` against a CSMS with `Probe` and no shared token registry across its nodes. | The station is accepted at the new node (other node, no duplicate); it closes the old one. |
| O10 | A CALL is outstanding on the old connection when the move starts. | Its result is waited for on the old connection; queued messages follow on the new one in order. |
| O11 | 1000 stations, one node drained, spread 600 s. | Their moves spread over 600 s; the node's count falls to zero by then. |
| O12 | A validated zone; a `PUSH` removes the current target; the validated answer still has it. | No move. |
| O13 | As O12, the validated answer proves the target gone. | A move. |
| O14 | A validated zone; the answer is `Bogus`. | No move; `DNSChangeBogus` once. |
| O15 | The station's clock is not set. | `DNSSECStatus` `NoTime`; no removal of a validated zone moves a connection. |
| O16 | A validated TLSA change no longer matches the current server's certificate. | The station reconnects and checks the new handshake against the new TLSA records. |
| O17 | `GetDNSSubscriptions` on a station of P2. | Its subscriptions at the Local Controller, its connections with `dialledThrough` and `current` true. |
| O18 | `GetDNSSubscriptions` on the Local Controller. | Its `proxied` subscriptions with their number of subscribers. |
| O19 | `TestDNSPush` on a station of P1, P2 and P3. | `Subscribed`, then `Completed` `Received` after the CSMS changed the record, in each profile. |
| O20 | `TestDNSPush` with a name outside the station's rights. | `Rejected`, `NotPermitted`. |
| O21 | `TestDNSPush`, the CSMS never changes the record. | `Completed` `NoPush` after `timeout`. |
| O22 | A move on one station by its steering name (section 5.4). | As O1, and `GetDNSSubscriptions` shows the new chain. |
| O23 | A target is removed; when the move is due, no name server answers. | The move stays planned, and is made once one answers, without another push; no `DNSChangeNoTarget`. |


## 10. Decisions

Decided by Achim Friedland on 2026-12-06, all as recommended in version 0.1.

| # | Question | Decision |
|---|---|---|
| Q1 | Should following DNS changes be a setting per connection, or stay one rule for all (decision Q5 of [DNS Push](DNS-Push.md))? | Per connection (section 3.3), with Q5's behaviour as the default of every CSMS and Local Controller connection, `Ignore` for energy managers and services. |
| Q2 | Should `MoveToBetter` (failback, C4) be offered at all? | Yes, off by default: after a disaster recovery, operators want their stations back without waiting for connections to break. |
| Q3 | Make-before-break with the continuity token as the only move, and `Reconnect` as the exception? | Yes: a push must never make a station offline. |
| Q4 | DNSSEC for pushed records: approach A (invalidate and ask) now, B (subscribe to RRSIG) later, C rejected? | Yes. |
| Q5 | Should a validated TLSA change that the current certificate no longer matches force a reconnect, even under `MoveOnRemoval`? | Yes, except under `Ignore`: it is the operator withdrawing a key. |
| Q6 | `DNSClientController.ValidateZones` as a list of zones instead of `RequireDNSSEC` (Secure Name Resolution, ToDo)? | Yes: validation where records move connections or carry security, belief in the authenticated name server elsewhere. |
| Q7 | Steering names per station or group (section 2.3)? | Recommended practice, not required: they make moves and tests per station possible; in a split-horizon, NSEC3 zone. |
| Q8 | `GetDNSSubscriptions` and `TestDNSPush` as diagnostic tools of Advanced Diagnostics, specified here as QueryDNS is? | Yes, for OCPP 2.1 and 1.6. |
| Q9 | Should nodes of one CSMS share their registry of continuity tokens (section 3.5)? | Yes for clusters that use push to drain: otherwise a move under `Probe` meets `409`. The reference implementation's CSMS needs it. |
| Q10 | Default of `maxMovesPerHour`? | 3. |

Decided by Achim Friedland on 2026-12-12, for building chapter 4:

| # | Question | Decision |
|---|---|---|
| Q11 | Validate inline in Hermod's DNS client, or in the node for the changes that move connections? | In the node, for moves: a push of a validated zone makes the node ask again with the DO bit and validate; ordinary dials stay unvalidated. |
| Q12 | Which trust anchors, and from where? | The root's KSK-2017 and KSK-2024 built in, and a CPO's own DS records in `dns.dnssec.trustAnchors` (file, JSON API, DNS page), not over OCPP; no RFC 5011. |
| Q13 | Build TLSA (section 4.5) now? | No: it waits for DANE on OCPP connections. |


## 11. Relation to other white papers

- [DNS Push Notifications for OCPP](DNS-Push.md): the protocol this paper puts to work - transports,
  messages, the push proxy, the variables of `DNSServerController` and `DNSClientController`. Its
  decision Q5 becomes the default of `onDNSChange` here (decision Q1).
- [DNS over OCPP](DNS-over-OCPP.md): `ResolveDNS`, its rights and its forwarding, which `SubscribeDNS`
  and the probe names of `TestDNSPush` follow.
- [DNS over SSH](DNS-over-SSH.md): the channel the DSO session runs in on SSH, and the shared SSH
  connection that moves as a whole.
- [Secure Name Resolution for OCPP](README.md): DNSSEC, the DO bit and the AD bit (section 2.6), and the
  ToDo that `ValidateZones` answers.
- [QueryDNS](QueryDNS.md): the diagnostic look-up whose `DNSAnswer` and validation status the requests
  of chapter 5 reuse.
- [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md): the discovery the station dials by (section 5), the
  reconnect policies (section 8), peers and their controllers (section 11), duplicate connections and
  the continuity token (section 12).
- [CSMS Migration with EVQI Transport Extensions](../SecureConnections/CSMSMigration.md): draining and migrating
  nodes, which moving connections make fast.
- [Synchronization and Time Server Tests on Demand](../SecureTimeSync/SyncNetworkTime.md): the pattern
  of a request answered at once and an outcome notified later.
- [Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md): the diagnostic tools these requests
  join.
- [Secure Time Synchronization](../SecureTimeSync/README.md): the clock that DNSSEC validation depends on.


## References

- [RFC 2136: Dynamic Updates in the Domain Name System (DNS UPDATE)](https://datatracker.ietf.org/doc/html/rfc2136)
- [RFC 4033: DNS Security Introduction and Requirements](https://datatracker.ietf.org/doc/html/rfc4033)
- [RFC 4035: Protocol Modifications for the DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4035)
- [RFC 5011: Automated Updates of DNS Security (DNSSEC) Trust Anchors](https://datatracker.ietf.org/doc/html/rfc5011)
- [RFC 5155: DNS Security (DNSSEC) Hashed Authenticated Denial of Existence](https://datatracker.ietf.org/doc/html/rfc5155)
- [RFC 6455: The WebSocket Protocol](https://datatracker.ietf.org/doc/html/rfc6455)
- [RFC 6698: The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA](https://datatracker.ietf.org/doc/html/rfc6698)
- [RFC 7583: DNSSEC Key Rollover Timing Considerations](https://datatracker.ietf.org/doc/html/rfc7583)
- [RFC 8305: Happy Eyeballs Version 2](https://datatracker.ietf.org/doc/html/rfc8305)
- [RFC 8490: DNS Stateful Operations](https://datatracker.ietf.org/doc/html/rfc8490)
- [RFC 8765: DNS Push Notifications](https://datatracker.ietf.org/doc/html/rfc8765)
- [RFC 8767: Serving Stale Data to Improve DNS Resiliency](https://datatracker.ietf.org/doc/html/rfc8767)
- [RFC 9460: Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records)](https://datatracker.ietf.org/doc/html/rfc9460)


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
