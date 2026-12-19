# DNS over OCPP

**Version 0.3**, 2026-12-15

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS) (DNS client and server), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (the message), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (configuration, rights), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation); planned: [OpenChargingCloud/LocalController](https://github.com/OpenChargingCloud/LocalController), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS)

A charging station needs names resolved: those of its NTS-KE servers, its firmware and log file
servers, the OCSP responders and CRL distribution points of its certificates, the endpoints a CSMS
publishes in SRV and SVCB records. [Secure Name Resolution for OCPP](README.md) has it ask name
servers over TLS or HTTPS, [DNS over SSH](DNS-over-SSH.md) over a subsystem of SSH. Both need a
**second way out** of the station: a port of a resolver that the network lets through, and a
credential for that resolver.

Many stations have exactly one way out: their OCPP connection. Behind a private APN only the CSMS
is reachable; behind a Local Controller the station network often has no resolver at all; a
firewall of a car park lets through one port to one address. This paper carries DNS **inside OCPP
messages**, over whatever transport the OCPP connection has - WebSocket over TLS, SSH, HTTP/2 or
HTTP/3 - to the node the station is connected to anyway:

- **One message, `ResolveDNS`**, from the node that dialled to the node it dialled: a station asks
  its Local Controller or CSMS, a Local Controller asks its CSMS. It carries unchanged DNS
  messages in their wire format ([RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035)),
  several per request.
- **A transport of the DNS client**: the name server `OCPP` of a `DNSServerController`, held to
  nothing of its own, because it is believed as far as the OCPP connection it travels on.
- **A resolver on the OCPP server**, which answers from its own DNS client, from a zone of its own
  for the station network, or by forwarding upwards over its own OCPP connection, per identity:
  which names, how many queries, and what is logged.

DNS over OCPP is a **complement**, not a replacement: where a station can reach a resolver over
TLS, HTTPS or SSH, those keep DNS out of the queue of its OCPP messages.

*Status*: version 0.3, built. Its twelve questions are decided (chapter 12), and nothing of the work
plan is left (chapter 10).


## Contents

1. [Motivation](#1-motivation)
2. [Design](#2-design)
3. [The message `ResolveDNS`](#3-the-message-resolvedns)
4. [Identity and authentication](#4-identity-and-authentication)
5. [The resolver on the OCPP server](#5-the-resolver-on-the-ocpp-server)
6. [Sharing the OCPP connection](#6-sharing-the-ocpp-connection)
7. [Configuration and the OCPP Device Model](#7-configuration-and-the-ocpp-device-model)
8. [Security considerations](#8-security-considerations)
9. [Alternatives](#9-alternatives)
10. [Implementation status and work plan](#10-implementation-status-and-work-plan)
11. [Test criteria](#11-test-criteria)
12. [Decisions](#12-decisions)
13. [Relation to other white papers](#13-relation-to-other-white-papers)


## 1. Motivation

### 1.1 One way out

| Network | What a station can reach | DNS over TLS, HTTPS | DNS over SSH | DNS over OCPP |
|---|---|---|---|---|
| Private APN of the CPO | the CSMS, by IP address | only where the CPO runs a resolver in the APN and its certificate can be checked | only where that resolver speaks SSH | yes, through the CSMS |
| Behind a Local Controller, `wss://` | the Local Controller | only where the Local Controller runs a resolver with a certificate | only where the Local Controller has an SSH listener | yes, through the Local Controller |
| Behind a Local Controller, `ssh://` | the Local Controller | as above | yes, as a channel of the connection ([DNS over SSH](DNS-over-SSH.md), section 6.3) | yes, but DNS over SSH is better (section 6.2) |
| Car park with one open port | the CSMS on 443 | only a resolver on 443 (DoH) | no | yes |
| Public Internet | anything | yes | where a resolver speaks SSH | yes, but not needed |

Where the OCPP connection is the only way out, it is also the only connection whose other end the
station has authenticated: by a certificate, a pinned key or a pinned host key. Using it for names
needs no second credential, no second root CA, and no resolver the station could reach on its own.

### 1.2 What it does not solve

- **The name of the CSMS itself.** A connection cannot resolve the name it is dialled by. A station
  that uses DNS over OCPP dials its CSMS or Local Controller **by IP address**, or resolves that one
  name some other way (section 7.3).
- **Name resolution while the OCPP connection is down.** The station's other name servers, if it
  has any, and its cache are what is left (section 7.4).
- **The authenticity of the data.** As with every transport, the resolver is authenticated, not the
  records. DNSSEC is the answer to that, and it passes through unchanged (section 8.3).

### 1.3 Non-goals

- **No change of DNS.** Every DNS message is the message DNS over TCP would carry, without its
  two-octet length.
- **Stub to recursive, and forwarder to upstream** - not between resolvers and authoritative servers
  on the Internet.
- **No name resolution by the CSMS through a station.** A CSMS that wants to know how a station
  resolves a name asks with [*QueryDNS*](QueryDNS.md);
  `ResolveDNS` only goes upwards, from the node that dialled to the node it dialled.
- **No new cryptography.** Whatever protects the OCPP connection protects DNS over OCPP.


## 2. Design

### 2.1 Layers

```
+-------------------------------------------+
| DNS messages (RFC 1035), wire format      |
+-------------------------------------------+
| ResolveDNS request / response             |  this paper
+-------------------------------------------+
| OCPP-J or OCPP-CBOR: CALL / CALLRESULT    |
+-------------------------------------------+
| WebSocket over TLS (HTTP/1.1, /2, /3)     |
| or the subsystem ocpp@ of OCPP over SSH   |
+-------------------------------------------+
```

### 2.2 Decisions and rejected alternatives

| Alternative | Decision | Why |
|---|---|---|
| **The wire format of DNS** inside the message | **chosen** | Every record type, EDNS(0), DNSSEC signatures and the AD bit pass through unchanged, a node answers with the code of its DNS server, and a station resolves with the code of its DNS client. DNSSEC can be validated by the station only on the original records. |
| DNS in JSON ([RFC 8427](https://datatracker.ietf.org/doc/html/rfc8427)), or the presentation format of *QueryDNS* | rejected | Lossy for DNSSEC, two codecs per record type, and nothing a station's DNS client could hand on as an answer. *QueryDNS* is a diagnostic for people and agents, not a transport. |
| **A list of DNS messages per request** | **chosen** | OCPP allows one outstanding CALL per sender and connection (OCPP 2.1 SHALL NOT, 1.6 SHOULD NOT). A station that needs `A` and `AAAA`, or the SRV records of several services, asks for all of them in one round trip. |
| One DNS message per request | rejected | Two round trips for every name with IPv4 and IPv6, each holding up every other CALL of the station. |
| **A message of its own** | **chosen** | It can be granted, limited and logged by its action, like every other OCPP message, and is not confused with a vendor's `DataTransfer`. |
| `DataTransfer` with a JSON body over every version | only for OCPP 1.6 and 2.0.1 | as the messages of [OCPP over SSH](../SecureConnections/SSH-Transport.md) (its section 9.3) |
| `SEND` (OCPP 2.1, unconfirmed) | rejected | A query needs an answer; a pair of `SEND`s would bring back the matching of queries to answers by DNS ID that OCPP's message ID already does. |
| `BinaryDataTransfer` | rejected | A vendor extension for opaque data; neither granted, limited nor logged as name resolution. |
| A static table of names, written by the CSMS via `SetVariables` | rejected | No time to live, no SRV or SVCB, no DNSSEC, and a change of the CSMS's own records would need a change of every station's configuration. |


## 3. The message `ResolveDNS`

### 3.1 Direction

**From the node that dialled to the node it dialled**, over the connection between them: a station
to its CSMS or Local Controller, a Local Controller to its CSMS, a gateway to the CSMS behind it.
A node answers `ResolveDNS` that comes in over a connection it dialled itself with the CALLERROR
`SecurityError`: the node that accepted a connection is never the one asking through it
(section 1.3).

Proposed for OCPP 2.1. Over OCPP 2.0.1 and 1.6 it travels as `DataTransfer` with the `vendorId`
`cloud.charging.open.dns`, the `messageId` `ResolveDNS`, and the request or response object as
`data`. A node that does not know the message answers the CALLERROR `NotImplemented`, or the
`DataTransfer` status `UnknownVendorId` or `UnknownMessageId`.

### 3.2 Request

| Field | Type | Card. | Description |
|---|---|---|---|
| `queries` | DNS message[1..16] | 1..1 | The DNS queries, each a complete DNS message in wire format with its header, without the two-octet length of DNS over TCP. In OCPP-J base64 encoded ([RFC 4648, section 4](https://datatracker.ietf.org/doc/html/rfc4648#section-4)), at most 700 characters; in OCPP-CBOR a byte string, at most 512 octets. |
| `timeout` | integer, 1..30 | 0..1 | How many seconds the sender waits for the response. Default: 10. The receiver answers within this time, with what it has (section 3.4). |
| `via` | identifier string[0..48][0..4] | 0..1 | The identities of the nodes that forwarded these queries before, the first one first (section 5.4). Absent from the node that asks for itself. |
| `customData` | CustomDataType | 0..1 | As in every OCPP 2.x message. |

- **Queries only.** Every message is a query (`QR` 0) with the opcode `QUERY` and exactly one
  question. `NOTIFY`, `UPDATE` and zone transfers (`AXFR`, `IXFR`) are not carried.
- **DNS ID 0.** The OCPP message ID matches a response to its request, and the position in
  `answers` matches each answer to its query. The DNS ID of a query SHOULD be 0, as in DNS over
  HTTPS ([RFC 8484, section 4.1](https://datatracker.ietf.org/doc/html/rfc8484#section-4.1)), which
  lets a resolver cache equal queries as equal.
- **EDNS(0) says how large an answer may be.** The *UDP payload size* of a query's OPT record is
  the most octets its answer may have here, at least 512 and at most 65535; without an OPT record
  it is 512. A sender SHOULD offer 4096. An answer that does not fit is truncated (`TC` 1) as over
  UDP, and asked again with a larger size if the sender needs the rest.
- **Padding.** The OCPP connection is encrypted, but the length of its frames is not: a sender
  SHOULD pad every query to a multiple of 128 octets with the EDNS(0) padding option
  ([RFC 7830](https://datatracker.ietf.org/doc/html/rfc7830), the policy of
  [RFC 8467](https://datatracker.ietf.org/doc/html/rfc8467)), and a receiver every answer to a
  multiple of 468 octets, as over DNS over TLS.

### 3.3 Response

| Field | Type | Card. | Description |
|---|---|---|---|
| `answers` | DNS message[1..16] | 1..1 | One answer for every query, in the order of `queries`, each a complete DNS message in wire format: in OCPP-J base64, in OCPP-CBOR a byte string. |
| `customData` | CustomDataType | 0..1 | As in every OCPP 2.x message. |

There is no `status`. **Everything that went wrong with a query is said in DNS**, in its answer's
RCODE, so that the station's DNS client handles it as it handles the same answer from any other
name server:

| What happened | Answer |
|---|---|
| The name does not exist | `NXDOMAIN`, as the resolver found |
| The resolver could not get an answer in time, or its upstream failed | `SERVFAIL`, with the extended error ([RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)) `No Reachable Authority` (22) or `Network Error` (23) where it knows |
| The identity may not resolve this name, or has asked too much (section 5.2) | `REFUSED`, with the extended error `Prohibited` (18) or `Blocked` (15) |
| The query is not a query, has no or several questions, or cannot be parsed | `FORMERR` |
| The opcode is not `QUERY` | `NOTIMP` |
| The query is a zone transfer | `REFUSED`, extended error `Not Supported` (21) |

A CALLERROR is only for what is not about one query: `NotImplemented` (the message is unknown),
`FormationViolation` (no `queries`, more than 16, or a value that is no base64), `SecurityError`
(section 3.1, or the sender may not use the message at all, section 5.2), and `InternalError`.

### 3.4 Time

The sender waits `timeout` seconds. The receiver answers every query it has an answer for within
that time, and every other one with `SERVFAIL`, so that one slow name does not cost the answers of
the others. A receiver that forwards (section 5.4) passes on a `timeout` of at least one second less
than its own.

While a `ResolveDNS` is outstanding, the sender has no other CALL outstanding on that connection
(section 6.1). A station's DNS client therefore collects the queries that arrive while one request
waits, and sends them together in the next.

### 3.5 Example

A station asks its Local Controller for the IPv4 and IPv6 addresses of its NTS-KE server, over
OCPP-J 2.1:

```json
[2, "19223201", "ResolveDNS", {
  "queries": [
    "AAABAAABAAAAAAABBG50czEDY3BvB2V4YW1wbGUAAAEAAQAAKRAAAAAAAAAA",
    "AAABAAABAAAAAAABBG50czEDY3BvB2V4YW1wbGUAABwAAQAAKRAAAAAAAAAA"
  ],
  "timeout": 5
}]
```

```json
[3, "19223201", {
  "answers": [
    "AACBgAABAAEAAAABBG50czEDY3BvB2V4YW1wbGUAAAEAAcAMAAEAAQAADhAABMAAAnsAACkQAAAAAAAAAA==",
    "AACBgAABAAAAAQABBG50czEDY3BvB2V4YW1wbGUAABwAAcARAAYAAQAADhAAJwNuczHAEQpob3N0bWFzdGVywBF4xCWZAAAcIAAADhAAEnUAAAAOEAAAKRAAAAAAAAAA"
  ]
}]
```

Both queries have the DNS ID 0, the RD bit, one question and an OPT record offering 4096 octets
(45 octets each, unpadded here for brevity). The first answer (61 octets) has the address
`192.0.2.123` for `nts1.cpo.example`, with a time to live of 3600 seconds; the second (96 octets)
has no `AAAA` record for it: `NOERROR` with no answers, and the SOA of `cpo.example` in the
authority section, its names compressed as a name server writes them. Over OCPP 2.0.1 and 1.6 the same request is

```json
[2, "19223201", "DataTransfer", {
  "vendorId":  "cloud.charging.open.dns",
  "messageId": "ResolveDNS",
  "data":      { "queries": [ "…", "…" ], "timeout": 5 }
}]
```

These are test vectors. The four DNS messages were checked with dnspython 2.7.0: it reads each of
them as described here, and writes the same octets from the same question and records. In the
reference implementation they are read and the queries written by Hermod, in the tests of
WWCP_OCPP (`ResolveDNSPaperExampleTests`).


## 4. Identity and authentication

### 4.1 How the server proves it

The node that answers is believed exactly as far as the OCPP connection it answers on:

| The OCPP connection | The resolver is authenticated by |
|---|---|
| `wss://`, security profile 2 or 3 | the certificate of the CSMS or Local Controller, its root CA, and the pins of that connection ([Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md), section 7.1) |
| `wss://`, key-pinned | the key pin of the connection, on probation until confirmed where it was learned |
| `ssh://` | the host key pins or host CAs of the connection ([OCPP over SSH](../SecureConnections/SSH-Transport.md), section 10.4) |
| `ws://`, security profile 1 | **nothing**: clear text, as a name server over UDP |

A station that learned its connection's key on first use is on probation until a signed pin set
confirms it; while on probation, it sends nothing but what that paper allows, and so **no**
`ResolveDNS` (section 8.1).

### 4.2 How the client proves it

By the identity it signed in to the OCPP connection with: its `networkingNodeId`, proven by a
password, a TOTP, a client certificate or an SSH key, as the connection demands. Nothing else is
proven, and nothing else is needed.

### 4.3 What the identity buys

The same as over SSH ([DNS over SSH](DNS-over-SSH.md), section 4.3), and here for every OCPP
transport:

- **Answers per identity**: views of the station network, a new address of a CSMS first for one
  group of stations.
- **What a station may resolve**: an allow list per identity or group (section 5.2). A station that
  has been taken over cannot resolve a server of the attacker, nor tunnel data out through queries
  for names in the attacker's zone.
- **Limits per identity**, not per source address, which many stations behind one NAT share.
- **Logs per identity**, for the analysis of an incident (section 8.4).


## 5. The resolver on the OCPP server

### 5.1 Where the answers come from

A node that answers `ResolveDNS` - a Local Controller, a gateway, a CSMS - has three sources, asked
in this order:

1. **A zone of its own**, answered authoritatively (`AA` 1): e.g. `lc1.station.internal` and the
   names of the station network, which no public resolver knows.
2. **Its cache.**
3. **Its own DNS client**, configured by its own section `dns` as every node's is
   ([DNS Client Configuration](DNSClientConfiguration.md)): its own name servers over TLS, HTTPS,
   SSH - or over OCPP, upwards to its CSMS (section 5.4).

The answer it gives is the answer its source gave: records, RCODE, the AD bit where its DNS client
validated DNSSEC or got the bit from a resolver it trusts.

### 5.2 Who may ask what

`ResolveDNS` is a message like every other, and is let in like every other: by the rights of the
identity that sends it, in the **general rights of logins** - a rights profile per protocol, whose
inbound list names the actions a login may ask of the node, checked before the message reaches its
handler (decision Q6). There is no second list of who may resolve in the section `dns`: who may
send which message is decided in one place.

- **Off by default.** A node answers `ResolveDNS` only when its resolver is switched on
  (`dns.ocppResolver.enabled`, section 7.6), and then only to logins whose OCPP rights profile
  allows the action `ResolveDNS`. All others get the CALLERROR `SecurityError` (decision Q7), and
  nothing is resolved. The profile `full`, which allows every action, allows it as well; the
  switch keeps a node that never meant to be a resolver from becoming one.
- **Names and types beside the right.** The profile that allows `ResolveDNS` says beside it which
  names - suffixes such as `*.cpo.example` and `station.internal` - and which record types its
  logins may ask for; without such a list, any. A name outside it is answered `REFUSED`,
  `Prohibited`. A station's profile SHOULD be limited to the names it needs: its time servers, its
  file servers, the OCSP responders and CRL distribution points of its certificates, the SRV and
  SVCB records of its CSMS.
- **Limits beside the right**, per login: at most 16 queries per request (section 3.2), a rate of
  requests (e.g. 10 per second, a burst of 20), and a share of the node's upstream queries. Beyond
  them, `REFUSED`, `Blocked`.
- **The effective right** is, as for every message, the intersection of the login's profile, the
  role of the peer and, where the message is signed, the signer's role.

### 5.3 What the node logs

Every refused query, with the identity and the name. Answered queries at most as counts per
identity and name, kept no longer than the logs of OCPP messages are; never the full DNS messages
in the general message log of OCPP, whose purpose and retention are another (section 8.4).

### 5.4 Forwarding upwards

A Local Controller without a name server of its own forwards to its CSMS over DNS over OCPP, as one
more `ResolveDNS` on its own connection. Then:

- **Under its own identity.** The CSMS sees the Local Controller, and grants it what its stations
  together need. The station's identity travels in `via` for logging, not for granting.
- **No loops.** A node that finds its own identity in `via`, or that would forward to a node already
  in it, answers `SERVFAIL`. `via` has at most 4 entries; a query that would need a fifth hop is
  answered `SERVFAIL`.
- **No way back.** A node never forwards a query over the connection it came in on.
- **Answered where it arrives.** A station addresses its requests to its CSMS. A Local Controller
  answers a `ResolveDNS` of a station itself, as it does a `DataTransfer` that carries one,
  rather than route it upwards in the station's name.
- **Its own cache** answers its stations' repeated queries without a round trip upwards.


## 6. Sharing the OCPP connection

### 6.1 One outstanding CALL

OCPP-J allows one outstanding CALL per sender and connection. A `ResolveDNS` therefore holds up
every other CALL of the station for as long as it waits, and every other CALL holds up its names:

- **Few, batched requests.** A station's DNS client caches, collects the queries of its services
  while a request waits (section 3.4), and does not ask for names it needs only later.
- **Short timeouts.** 10 seconds by default, at most 30.
- **Transactions first.** A station SHOULD NOT send a `ResolveDNS` while a transaction-related
  message waits to be sent, and SHOULD send it after the first of them.

### 6.2 Where the transport has channels

- **OCPP over SSH**: a station that dials its Local Controller or CSMS with `ssh://` asks
  [DNS over SSH](DNS-over-SSH.md) on a channel of that connection (`SSHConnection` `Shared`, its
  section 6.3) rather than DNS over OCPP. The channel has its own flow control, and the queries do
  not wait behind OCPP messages.
- **EVQI Transport** ([EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), chapter 4): over HTTP/2 or
  HTTP/3, a `ResolveDNS` belongs to a channel of its own class or to the `Realtime` channel, never
  to `Control`, so that it has its own outstanding CALL and does not wait behind transactions.
- **One connection only** (WebSocket over HTTP/1.1): section 6.1.


## 7. Configuration and the OCPP Device Model

### 7.1 `DNSServerController`: the transport `OCPP`

A name server over OCPP is one instance of `DNSServerController`
([Secure Name Resolution](README.md), section 3.1.2), with:

- **`Transport`** = `OCPP`.
- **`Address`**: the OCPP connection to ask over. In OCPP 2.x the `configurationSlot` of its
  `NetworkConnectionProfile`; in the reference implementation the id of the connection on its
  Connections page. In OCPP 1.6, `CentralSystem`, the one connection there is.
- **`Port`**: does not apply.

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| OCPPStatus | optional | ro | OptionList | "" | `Accepted`, `NotConnected`, `NotImplemented`, `Refused`, `TimedOut`, `OnProbation` | The outcome of the last request: answered; the connection is down; the other node does not know `ResolveDNS`; it answered `SecurityError` or `REFUSED`; no response within `timeout`; the connection's key is on probation (section 4.1). Empty before the first. |
| OCPPTimeout | optional | rw | integer | 10 | 1 … 30 (s) | The `timeout` of its requests. |

The existing variables of `DNSServerController` keep their meaning, with these exceptions for
`OCPP`:

- `CertificatePins`, `RootPins`, `RootCAs`, `TrustOnFirstUse`, `OnPinMismatch`,
  `AuthenticationName` and the variables of SSH do not apply and are `Rejected`: the server is held
  to what its OCPP connection is held to, as a server over SSH on a shared connection is.
- `Problem` is `true` while `OCPPStatus` is anything but `Accepted`.
- `QueryTimeout` is the time the station's DNS client waits; it SHOULD NOT be shorter than
  `OCPPTimeout`.
- `EncryptedOnly` of `DNSClientController` counts `OCPP` as encrypted **only while the connection is
  encrypted**: a connection over `ws://` (security profile 1) is clear text, and a server over it is
  not asked while `EncryptedOnly` is `true`.

### 7.2 Rules for `SetVariablesRequest`

The rules of [Secure Name Resolution](README.md), section 3.1.3, apply, and these:

- **An existing connection.** `Address` must name a configured OCPP connection of the station, or
  the change is `Rejected` with `reasonCode` `InvalidValue`.
- **A CSMS must not cut itself off.** A server over OCPP does not count for resolving the host name
  of the connection it runs over. A change after which the name of a CSMS connection would only
  resolve through that very connection is `Rejected` with `reasonCode` `CSMSUnreachable`, although
  the name resolves now: it would not after the next reconnect.
- **Not over the connection of the request.** While a station answers a `SetVariablesRequest`, it
  reads nothing more from the connection the request came over until it has answered. The dry run
  of the change therefore does not ask a name server over OCPP on that connection - the connection
  whose next hop is the last hop of the request's network path -, now or after the change: it would
  only be waited for until the time of the dry run is up. What only such a server would resolve
  counts as not resolving, now as after the change, so it is not a loss that refuses the change.
  The same for a `DeleteCertificateRequest` of a root for name servers: whether the names still
  resolve without it ([Secure Name Resolution](README.md), section 3.1.3) is a dry run as well,
  and it asks nothing over the connection of the request either.

### 7.3 The name of the CSMS

Section 1.2: DNS over OCPP cannot resolve the name its own connection is dialled by. A station that
uses it

- dials that connection by **IP address**, with a certificate for that address, a key pin or a
  pinned host key (all three need no name), or
- resolves that one name through another name server, and the others over OCPP.

A station with several CSMS connections may resolve the name of one through another, as long as
the rule of section 7.2 holds for each.

### 7.4 While the connection is down

A server over OCPP is not asked while its connection is down (`NotConnected`); the station's other
name servers are, as section 2.4 of [Secure Name Resolution](README.md) says. A station whose only
name server is its OCPP connection resolves from its cache until the connection is back, and keeps
answers beyond their time to live for exactly this case: *serving stale data*
([RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767)), as a new variable of the DNS client
(decision Q11):

| Variable Name | req/opt | Mutability | Data Type | Default Value | Values List / Limits | Description |
|---|---|---|---|---|---|---|
| `DNSClientController.ServeStale` | optional | rw | integer | 86400 | 0 … 604800 (s) | How long an answer may still be used after its time to live has run out, when **no** configured name server answers - all of them down, unreachable or refused. `0`: never. A stale answer is handed to the station's services with a time to live of 30 seconds, and the name is asked again as soon as a name server answers. |

- In the configuration file `dns.serveStaleSeconds`, in OCPP 1.6 the key `dns.serveStale`.
- It is a variable of the DNS client, not of the transport `OCPP`: it helps whenever every name
  server is out of reach, and matters most where the OCPP connection is the only one.
- A stale answer never outlives a change of the configuration that removes the name servers it
  came from.

### 7.5 OCPP 1.6

The configuration keys of [Secure Name Resolution](README.md), section 3.2, take the same
extensions:

| Key Name | req/opt | Accessibility | Type | Default Value | Example | Description |
|---|---|---|---|---|---|---|
| dns.transports | optional | rw | CSL String | "UDP" | "OCPP, TLS" | Takes `OCPP` as well. |
| dns.servers | optional | rw | CSL String | "" | "CentralSystem, 192.0.2.53" | `CentralSystem` for a server over OCPP. |
| dns.ocppStatus | optional | r | CSL String | "" | "Accepted, " | See `OCPPStatus`, per server. |
| dns.serveStale | optional | rw | Integer | 86400 | 3600 | See `DNSClientController.ServeStale` (section 7.4). |

### 7.6 The node's configuration file

As a client, a name server over OCPP is one more entry of `dns.servers`
([DNS Client Configuration](DNSClientConfiguration.md), section 3):

```json
"dns": {
  "servers": [
    { "id": "lc",    "transport": "OCPP", "ocpp": { "connection": "lc1", "timeoutSeconds": 5 } },
    { "id": "cpo-1", "address": "192.0.2.53", "transport": "TLS", "rootGroup": "cpo" }
  ]
}
```

As a server, whether a node answers at all, and from which zone of its own, is its section `dns`:

```json
"dns": {
  "ocppResolver": {
    "enabled": true,
    "zone":    { "name": "station.internal", "records": [ "lc1 300 IN A 10.10.0.1" ] }
  }
}
```

Who may ask, for which names and types, and how much, is the OCPP rights profile of the logins
(section 5.2): the action `ResolveDNS` in its inbound list, and its names, types and limits beside
it, e.g. for the stations of a Local Controller:

```json
"stations": {
  "protocol": "OCPP",
  "inbound":  [ "BootNotification", "Heartbeat", "StatusNotification", "…", "ResolveDNS" ],
  "resolveDNS": {
    "names": [ "*.cpo.example", "station.internal" ],
    "types": [ "A", "AAAA", "SRV", "SVCB", "HTTPS", "TLSA" ],
    "requestsPerSecond": 10,
    "burst": 20
  }
}
```

The profile is the one the logins file keeps per protocol.


## 8. Security considerations

### 8.1 Authentication

The resolver is as authentic as the OCPP connection. Over `ws://` it is not authenticated at all,
and `EncryptedOnly` excludes it (section 7.1). A connection on probation - a key learned on first
use and not yet confirmed - could belong to whoever answered first: a station asks it for nothing,
because an attacker who could answer the station's queries could send it to a time server or a
firmware server of his own.

### 8.2 Confinement

A station's grant is limited to the names it needs (section 5.2). A station that has been taken
over then cannot use its CSMS as an open resolver, cannot reach names of an attacker's zone, and
cannot tunnel data out in the labels of its queries. Its CSMS answers within limits per identity,
and the queries of one station cannot exhaust the upstream of all.

### 8.3 What the connection does not authenticate

The connection authenticates the node that answers, not the records it answers with. A Local
Controller that has been taken over can answer anything to its stations, as it can send them any
OCPP message. DNSSEC protects against that: the station sets the DO bit
(`DNSClientController.DNSSECOK`), gets the signatures, and validates them itself. The AD bit of an
answer is believed only from a resolver the station trusts to validate, over an authenticated
connection ([RFC 4035, section 4.9.3](https://datatracker.ietf.org/doc/html/rfc4035#section-4.9.3)),
and so never over `ws://`. A station that validates DNSSEC itself needs a correct clock, whatever
the transport.

Signed OCPP messages ([Signed OCPP Messages and Signer Roles](../SignedMessages/README.md)) could
let a CSMS sign its `ResolveDNS` responses, so that a station behind a gateway knows the CSMS
answered and not the gateway. This is not done now (decision Q8): DNSSEC protects the records end to end.

### 8.4 Privacy

The names a station resolves say what it does: which firmware server, which payment provider,
which back ends. They are logged per identity (section 5.3), by the node that answers - which is the
node the station talks to anyway - and are padded on the way (section 3.2). They SHALL NOT be
written in full into the general log of OCPP messages, which is often kept longer, shared with
service providers, or shown on web interfaces.

### 8.5 Availability and denial of service

- **The OCPP connection is the bottleneck.** A station that floods `ResolveDNS` holds up its own
  OCPP traffic first; one that floods its CSMS is limited per identity (section 5.2).
- **No amplification.** Answers go back over the connection the query came on, to the identity
  that asked; there is no source address to spoof.
- **Large answers** are bounded by the EDNS(0) payload size of the query (section 3.2) and by the
  OCPP connection's own limit of message sizes.

### 8.6 Downgrade

A name server over OCPP is never replaced by another transport of itself: when its connection is
down, it is not asked, and the station's other servers are asked as configured. A configuration
that mixes OCPP over `wss://` with clear text name servers is the weakest of them, as every mixed
set is ([Secure Name Resolution](README.md), section 2.4).


## 9. Alternatives

| Approach | Needs a path to a resolver | Server authenticated by | Client identity | Own flow control | Interoperable today |
|---|---|---|---|---|---|
| DNS over TLS, HTTPS ([Secure Name Resolution](README.md)) | yes | its certificate | no | yes | yes |
| DNS over SSH ([DNS over SSH](DNS-over-SSH.md)), connection of its own | yes | its host key | the SSH login | yes | with OpenSSH in front of a resolver |
| DNS over SSH, shared connection | no | the OCPP connection over SSH | the OCPP identity | yes, a channel of its own | no |
| **DNS over OCPP** (this paper) | no | the OCPP connection, any transport | the OCPP identity | only with EVQI channels | no |
| DNS over QUIC ([RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250)) | yes | its certificate | no | yes | partly |

- Where the station can reach a resolver, DNS over TLS, HTTPS or SSH is the better choice.
- Where its OCPP connection is `ssh://`, DNS over SSH on that connection is.
- DNS over OCPP is for the station whose only way out is a WebSocket to its CSMS or Local
  Controller.


## 10. Implementation status and work plan

### 10.1 What exists to build on

- **Hermod**: a DNS client with several transports (`DNSTransport`), and a DNS server that serves
  the stream of DNS over TCP, TLS and the SSH subsystem through one request handler. It answers
  authoritatively only (`AuthoritativeDNSRequestHandler`).
- **WWCP_OCPP**: [*QueryDNS*](QueryDNS.md) as a model of a DNS message over OCPP 1.6 and
  2.1; the vendor-extension messages of OCPP over SSH as a model of `DataTransfer` over 2.0.1 and
  1.6; OCPP-CBOR for byte strings.
- **WWCP_Node**: the section `dns`, `DNSServerController` with its transports, and the rights of
  logins per message.

### 10.2 What is built

Built on 2026-12-06: Hermod cdaa3c24 (pull request 433), WWCP_OCPP deb6603a and b3d773a6, WWCP_Node
31139cb and 3f530d6, pinned in ChargingStationCLI 79e865d.

- **Hermod**:
  - A name server asked through a delegate, a batch of queries at a time. That is the transport
    `OCPP` of the DNS client.
  - Stale answers kept by the cache and served while no name server answers. They are dropped
    whenever the name servers are given anew.
  - `DNSBatchResponder.FailAll`, which answers every query of a batch with one error without
    asking anyone.
- **WWCP_OCPP**:
  - `ResolveDNSRequest` and `ResolveDNSResponse` for OCPP 2.1. The same object travels as the data
    of a `DataTransfer` of vendor `cloud.charging.open.dns` for 2.0.1 and 1.6. Both work in JSON and
    in CBOR.
  - `DNSServerController` has `Transport` `OCPP`, `OCPPStatus` and `OCPPTimeout`.
    `DNSClientController` has `ServeStale`. In 1.6, a name server over OCPP names its connection
    or `CentralSystem`.
  - Sending: a node asks with `ResolveDNS` over 2.1. Where the other side does not know that
    message, it falls back to `DataTransfer` and remembers this per connection until the
    connection is made again. Over 1.6 it asks with `DataTransfer`.
  - Answering: a `ResolveDNS` and a `DataTransfer` of that vendor are answered through the node's
    resolver, before the application's own `DataTransfer` handlers. A refusal is a
    `SecurityError`.
  - Neither kind of DNS message appears in the OCPP message log.
- **WWCP_Node**, the client side:
  - `transport` `OCPP` in `dns.servers`, asked in batches.
  - Never asked while the connection is on probation.
  - Not asked with `EncryptedOnly` over `ws://`.
  - `dns.serveStaleSeconds`, a day by default.
- **WWCP_Node**, the server side:
  - `dns.ocppResolver`: off by default, with a zone of its own.
  - Forwarding with `via`:
    - at most four hops;
    - a node's own identity in `via` is answered `SERVFAIL`;
    - never forwarded back over the connection the query came in on;
    - each hop waits a second less.
  - A `ResolveDNS` over a connection the node dialled itself is refused.
  - Limits: names, types, rate and burst beside the action `ResolveDNS` in the rights profiles. The
    limits of a login's profile and of its group's profile both apply, the strictest of each. A
    name or type outside them is `REFUSED`/`Prohibited`; more than the rate is
    `REFUSED`/`Blocked`.
  - Refused queries are logged with the identity and the name.
  - The DNS page edits a name server over an OCPP connection. The logins page shows and keeps what
    a rights profile may ask.
- **Tests**:
  - The node's resolver: off, zone, `via`, `Prohibited`, `Blocked`, stale answers.
  - `ResolveDNS` and `DataTransfer` answered and refused over 2.1 and 1.6.
  - No DNS in the message log.

Built next, on 2026-12-07: WWCP_Node 155561b and WWCP_OCPP f9878df4, pinned in ChargingStationCLI
0a592d5; ChargingStation 32d2134, pushed and pinned once the station's master builds again.

- **WWCP_Node**: over an `ssh://` connection, a name server over OCPP is asked
  [DNS over SSH](DNS-over-SSH.md) on a channel of that connection (section 6.2, decision Q9): the
  shared SSH connection of the host, one query after the other, each with its two-byte length. Where
  the far end refuses the subsystem `dns@open.charging.cloud`, the node asks with `ResolveDNS`
  and does not try the channel again for 15 minutes. A connection on probation is asked neither way.
- **WWCP_OCPP**: until its back end has accepted it, a node asks nothing over that connection: it
  sends nothing of its own but its `BootNotification` (OCPP 2.1, B02), so its other name servers
  are asked meanwhile. A connection that registers nothing asks as it is.
- **Station**: it answers `ResolveDNS` and the `DataTransfer` of DNS through its resolver
  (`dns.ocppResolver`, off by default), from the nodes it serves; over a connection it dialled
  itself, a request is refused.
- **Tests**, end to end in the station's suite: a station against a CSMS over `ws://` and over
  `ssh://`:
  - T1, T2: `A` and `AAAA` in one `ResolveDNS`, answered by the resolver of another node;
  - T3: a name outside the profile's names is refused and logged with the identity and the name;
  - T4: a resolver that is off answers `Refused`;
  - T9: a `ResolveDNS` from the CSMS to the station gets `SecurityError`;
  - T11: with `EncryptedOnly`, nothing over `ws://`, and over `ssh://` it is asked;
  - T12: nothing over an `ssh://` connection on probation;
  - T15: the same over OCPP 1.6 as `DataTransfer`;
  - T17: no DNS message in the OCPP message log;
  - over `ssh://`, DNS over SSH is preferred, and `ResolveDNS` is asked where the far end refuses
    it;
  - nothing is asked before the CSMS has accepted the station.
- **Tests over `wss://`** (ChargingStation f767ed5, pinned with the station): the CSMS shows a
  certificate issued by a CA the station keeps as a root for its OCPP connections:
  - T1, T2, T9 and T15 over `wss://` as over `ws://`;
  - T11: with `EncryptedOnly`, a name server over a `wss://` connection is asked.
- **T10 and T13 end to end** (ChargingStation 3951246):
  - T10: the station is connected to its CSMS by name. A change from the CSMS after which a name
    server over that very connection would be the only one is `Rejected` with `CSMSUnreachable`;
    beside the other name server the same change is taken. A dry run with the server over OCPP
    alone resolves another name of the zone over the connection, but not the name the connection
    is made by;
  - T13: while the connection is down, the station answers from its cache, an answer past its time
    to live included, and asks nobody over the connection; a name the cache does not have is asked
    of its other name servers.
- **Dry runs during a request of the CSMS** (section 7.2): while a node handles a request that
  came in over a connection, it reads nothing more from that connection until it has answered.
  So neither the dry run of a `SetVariables` of the DNS controllers (WWCP_Node 45b6db4,
  WWCP_OCPP ad27f1dd, ChargingStation 4fb93a5) nor the check of a `DeleteCertificate` of a root
  for name servers (WWCP_OCPP b6744e23, ChargingStation 4c5b4d5) asks a name server over OCPP on
  that connection, under OCPP 2.1 as under 1.6. Both are answered at once, where they waited for
  that server until the ten seconds of the dry run were up.
- **Local Controller and CSMS** (WWCP_OCPP 7635193b, LocalController 7c08fad, CSMS 959a226): both
  answer `ResolveDNS` and the `DataTransfer` of DNS through their resolver, the CSMS over
  OCPP 2.1, 2.0.1 and 1.6. A node answers these requests itself whatever node they name as their
  destination (section 5.4): the Local Controller no longer routes a station's `ResolveDNS` up to
  the CSMS in the station's name, but answers it from its zone or its cache, or asks its own name
  servers.
- **T8 through a Local Controller**, in the Local Controller's suite: a controller without a name
  server of its own asks its CSMS over its line up, under its own identity, with the station in
  `via`, over OCPP 2.1 and as `DataTransfer` over 2.0.1. A query that came through the
  controller is answered `SERVFAIL` without asking the CSMS; one that came through two nodes is
  asked onwards with three in `via`, one that came through three would need a fifth hop and is
  answered `SERVFAIL`.
- **Test vectors** (WWCP_OCPP 0a1a8148): the messages of section 3.5 checked with dnspython 2.7.0,
  and read and written by Hermod in `ResolveDNSPaperExampleTests`. The second answer is now the
  one a library writes, with the names of its SOA compressed: 96 octets, where the one built by
  hand spelt them out in 118.

### 10.3 Work plan

Nothing of the work plan is left.


## 11. Test criteria

| # | Criterion |
|---|---|
| T1 | A station configured with a name server over OCPP resolves `A` and `AAAA` of a name in **one** `ResolveDNS` with two queries. |
| T2 | The answers come back in the order of the queries; a DNS ID other than 0 is answered with the same ID. |
| T3 | A name outside the station's grant is answered `REFUSED` with the extended error `Prohibited`; the other queries of the same request are answered. |
| T4 | An identity without the grant gets `SecurityError`, and nothing is resolved upstream. |
| T5 | A query with two questions is answered `FORMERR`, an `UPDATE` `NOTIMP`, an `AXFR` `REFUSED`. |
| T6 | A request with 17 queries, or with a value that is no base64, gets `FormationViolation`. |
| T7 | A name that takes longer than `timeout` is answered `SERVFAIL` in time, and the other queries of the request are answered. |
| T8 | A Local Controller without name servers forwards to its CSMS with `via` naming the station; a node finding itself in `via` answers `SERVFAIL`; a fifth hop is not made. |
| T9 | A `ResolveDNS` arriving over a connection the receiver dialled itself gets `SecurityError`. |
| T10 | A change after which the CSMS's name would only resolve over its own connection is `Rejected` with `CSMSUnreachable`. |
| T11 | With `EncryptedOnly`, a name server over OCPP on a `ws://` connection is not asked; on `wss://` and `ssh://` it is. |
| T12 | While the connection's key is on probation, the station sends no `ResolveDNS`. |
| T13 | While the connection is down, the station answers from its cache, stale answers included, and asks its other name servers. |
| T14 | An answer larger than the query's EDNS(0) payload size is truncated with `TC` 1. |
| T15 | The same request and response over OCPP 2.0.1 and 1.6 as `DataTransfer`, and over OCPP-CBOR with byte strings. |
| T16 | Queries and answers are padded as section 3.2 says. |
| T17 | A refused query is logged with identity and name; no DNS message appears in the general OCPP message log. |


## 12. Decisions

Decided by Achim Friedland on 2026-12-06. All as recommended in version 0.1, except Q3 (16 queries
per request instead of 8) and the variable of Q11.

| # | Question | Decision |
|---|---|---|
| Q1 | Name of the message: `ResolveDNS`, `DNSQuery` or `ForwardDNS`? [*QueryDNS*](QueryDNS.md) goes the other way and is a diagnostic. | `ResolveDNS`: a verb first, as OCPP names its messages, and distinct from `QueryDNS`. |
| Q2 | Wire format, or DNS in JSON (RFC 8427)? | Wire format (section 2.2). |
| Q3 | How many queries per request? | Up to **16** (section 3.2). |
| Q4 | Only upwards (from the node that dialled), or both ways? | Only upwards (section 3.1). A CSMS that needs a station's view asks with *QueryDNS*. |
| Q5 | Does a Local Controller forward under its own identity, or route the station's message to the CSMS (OCPP 2.1 routing with `destination`)? | Its own identity, with `via` for logging (section 5.4): the CSMS grants and limits the Local Controller, which grants and limits its stations, and caches for them. |
| Q6 | Are the grants a list of the section `dns`, or part of the node's general rights of logins? | The general rights: the action `ResolveDNS` in the OCPP rights profile of a login, with its names, types and limits beside it (section 5.2). The section `dns` only switches the resolver on and holds its zone (section 7.6). |
| Q7 | What does an identity get that may not send `ResolveDNS`: the CALLERROR `SecurityError`, or `REFUSED` for every query? | `SecurityError`, as for any other message without its right (section 5.2). |
| Q8 | Should a CSMS sign its responses ([Signed OCPP Messages](../SignedMessages/README.md))? | Not now: DNSSEC protects the records end to end, a signature only as far as the CSMS's own resolver (section 8.3). |
| Q9 | Which is preferred on an `ssh://` connection: DNS over SSH on a channel of it, or DNS over OCPP? | DNS over SSH: its channel has its own flow control (section 6.2). |
| Q10 | Which EVQI channel class carries `ResolveDNS`? | A class of its own, or `Realtime`; never `Control` (section 6.2). |
| Q11 | May a station use answers past their time to live while no name server answers, and for how long? | Yes: one day by default, as the new variable `DNSClientController.ServeStale` (`0` turns it off; section 7.4). |
| Q12 | Does NTS-over-OCPP, the same idea for NTS-KE, take over this message model (batches, `timeout`, `via`, rights per login)? | Yes, where it applies. |

## 13. Relation to other white papers

- [Secure Name Resolution for OCPP](README.md): `DNSClientController`, `DNSServerController`, the
  strict profile, `EncryptedOnly`, the rule of the weakest server and the check that keeps a CSMS
  from cutting itself off, which this paper extends by the transport `OCPP`.
- [DNS over SSH](DNS-over-SSH.md): the same idea on a channel of an SSH connection, with its own flow
  control; preferred where the OCPP connection is `ssh://`. Its section 4.3 on identities, and its
  missing forwarding resolver (section 10.3), are shared with this paper.
- [DNS Client Configuration for OCPP](DNSClientConfiguration.md): every setting of the DNS client
  as built; a name server over OCPP (`transport` `OCPP`, section 10.2) is one more transport,
  not yet described there.
- [QueryDNS](QueryDNS.md): lets a CSMS see how
  a station resolves a name; `ResolveDNS` lets a station resolve through its CSMS.
- [OCPP over SSH](../SecureConnections/SSH-Transport.md) and [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md):
  how the OCPP connection, and with it the resolver, is authenticated; probation after trust on
  first use.
- [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md): channels with their own outstanding CALL, which
  take DNS out of the queue of transactions.
- [Signed OCPP Messages and Signer Roles](../SignedMessages/README.md): signatures that could
  authenticate a CSMS's answers through gateways; not used now (decision Q8).
- [Secure Time Synchronization](../SecureTimeSync/README.md): the names of NTS-KE servers are among
  the first a station resolves; NTS-over-OCPP (upcoming) carries the key exchange itself.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
