# OCPI over WebSocket and SSH

**Version 0.3**, 2026-12-26, draft
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [OpenChargingCloud/WWCP_OCPI](https://github.com/OpenChargingCloud/WWCP_OCPI) (messages, frames), [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod) (WebSocket, SSH stack), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (logins, rights), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS), [OpenChargingCloud/EMSP](https://github.com/OpenChargingCloud/EMSP), [OpenChargingCloud/RoamingHub](https://github.com/OpenChargingCloud/RoamingHub)

OCPI is a set of HTTP calls. Each of two parties runs a web server the other one can reach, each
holds a long-lived token of the other, and every status change of an EVSE is an HTTP request of its
own. OCPP solved the same problem differently long ago: one connection, dialled by one side, over
which both sides send small messages whenever they have something to say.

This paper defines OCPI in that form:

- **One connection**, a WebSocket or an SSH channel, dialled by either party and used by both.
- **Messages** as OCPP-J writes them: `[2, id, action, payload]`, `[3, id, payload]` and
  `[4, id, errorCode, description, details]`.
- **Every call of OCPI 2.3.0 as a message**, including what was added for the European AFIR
  regulation (parking places, payment terminals, taxes), the invoice reconciliation of edition 2,
  the Bookings extension, and the two web payment notifications of the
  [Secure Dynamic QR-Codes](../SecureDynamicQRCodes/README.md).
- **The login is the party.** The connection is authenticated once, by key, certificate or
  password; no message carries a token.
- **Two encodings on one connection**: JSON in text frames, and
  [Metrological CBOR](../MetrologicalCBOR/README.md) in binary frames, in which every physical quantity
  carries its unit.
- **Several versions on one connection**: the subprotocol only says which version is meant where a
  message names none.

The objects of OCPI (Location, Session, CDR, Tariff, Token and so on) stay exactly as OCPI defines
them. This paper defines how they travel, not what they are.

*Status*: version 0.3, a draft. The connection, the frames and 35 messages are built in the
reference implementations (chapter 12). The main decisions are made (chapter 13), but all other
messages, the units of the CBOR form and the signed CDRs are not built yet, and details may change when
they are. This paper replaces the
German working draft *WebSocket und SSH zwischen CSMS und EMSP* of 2026-11-21, whose decisions are in
chapter 13.

## Contents

1. [Motivation](#1-motivation)
2. [Design](#2-design)
3. [The connection](#3-the-connection)
4. [Who is who](#4-who-is-who)
5. [The messages](#5-the-messages)
6. [The modules of OCPI 2.3.0](#6-the-modules-of-ocpi-230)
7. [Extensions](#7-extensions)
8. [The CBOR form](#8-the-cbor-form)
9. [Other versions of OCPI](#9-other-versions-of-ocpi)
10. [Security considerations](#10-security-considerations)
11. [From HTTP to messages](#11-from-http-to-messages)
12. [Implementation status](#12-implementation-status)
13. [Decisions](#13-decisions)
14. [Relation to other papers](#14-relation-to-other-papers)

- [References](#references)
- [Appendix A: Test vectors](#appendix-a-test-vectors)

---

## 1. Motivation

### 1.1 What HTTP costs OCPI

- **Two servers per relation.** A party that only wants to send its locations still has to run a
  public HTTPS server, because the other side calls back: during registration, for the result of
  every command, and to pull data. A small operator, a test bench and a CSMS behind a firewall or a
  private APN cannot do that easily.
- **A bearer token in every request.** The credentials token is a shared secret that lives for
  months and is sent with every call. Whoever reads it once, in a log or at a proxy, is the party.
  [TOTP for OCPI](OCPIwithTOTPAuth.md) limits the damage; it does not remove the cause.
- **A registration dance.** Three tokens (A, B, C), two version lookups and a callback within a
  call are needed before the first location is sent. It is a frequent source of errors, and it
  exists only because each side needs an address and a secret of the other.
- **A callback for every command.** The result of a START_SESSION arrives as an HTTP request to a
  `response_url` which the asking side chose. The answering side calls a URL it was handed, which
  is a well-known way to make a server call where it should not (SSRF).
- **Nobody knows who is there.** Whether a party is reachable is learned by the next failing call.
  OCPI therefore lets a hub ask for the versions every few minutes just to see whether anybody
  answers.
- **Numbers without units.** `total_time` is in hours, `max_duration` in seconds, `time_limit` in
  minutes, `max_electric_power` in W and `max_power` in kW. The unit is in the text of the
  specification, not in the data.

### 1.2 What messages over one connection bring

| | OCPI over HTTP | OCPI over WebSocket or SSH |
|---|---|---|
| Servers needed | one per party | one of the two |
| Who may send | whoever reaches the other's server | both, over the same connection |
| Authentication | a token in every request | once per connection, by key, certificate or password |
| Reachability | found out by calling | the connection is there or it is not |
| Result of a command | a call to a `response_url` | a message with the `id` of the command |
| Overhead per message | HTTP request and response headers | a frame header and an id |
| Encoding | JSON | JSON or CBOR, agreed on per connection |
| Units | in the specification | in the CBOR form also in the data |

### 1.3 Scope

This paper covers OCPI 2.3.0 (edition 2, [\[OCPI230\]](#references)) in full, and no older version
(chapter 9). "OCPI" without a version means 2.3.0.

It is written for the implementer of a CSMS, an EMSP, a roaming hub, a payment terminal provider or
a smart charging service provider. The [EVQI](../SecureConnections/Multi-Channel%20Communication.md)
certification will count OCPI over a WebSocket or over SSH only; HTTPS alone does not satisfy it
(decided 2026-12-25).

### 1.4 Non-goals

- **No new data model.** No object, property or enumeration of OCPI is changed. Where the message
  form needs a property HTTP has elsewhere (a URL segment, a header), it is a property of the
  payload, next to the object and never inside it. The extensions of chapter 7 add a few optional
  properties, which a party that does not know them ignores.
- **No copy of OCPI.** The text of OCPI is licensed CC BY-ND 4.0. This paper names its objects,
  properties and codes and refers to it for their meaning; an implementer needs both.
- **No signed messages, except for CDRs.** As over HTTP, a party trusts its neighbour. Only a CDR can be
  signed (section 7.5), because it is about money and a hub could change it on its way.
- **No OCPI 3.0.** It is a different protocol with its own transport.

---

## 2. Design

### 2.1 Layers

```
OCPI message    [2,"1041","PatchSession",{...}]                     (chapters 5 to 7)
     │
encoding        JSON in text frames · CBOR in binary frames          (chapter 8)
     │
     ├── WebSocket    subprotocol "ocpi2.3.0" or "ocpi"              (section 3.3)
     │   TLS 1.3 · TCP
     │
     └── SSH          subsystem "ocpi@open.charging.cloud",          (section 3.4)
                      the same subprotocol names in its handshake
         TCP
```

Everything above the line of the two transports is the same for both. A message never depends on
which of them it came over.

### 2.2 Alternatives

| Alternative | Decision | Why |
|---|---|---|
| **HTTP requests in messages**: method, path, headers and body as properties of one generic message | rejected | It keeps everything HTTP brings and gains only the connection. Rights could not be given per action, and an implementer would still have to build URLs. |
| **HTTP/2 or HTTP/3 with server push** | rejected | Server push was meant for browsers and has been removed from most of them. The server still could not ask the client. |
| **A message broker** (MQTT, AMQP) between the parties | rejected | It adds a third party that sees everything and that somebody has to run. A roaming hub is that already, on the level of OCPI. |
| **OCPP's `DataTransfer`** | rejected | OCPP is spoken between a station and its CSMS, not between companies. |
| **OCPP-J's frames with actions of OCPI** | **chosen** | Proven, simple, known to every CSMS vendor, and the same code carries both protocols. |

### 2.3 Terms

- **Party**: a company in OCPI, named by `country_code` and `party_id`, with a role (CPO, EMSP, ...).
- **Platform**: a system that speaks for one or more parties, for instance a CSMS that hosts 200
  operators.
- **Client** and **server**: who dialled the connection and who accepted it. This says nothing about
  the role of a party, or about who sends requests.
- **Asker** and **answerer**: who sent a request, and who has to answer it. Both sides of a
  connection are both.
- **Owner**: the party whose object it is. A CPO owns its locations, an EMSP its tokens. OCPI's
  *Sender interface* is what an owner answers, its *Receiver interface* what the others answer.

MUST, SHOULD and MAY are used as in RFC 2119.

---

## 3. The connection

### 3.1 Who dials

Either side. The one that can be reached is the server, and both send requests afterwards:

- A small CPO behind a firewall dials its EMSPs.
- An EMSP dials the CSMS of a large operator.
- Everybody dials the roaming hub.

**One connection is enough.** If both sides are configured to dial, there are two connections, and
each carries a complete OCPI relation. A request is always answered over the connection it came
over. A side that has two connections to the same party SHOULD send all its requests over one of them,
so that they stay in order.

### 3.2 Versions and encodings

**The subprotocol is the default namespace of the messages**, and nothing more. It says which version of
OCPI is meant where an action names none:

| Subprotocol | `PutLocation` without a version is |
|---|---|
| `ocpi2.3.0` | that of OCPI 2.3.0 |
| `ocpi` | not decided; the action has to name its version, unless the receiver has it in one version only |

- **Every connection can carry every version.** `PutLocation.v2.3.0` is the one of OCPI 2.3.0, whatever the
  subprotocol is. The rules are in section 5.3. Two parties that use two versions side by side, for instance
  during a migration to a later one, need one connection and not two.
- The client offers what it speaks, the preferred one first; the server picks one of them. A server
  SHOULD also accept `ocpi`.
- A server MUST refuse a client that offers no subprotocol, or none the server speaks. If a server
  agrees on none, or on one that was not offered, the client MUST close the connection with `1002`.
- The editions of one version (2.3.0 and 2.3.0-ed2) share a name. What the other
  side has of an edition, `GetVersionDetails` says (section 6.2).

This replaces OCPI's version endpoint: nobody looks up versions and URLs before talking.

**The encoding is a property of each message**, not of the connection, and the frame shows it:

| Encoding | WebSocket | SSH |
|---|---|---|
| JSON | text frame (opcode `0x1`) | TEXT (`0x10`) |
| CBOR | binary frame (opcode `0x2`) | BINARY (`0x11`) |

- **Both can be mixed** on one connection, in both directions and in any order. Order, ids and the limit of
  open requests are the same for both together.
- **An answer has the encoding of its request**, also if it is an error.
- **Each side announces what it can read**, the preferred one first: over a WebSocket in the header
  `EVQI-Encodings: cbor, json` of the request and of the `101`, over SSH in `encodings` of HELLO and
  WELCOME. Without this, `json` alone is assumed. Unknown names are ignored.
- A side MUST NOT send in an encoding that the other side has not announced, and it MUST announce every
  encoding in which it sends requests itself. Otherwise the receiver closes with `1003`.
- Every implementation MUST be able to read and write JSON, and SHOULD be able to do so with CBOR. Where
  both sides can read CBOR, a sender SHOULD use it for everything with quantities or signatures.
- **An operator can fix the encoding** for a partner. The side then announces only this one. If the other
  side has not announced it, a client closes with `1002`, and a server refuses with `400` or REFUSED
  `unsupported-encoding`. Nobody falls back to JSON where CBOR is required.

So a platform can start with JSON and change over one action at a time. It is the same for OCPP
([OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), chapter 2).

### 3.3 Over a WebSocket

```
GET /DEGEF HTTP/1.1
Host: ocpi.emsp.example
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Protocol: ocpi2.3.0, ocpi
EVQI-Encodings: cbor, json
Authorization: Basic ...

HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Protocol: ocpi2.3.0
EVQI-Encodings: cbor, json
```

- **URL**: `wss://<host>[:<port>][/<prefix>]/<login>`. The last segment is the login of the client,
  as in OCPP-J. Where the request also carries a login in its `Authorization` header or its
  certificate, the two MUST agree.
- **TLS**: `wss://` with TLS 1.3. TLS 1.2 only where an existing partner cannot do better. `ws://`
  without TLS is for test benches and for a connection inside a protected tunnel.
- **Port**: 443, or whatever the parties agree on. The reference implementation of an EMSP listens
  on 2359, and its CSMS takes OCPI on the port the charging stations use as well, told apart by the
  subprotocol.
- **Refusals** before the upgrade use the status codes of HTTP:

  | Status | When |
  |---|---|
  | `400` | no subprotocol offered, or none the server speaks, or not the encoding it requires; the body names those it speaks |
  | `401` | no or wrong credentials |
  | `403` | the login is known but may not speak OCPI here |
  | `404` | no such path |
  | `409` | the login already has a live connection (section 3.8), with `Retry-After` |
  | `503` | the server is overloaded or going down, with `Retry-After` |

- **Extensions**: `permessage-deflate` SHOULD NOT be used on connections that carry tokens. The
  length of a compressed message tells something about its content.
- **Fragmentation** is allowed by WebSocket, and a receiver MUST be able to put a message together.
  The limit is on the whole message: 64 MiB by default, exceeded with `1009`.

### 3.4 Over SSH

The subsystem is `ocpi@open.charging.cloud`, on an ordinary `session` channel. The frames in the
channel are those of [OCPP over SSH](../SecureConnections/SSH-Transport.md), chapter 3, specified in
[Messages over an SSH subsystem](https://github.com/Vanaheimr/Hermod/blob/master/Hermod/SSH/Messaging/README.md);
only the name of the subsystem and the subprotocols differ:

```mermaid
sequenceDiagram
    participant C as CSMS (CPO DE-GEF), client
    participant E as EMSP (DE-GDF), server
    C->>E: SSH transport: key exchange, host key
    Note over C: verify the host key against its pin
    C->>E: SSH authentication: login "DEGEF", public key
    C->>E: CHANNEL_OPEN "session", "subsystem" ocpi@open.charging.cloud
    E-->>C: CHANNEL_SUCCESS
    C->>E: HELLO {"subprotocols":["ocpi2.3.0","ocpi"],"encodings":["cbor","json"],"maxMessageSize":67108864}
    E-->>C: WELCOME {"subprotocol":"ocpi2.3.0","encodings":["cbor","json"],"maxMessageSize":67108864}
    C->>E: BINARY [2,"1","PutLocation",{...}]
    E-->>C: BINARY [3,"1",{}]
    E->>C: TEXT [2,"1","StartSession",{...}]
    C-->>E: TEXT [3,"1",{"result":"ACCEPTED",...}]
```

- **URL**: `ssh://<login>@<host>[:<port>]`, port 22 unless given. A path is not used.
- **Frames**: `uint32` length, one byte kind, payload. HELLO `0x01`, WELCOME `0x02`, REFUSED `0x03`,
  TEXT `0x10`, BINARY `0x11`, PING `0x20`, PONG `0x21`, CLOSE `0x30`. A message is exactly one TEXT or
  BINARY frame.
- **HELLO** carries `subprotocols`, `encodings` (section 3.2) and `maxMessageSize`, and `previousConnection` where the client has
  a token (section 3.8). `networkingNodeId` and `networkingMode` of OCPP are not used.
- **REFUSED** carries a `code`:

  | Code | When |
  |---|---|
  | `hello-expected`, `invalid-hello` | the first frame was no HELLO, or not a valid one |
  | `unsupported-subprotocol` | none offered, or none the server speaks; the description names those it speaks |
  | `unsupported-encoding` | the server requires an encoding that the client has not announced |
  | `not-permitted` | the login may not speak OCPI here |
  | `connection-exists` | the login already has a live connection (section 3.8), with `retryAfter` |
  | `refused` | anything else |

- **Confinement**: the login of an OCPI party opens this subsystem and nothing else. No shell, no
  `exec`, no SFTP, no forwarding, and not the subsystem of OCPP.
- **Appendix A** has a HELLO and a WELCOME as bytes.

### 3.5 The two side by side

| | WebSocket | SSH |
|---|---|---|
| Address | `wss://ocpi.emsp.example/DEGEF` | `ssh://DEGEF@ocpi.emsp.example` |
| The login | last segment of the path | SSH login name |
| The client proves it | client certificate, key pin, password, TOTP | SSH key, SSH certificate, password, TOTP |
| The server proves itself | certificate chain, key pin | pinned host key, host certificate |
| Default namespace | `Sec-WebSocket-Protocol` | HELLO `subprotocols`, WELCOME `subprotocol` |
| Encodings a side can read | `EVQI-Encodings`, in both directions | `encodings` in HELLO and WELCOME |
| JSON, CBOR | text frame, binary frame | TEXT, BINARY |
| Accepted, refused | `101`, `4xx` | WELCOME, REFUSED |
| A message | one text or binary message | one TEXT or BINARY frame |
| Liveness | WebSocket ping and pong | PING and PONG |
| The end | close frame with a code | CLOSE with a code |
| Good for | servers on the Internet with a certificate, HTTP load balancers | parties without a CA, internal networks, test benches |

### 3.6 Liveness

- Each side sends a ping every 30 s and expects the pong. Anything received counts as a sign of life.
- After **three pings** without any sign of life the other side is taken for dead, and the connection
  is closed locally.
- These pings replace OCPI's *still alive check*, in which a hub asks a party for its versions. A hub
  sets a party to `OFFLINE` when its last connection has ended, and to `CONNECTED` when it is back
  (section 6.10).

### 3.7 Coming back

- The client reconnects by itself, with increasing pauses and a random part: 1 s, 2 s, 4 s and so on
  up to 5 minutes, each varied by up to half. A hub that restarts must not be met by all its parties
  in the same second.
- **Not tried again by itself**: a server whose certificate or host key is not believed, `401`,
  `403`, `400`, and a REFUSED other than `connection-exists`. They need a change of the configuration.
- **After a reconnect nothing is assumed.** OCPI does not queue pushes that failed. The owner of
  objects sends those that changed since the last answer it received, or the other side asks for them
  with `date_from` (section 5.5). Requests that were open when the connection broke count as
  unanswered (section 5.2).

### 3.8 A second connection of the same login

A login has **one connection per direction of dialling**, for all versions and both encodings. If it dials a second one, the
rules are those of [OCPP over SSH](../SecureConnections/SSH-Transport.md), section 6.3, and
[EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md), chapter 12:

- The server first checks with a ping whether the old connection is alive.
- If it is, the new one is refused: `409` with `Retry-After`, or REFUSED `connection-exists` with
  `retryAfter`.
- If it is not, the old one is closed with `4001` and the new one is let in.
- A client that proves by a token of its previous connection that it is the same instance takes over
  at once, and the old one is closed with `4000`. Over a WebSocket the token is in
  `EVQI-Connection-Token` and `EVQI-Previous-Connection`, over SSH in `connectionToken` and
  `previousConnection`. The headers are the same for OCPP and OCPI (D15).

A platform that runs several instances for availability gives each a login of its own, or lets them
share one connection.

### 3.9 The end

| Code | Meaning |
|---|---|
| `1000` | a normal end |
| `1001` | one side is going down, for instance for an update |
| `1002` | an error of the protocol, or no agreement on a subprotocol or an encoding |
| `1003` | a message in an encoding that the receiver has not announced |
| `1007` | a text frame that is not valid UTF-8 |
| `1009` | a message over the limit |
| `4000` | replaced by a newer connection of the same instance |
| `4001` | did not answer the pings |

A login that is switched off, or whose key or certificate is withdrawn, is disconnected at once and
not only refused the next time.

---

## 4. Who is who

### 4.1 The login is the party

- A connection belongs to a **login**, and the server's configuration says which party with which role
  that login is: `DEGEF` is the CPO `DE`/`GEF`. The client likewise knows from its configuration which
  party the server is, and has verified the server's certificate or host key.
- **No message carries a credential.** There is no counterpart of `Authorization: Token`.
- A message MAY name its sender (section 5.6), and the receiver MUST check that the login may speak
  for that party. A message of a login that is no party is refused with `SecurityError`.
- **Written form.** The login SHOULD be the country code followed by the party id, `DEGEF`. `DE-GEF`
  and `DE*GEF` mean the same party. Within a payload the two are always separate properties, as in
  OCPI.

### 4.2 How a party proves it

| Way | WebSocket | SSH | |
|---|---|---|---|
| Key | client certificate, or a [key pin](../SecureConnections/RawPublicKeys.md) | SSH public key, SSH user certificate | recommended: the secret never leaves its owner |
| Password with TOTP | [HTTP Authentication Extensions](../SecureConnections/HTTPAuthExtensions.md) | [SSH Authentication Extensions](../SSHAuthExtensions/README.md) | where a party has no keys yet |
| Password | HTTP Basic | password, only after the host key was verified | the least; at least 20 random characters |

The algorithms are those of the EVQI profile (section 10.2).

### 4.3 A login for several parties

A platform or a roaming hub speaks for more than one party over one connection. The login then has a
list of parties, each with its role, and:

- a message MUST name the party it is from as soon as the login has more than one,
- the receiver refuses a party that is not on the list with `SecurityError`,
- for a hub, the list is whoever the hub is trusted to speak for. This may be everybody on the hub;
  it is then the hub's word who the sender is.

### 4.4 Rights

The login decides what may be asked, not only who asks. A node asks before every message, in both
directions, whether the login may do this
([Connection Roles and Rights](../SecureConnections/ConnectionRolesAndRights.md)). Each action needs
one right, written `resource:operation`, in the last column of the tables of chapters 6 and 7:

- `read`: asks for something and changes nothing.
- `edit`: tells the other side of an object, new, changed or removed.
- `run`: makes something happen at a charging station or a terminal.

A refusal is an error `SecurityError`; the connection stays. In addition to rights, two rules always
hold:

- **Roles**: only a CPO sends locations, only a hub sends `PutClientInfo`, and so on. The tables say
  who asks.
- **Ownership**: a party changes only its own objects. The `country_code` and `party_id` of an object
  MUST be those of the sender. A hub passes on objects of others, with their owner unchanged.

### 4.5 What replaces the registration

OCPI's *Credentials* module does three things. Over a connection they fall apart:

| Over HTTP | Here |
|---|---|
| exchange of the tokens A, B and C | the login and its key, password or certificate, exchanged once by the operators of both sides |
| exchange of the versions URL, lookup of the endpoints | one URL for the client; versions by the subprotocol and the names of the actions; there are no endpoints |
| roles and business details of the parties | the messages `GetCredentials` and `PutCredentials` (section 6.2) |
| change of the token at least once a month | a new key or certificate beside the old one, then removal of the old one; both sides keep more than one per login for that time |
| `DELETE credentials` | the login is switched off, and the connection ends |

What two parties exchange beforehand is short: a URL, a login name, the public key or certificate
request of the client, and the pin or CA of the server. All but a password may be public.

---

## 5. The messages

### 5.1 Frames

| Frame | | |
|---|---|---|
| Request | `[2, id, action, payload]` | asks for something or tells something |
| Response | `[3, id, payload]` | the answer |
| Error | `[4, id, errorCode, description, details]` | why there is no answer |

```json
[2, "1041", "PatchEVSE", { "country_code": "DE", "party_id": "GEF",
                           "location_id": "LOC1", "evse_uid": "3256",
                           "patch": { "status":       "CHARGING",
                                      "last_updated": "2026-12-25T14:30:00Z" } }]
```

```json
[3, "1041", {}]
```

```json
[4, "1041", "NotFound", "There is no EVSE '3256' at the location 'LOC1'!", { "status_code": 2003 }]
```

- `id`: a text of 1 to 36 characters, chosen by the asker.
- `action`: a text, case-sensitive.
- `payload` and `details`: always an object, `{}` where there is nothing to say.
- Every request is answered, by a response or by an error, over the same connection.
- **What cannot be read.** A request whose id can be read is answered with `FormationViolation`.
  Anything else that cannot be read is logged and ignored, and so is an answer to no open request. An
  answer is never answered.

### 5.2 Ids, order and time

- **Ids** are unique among the open requests of one side of one connection. Both sides count for
  themselves; a request `"1"` of one side has nothing to do with a request `"1"` of the other.
- **Several at once.** Unlike OCPP 1.6 and 2.0.1, a side may send further requests before the first
  one is answered, up to 100 open ones unless agreed otherwise (D14). Answers come in any order. The
  receiver MUST keep reading while it works on an answer; otherwise two sides that ask each other
  wait forever.
- **Order.** A side that changes one object twice MUST wait for the answer to the first change before
  it sends the second. Changes of different objects need no order.
- **Older news.** A receiver ignores a change whose `last_updated` is before that of the object it
  has, and answers it as if it had been taken.
- **Time.** An asker waits 30 s for an answer. Then it does not know whether the request was carried
  out.
- **Sending again.** After a timeout or a lost connection a request may be sent again with a new id.
  `Get…`, `Put…`, `Patch…` and `Delete…` can be repeated without harm. For the others:
  - `PostCDR` and other `Post…`: a second object with the same id and the same content is answered
    like the first; one with another content is refused with `FormationViolation`.
  - Commands, charging profiles and booking requests: a second one with the same `id` or `request_id`
    from the same party is answered like the first and **not carried out again**. The receiver
    remembers the ids for at least 24 hours.
- **After a failed `Patch…`** the owner reads the object with `Get…`, or sends it whole with `Put…`,
  as OCPI says.

### 5.3 The names of the actions

The method of HTTP, then what it is about, in the singular for one object and in the plural for a
list:

| HTTP | Action | Example |
|---|---|---|
| `GET` of a list | `Get<Objects>` | `GetLocations` |
| `GET` of one object | `Get<Object>` | `GetLocation` |
| `PUT` | `Put<Object>` | `PutLocation` |
| `PATCH` | `Patch<Object>` | `PatchEVSE` |
| `DELETE` | `Delete<Object>` | `DeleteTariff` |
| `POST` of an object | `Post<Object>` | `PostCDR` |
| `POST` that does something | what it does | `StartSession`, `AuthorizeToken`, `ActivateTerminal` |

Most of these names are also those of the methods of the HTTP clients in WWCP_OCPI.

**Namespaces and versions.** An action can say where it belongs. All of this is in the text of the action;
the frame stays as it is:

```
[<namespace>.]<action>[.v<version>]
```

| Action in the frame | On `ocpi2.3.0` | On `ocpi` |
|---|---|---|
| `PutLocation` | OCPI 2.3.0 | the only version the receiver has, otherwise `AmbiguousAction` |
| `PutLocation.v2.3.0` | OCPI 2.3.0 | OCPI 2.3.0 |
| `ocpi.PutLocation.v2.3.0` | OCPI 2.3.0 | OCPI 2.3.0 |
| `ocpi.PutLocation` | the only version the receiver has, otherwise `AmbiguousAction` | the same |
| `nltnm.PutLocation.v2.3.0` | the variant of the vendor `nltnm` | the same |
| `nltnm.GetParkingBarriers` | the only version the receiver has, otherwise `AmbiguousAction` | the same |

- **How it is read.** `.v` and a number such as `2.3.0` at the end is the version. What is before the last
  dot of the rest is the namespace, which may contain dots itself. The name of an action has no dots.
  Upper and lower case matter.
- **Without a namespace** the action belongs to `ocpi`. The default version of the subprotocol counts only
  here: whoever writes a namespace leaves the default and SHOULD also write the version.
- **`ocpi` is reserved** for the actions of OCPI and of this paper, `ocpp` for those of OCPP, `15118` for
  those of ISO 15118, as in `15118.SessionSetup.v20`, and `wwcp` for those of WWCP
  ([OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), section 2.6). A namespace gives no right: an action of
  `ocpp`, `15118` or `wwcp` is answered with `NotImplemented` here (D5).
- **The version is that of the namespace.** A vendor counts its own. For its variant of an action of OCPI it
  SHOULD use the version of OCPI on which the variant is based, as in the table.
- **Nothing is guessed.** If a request names no version, no default applies and the receiver has several, it does
  nothing and answers `AmbiguousAction`, with the versions in `details.versions`:

  ```json
  [4, "77", "AmbiguousAction", "nltnm.GetParkingBarriers exists in more than one version",
            { "versions": [ "1.0", "1.1" ] }]
  ```

- **A missing version is not replaced by another one.** An action that the receiver does not have in the version
  asked for is answered with `NotImplemented`. If it has the action in others, they are in `details.versions`.
- What the receiver "has" does not depend on the rights of the login. But an update can add a version, and what
  was clear before is then ambiguous. A sender on `ocpi` therefore SHOULD always write the version.
- **The payload and the answer** are those of the version of the request. A later `CommandResult`
  (section 5.8) has the namespace and version of its command.
- **Rights and limits apply to the resolved name**, that is namespace, action and version, and never to the text in the
  frame. Otherwise `ocpi.PutLocation.v2.3.0` would get past a rule for `PutLocation`.
- **A hub resolves the name before it passes a message on**, and writes the version if the next connection has
  another default.
- A side SHOULD send the changes of one object in one version only.

### 5.4 What is in a payload

1. **Names are OCPI's**, in `snake_case`.
2. **What HTTP says in the URL, the query or a header is a property of the payload**:
   `country_code`, `party_id`, `location_id`, `date_from` and so on.
3. **An object that names its owner and its id is the payload itself.** The payload of `PutLocation`
   is the Location. The id cannot contradict a URL, because there is none.
4. **An object that does not is a property**, named after its type, next to the ids: `evse` in
   `PutEVSE`, `connector` in `PutConnector`.
5. **A partial change is in `patch`**, next to the ids. As in OCPI it MUST contain `last_updated`. It
   MUST NOT contain the ids or the owner.
6. **An answer that is one object is that object.** An answer that is a list is as in section 5.5. An
   answer that says only yes is `{}`.
7. **The envelope of OCPI is gone.** `data` is the payload, `status_code` is the kind of the frame,
   and `status_message` and `timestamp` have no counterpart.
8. **Unknown properties are ignored, never refused**, at every level. This is what lets vendors and
   later editions of OCPI add something without breaking anybody.
9. **Names kept for the message** at the top level of every payload, which no object may use:
   `from_country_code`, `from_party_id`, `to_country_code`, `to_party_id`, `correlation_id` and
   `interface`. A receiver takes them off before it stores the object.

### 5.5 Lists

Every `Get<Objects>` takes the same optional properties:

| Property | Type | |
|---|---|---|
| `date_from` | DateTime | only objects with `last_updated` at or after this |
| `date_to` | DateTime | only objects with `last_updated` before this |
| `offset` | integer | how many to skip, default 0 |
| `limit` | integer | how many to send at most |

The answer has the objects under their plural name, and how many there are in total:

```json
[2, "17", "GetLocations", { "date_from": "2026-12-24T00:00:00Z", "limit": 100 }]
```

```json
[3, "17", { "locations": [ { "country_code": "DE", "party_id": "GEF", "id": "LOC1" } ],
            "total_count": 1 }]
```

*(The Location is shortened here.)*

- `total_count` replaces the header `X-Total-Count`: all objects that match, not only those sent.
- **The answerer may send fewer than asked for.** The asker goes on with `offset` plus the number of
  objects received until it reaches `total_count`. This replaces the headers `Link` and `X-Limit`. An
  answer without objects before that point is an error.
- The oldest object comes first, so that new ones appear at the end and none is skipped.
- A list asks the answerer for **its own** objects; a hub answers with those of everybody it speaks
  for.
- A page SHOULD stay below 1 MiB, so that other messages are not held up behind it.

### 5.6 From whom, to whom

Between two parties with one login each, nothing needs to be said. Otherwise a request names both in
its payload, as the headers `OCPI-from-…` and `OCPI-to-…` do:

```json
[2, "88", "AuthorizeToken", { "token_uid":         "012345678",
                              "type":              "RFID",
                              "from_country_code": "DE", "from_party_id": "GEF",
                              "to_country_code":   "DE", "to_party_id":   "GDF",
                              "correlation_id":    "0b6d2f1c-8f0e-4c1b-9d55-2f6f1f0c7a11" }]
```

| Case | `from_…` | `to_…` |
|---|---|---|
| one party to one party | may be left out | may be left out |
| a platform with several parties | the party | the party |
| over a hub, to one party | the party | the party |
| over a hub, to everybody (*Broadcast Push*) | the party | the hub |
| over a hub, receiver unknown (*Open Routing*) | the party | left out |
| all objects of a hub (*GET All*) | the party | the hub |

- **Broadcast Push** is for `Put…`, `Patch…`, `Post…` and `Delete…` of locations, tariffs and tokens. It
  is not for `Get…`, and not for sessions and CDRs, which concern one party only. The hub answers the
  sender at once and passes the message on under its own name in `from_…`.
- **Open Routing** is not for lists. The hub adds `from_country_code` and `from_party_id` to the
  answer, because the asker does not know who answered.
- **A hub changes nothing else.** It passes on the payload with all properties, also those it does not
  know, and never touches `last_updated`. It gives the message a new `id` on the next connection.
- **`correlation_id`** stays the same over all hops, as `X-Correlation-ID` does. The first sender makes
  it up, and everybody logs it. The `id` of the frame is what `X-Request-ID` is over HTTP.
- **A hub may translate between encodings**: one party speaks JSON and the other CBOR. The rules of
  chapter 8 make this lossless.
- `GetVersionDetails`, `GetCredentials`, `PutCredentials`, `GetClientInfos` and `PutClientInfo` are
  between neighbours and are never passed on.

**Whose copy is meant.** `GET` of a single object exists on both interfaces of OCPI: at the owner, and
at the receiver as its stored copy. Here it is one action, and the owner named in the payload
decides. If the owner is a party of the answerer, the answer is the original; otherwise it is the
stored copy. Objects without an owner (Terminal, FinancialAdviceConfirmation) are answered by the
role of the answerer. Only a platform that is both PTP and CPO on one connection needs to be told
which one, with `"interface": "SENDER"` or `"RECEIVER"`.

### 5.7 Errors

| `errorCode` | Meaning | Over HTTP |
|---|---|---|
| `NotImplemented` | no such action here, or not in this version (section 5.3) | `404`, `405`, status `3003` |
| `AmbiguousAction` | the action exists here in several versions, and the request does not say which (section 5.3) | - |
| `FormationViolation` | the frame or the payload is not as it must be | `400`, status `2000`, `2001`, `2002` |
| `SecurityError` | the login may not do this, or may not speak for this party, or a signature is wrong (section 7.5) | `401`, `403` |
| `NotFound` | the object asked for or named is not known | `404`, status `2003`, `2004`, `4001` |
| `InternalError` | the answerer failed | `500`, status `3000`, `4000` |
| `Timeout` | from a hub: the party behind it did not answer in time | status `4002` |
| `Unreachable` | from a hub: the party behind it is not connected | status `4003` |

- **`details.status_code`** carries the status code of OCPI where there is one. This is how a
  `NotFound` tells an unknown location (`2003`) from an unknown token (`2004`), and it is where the
  private codes of OCPI (`2900` to `2999` and so on) go.
- `description` is for people, in English, and not to be evaluated. It MUST NOT contain secrets or
  internals such as a stack trace.
- An implementation uses the same codes locally for what it finds itself: `Unreachable`,
  `TransmissionFailed` and `Timeout`.
- **An error does not end the connection.** An unknown action is answered with `NotImplemented` and
  nothing more. A side that hears `NotImplemented` SHOULD NOT send this action again on this
  connection.
- "No" is not an error. A token that may not charge is a response with `"allowed": "BLOCKED"`, and a
  rejected command is a response with `"result": "REJECTED"`.

### 5.8 Answers that come later

A command goes to a charging station, and what the station says may take a minute. OCPI answers twice:
at once, whether the CPO passes the command on, and later, what became of it. The second answer went
to the `response_url`; here it is a request of its own, and an `id` ties the two together:

```mermaid
sequenceDiagram
    participant E as EMSP
    participant C as CPO
    participant S as Charging station
    E->>C: [2,"7","StartSession",{"id":"cmd-81","token":{...},"location_id":"LOC1",...}]
    C-->>E: [3,"7",{"result":"ACCEPTED","timeout":30}]
    C->>S: OCPP RequestStartTransaction
    S-->>C: Accepted
    C->>E: [2,"512","CommandResult",{"id":"cmd-81","result":{"result":"ACCEPTED"}}]
    E-->>C: [3,"512",{}]
```

- **`id`** is chosen by the asker, 1 to 36 characters, and is unique for this party **over all
  connections and time**; a UUID is recommended. It is a different thing from the id of the frame,
  which is over with the first answer.
- **`response_url` is not used.** A sender leaves it out, and a receiver MUST NOT call it if it is
  there. This removes the SSRF risk of section 1.1. A hub that passes a command on to a party that
  still speaks HTTP puts its own URL there.
- The result goes to the party that asked, over whatever connection there is when it is ready. If
  there is none, the CPO sends it after the next reconnect, unless `timeout` is over by then.
- **`timeout`** counts from the first answer. If no result has come by then, the asker treats the
  command as failed with an unknown outcome; a session may still appear through the Sessions module.
- **Exactly one result**, with one exception that OCPI makes: a reservation the CPO has to give up
  later gets a second `CommandResult` with `CANCELED_RESERVATION` and the same `id`.

The same holds for the charging profiles (section 6.9).

### 5.9 Extensions

- **More properties**: anywhere, as in OCPI. A vendor SHOULD use a prefix, so that a later version of
  OCPI does not use the same name for something else.
- **More values**: where OCPI has an *OpenEnum*, any value; an unknown one is kept and passed on.
- **More actions**: in a namespace of the vendor (section 5.3), which SHOULD be the prefix that OCPI
  advises for custom modules (`nltnm`), or a domain name. The action is then `nltnm.GetParkingBarriers`.
  Whoever does not know it answers `NotImplemented`.
- **Another variant of an action of OCPI**: the same way, `nltnm.PutLocation.v2.3.0`. The action of OCPI stays
  what it is, and both can be used side by side.
- Custom actions are announced in `GetVersionDetails`, and need a right like all others. A node that
  does not know which right an action needs refuses it.

---

## 6. The modules of OCPI 2.3.0

### 6.1 How to read the tables

- **Over HTTP**: the call the action replaces. `S` is the Sender interface, `R` the Receiver
  interface. `{o}` stands for `{country_code}/{party_id}` of the owner.
- **Asked by**: the roles that send the request, then those that answer it. A hub may stand in for
  either and is not repeated. "EMSP" includes NSP, NAP and OTHER where OCPI lets them have the
  module.
- **Payload**: `owner` stands for the two properties `country_code` and `party_id`. A `?` marks an
  optional property. The properties of section 5.6 may be added to any request.
- **Answer**: a name in capitals is an object of OCPI, which then is the payload. `list` is an answer
  as in section 5.5, with the name of its property.
- **Right**: what the login needs (section 4.4).
- **built** marks the actions that exist in the reference implementation.

| Module | OCPI 2.3.0 | Section |
|---|---|---|
| Versions, Credentials | core | 6.2 |
| Locations | core, extended for AFIR | 6.3 |
| Sessions | core | 6.4 |
| CDRs | core | 6.5 |
| Tariffs | core, extended for AFIR | 6.6 |
| Tokens | core | 6.7 |
| Commands | core | 6.8 |
| Charging Profiles | core | 6.9 |
| Hub Client Info | core | 6.10 |
| Payments | new for AFIR | 6.11 |
| Invoice Reconciliation | new in edition 2 | 6.12 |
| Web payment notifications | extension, Secure Dynamic QR-Codes | 7.2 |
| Bookings | extension of OCPI | 7.3 |
| Charging tickets | extension, Charging Tickets | 7.4 |
| Signed CDRs | extension of this paper | 7.5 |

### 6.2 Versions and Credentials

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetVersionDetails` | `GET` version details | anybody, anybody | `{}` | `{version, versions, modules}` | `credentials:read` |
| `GetCredentials` | `GET credentials` | anybody, anybody | `{}` | `{roles, hub_party_id?}` | `credentials:read` |
| `PutCredentials` | `POST`, `PUT credentials` | anybody, anybody | `{roles, hub_party_id?}` | `{roles, hub_party_id?}` of the other side | `credentials:edit` |
| - | `GET versions` | | replaced by the subprotocol (section 3.2) and by `versions` above | | |
| - | `DELETE credentials` | | replaced by switching off the login (section 4.5) | | |

**`GetVersionDetails`** says what the other side can do. There are no URLs; instead it names the
actions, so that nobody has to try them out:

```json
[3, "2", { "version":  "2.3.0",
           "versions": [ "2.3.0" ],
           "modules": [
             { "identifier": "locations",      "role": "RECEIVER",
               "actions": [ "GetLocation", "PutLocation", "PatchLocation", "PatchEVSE" ] },
             { "identifier": "tokens",         "role": "SENDER",
               "actions": [ "GetTokens", "AuthorizeToken" ] },
             { "identifier": "nltnm-barriers", "role": "RECEIVER",
               "actions": [ "nltnm.GetParkingBarriers" ] } ] }]
```

- `identifier` and `role` are those of OCPI's `Endpoint`. `actions` are the actions this side answers
  **for this login**: what the rights of the login do not allow is not listed.
- `version` is the one that was asked for, and `modules` is about this one. `versions` are all versions of
  OCPI that this side has; where there are several, `GetVersionDetails.v<version>` asks for a certain one.
- On a connection with the subprotocol `ocpi` a request without a version is answered with `AmbiguousAction` if
  there are several. This also names them.
- A side SHOULD ask once after each connect. It is not a condition: a request may be sent without
  having asked.

**`GetCredentials` and `PutCredentials`** carry the object `Credentials` without `token` and `url`,
which do not exist here. What remains are the `roles` (role, party and business details) and the
`hub_party_id`:

```json
[2, "3", "PutCredentials", { "roles": [ { "role": "CPO", "country_code": "DE", "party_id": "GEF",
                                          "business_details": { "name": "GraphDefined CPO" } } ] }]
```

- They describe a party; they do not create it. A role or party that the login does not have by its
  configuration (section 4.1) is refused with `SecurityError`.
- They are needed when names, logos or the list of parties of a platform change, and by a hub that
  tells who can be reached through it.

### 6.3 Locations

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetLocations` **built** | `S GET locations` | EMSP, CPO | section 5.5 | list `locations` | `locations:read` |
| `GetLocation` **built** | `S GET {location_id}`, `R GET {o}/{location_id}` | EMSP or CPO, the other | `owner, location_id` | Location | `locations:read` |
| `GetEVSE` **built** | the same with `/{evse_uid}` | EMSP or CPO, the other | `owner, location_id, evse_uid` | EVSE | `locations:read` |
| `GetConnector` **built** | the same with `/{connector_id}` | EMSP or CPO, the other | `owner, location_id, evse_uid, connector_id` | Connector | `locations:read` |
| `PutLocation` **built** | `R PUT {o}/{location_id}` | CPO, EMSP | Location | `{}` | `locations:edit` |
| `PutEVSE` **built** | `R PUT …/{evse_uid}` | CPO, EMSP | `owner, location_id, evse` | `{}` | `locations:edit` |
| `PutConnector` **built** | `R PUT …/{connector_id}` | CPO, EMSP | `owner, location_id, evse_uid, connector` | `{}` | `locations:edit` |
| `PatchLocation` **built** | `R PATCH {o}/{location_id}` | CPO, EMSP | `owner, location_id, patch` | `{}` | `locations:edit` |
| `PatchEVSE` **built** | `R PATCH …/{evse_uid}` | CPO, EMSP | `owner, location_id, evse_uid, patch` | `{}` | `locations:edit` |
| `PatchConnector` **built** | `R PATCH …/{connector_id}` | CPO, EMSP | `owner, location_id, evse_uid, connector_id, patch` | `{}` | `locations:edit` |

- **A status change is a `PatchEVSE`** with `status` and `last_updated`, about 150 bytes of JSON. It is
  by far the most frequent message of OCPI.
- **Nothing is deleted.** An EVSE that is gone gets the status `REMOVED`; a location is gone when all
  its EVSEs are.
- **What was added for AFIR** needs no actions of its own, as it is part of the Location: `parking_places`
  and `parking` with the dimensions of a parking place, `accepted_service_providers` of an EVSE,
  `help_phone`, and the capabilities of a connector (section 7.1). Several of these are numbers with
  units (section 8.4).

### 6.4 Sessions

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetSessions` **built** | `S GET sessions` | EMSP, CPO | section 5.5, `date_from` is required | list `sessions` | `sessions:read` |
| `GetSession` **built** | `R GET {o}/{session_id}` | CPO, EMSP | `owner, session_id` | Session | `sessions:read` |
| `PutSession` **built** | `R PUT {o}/{session_id}` | CPO, EMSP | Session | `{}` | `sessions:edit` |
| `PatchSession` **built** | `R PATCH {o}/{session_id}` | CPO, EMSP | `owner, session_id, patch` | `{}` | `sessions:edit` |
| `SetChargingPreferences` **built** | `S PUT {session_id}/charging_preferences` | EMSP, CPO | `owner, session_id, charging_preferences` | `{result}` | `sessions:run` |

- `charging_periods` in a `patch` are added to those that are there, as in OCPI; everything else in
  a `patch` replaces.
- `result` is OCPI's `ChargingPreferencesResponse`: `ACCEPTED`, `DEPARTURE_REQUIRED`,
  `ENERGY_NEED_REQUIRED`, `NOT_POSSIBLE` or `PROFILE_TYPE_NOT_SUPPORTED`.

### 6.5 CDRs

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetCDRs` **built** | `S GET cdrs` | EMSP, CPO | section 5.5 | list `cdrs` | `cdrs:read` |
| `GetCDR` **built** | `R GET <URL of the CDR>` | CPO, EMSP | `owner, cdr_id` | CDR | `cdrs:read` |
| `PostCDR` **built** | `R POST cdrs` | CPO, EMSP | CDR | `{}` | `cdrs:edit` |

- **No URL.** Over HTTP the EMSP answers with a URL of its choice, by which the CPO can read the CDR
  again. Here `country_code`, `party_id` and `id` name it, which together are unique in OCPI.
- **A CDR is final.** It is not changed and not deleted, but credited by another CDR with `credit` and
  `credit_reference_id`.
- **`PostCDR` is safe to repeat** (section 5.2). A CPO that did not hear the answer sends the CDR
  again and need not fear that it is billed twice.
- `signed_data` with the signed meter values of the station is passed on unchanged, character by
  character (section 8.6).
- A CPO can sign the whole CDR (section 7.5).

### 6.6 Tariffs

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetTariffs` **built** | `S GET tariffs` | EMSP or PTP, CPO | section 5.5 | list `tariffs` | `tariffs:read` |
| `GetTariff` **built** | `R GET {o}/{tariff_id}` | CPO, EMSP or PTP | `owner, tariff_id` | Tariff | `tariffs:read` |
| `PutTariff` **built** | `R PUT {o}/{tariff_id}` | CPO, EMSP or PTP | Tariff | `{}` | `tariffs:edit` |
| `DeleteTariff` **built** | `R DELETE {o}/{tariff_id}` | CPO, EMSP or PTP | `owner, tariff_id` | `{}` | `tariffs:edit` |

- OCPI 2.3.0 has no partial change of a tariff.
- New for AFIR are `tax_included` and `preauthorize_amount`, the amount a payment terminal reserves
  before charging starts.

### 6.7 Tokens

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetTokens` **built** | `S GET tokens` | CPO, EMSP | section 5.5 | list `tokens` | `tokens:read` |
| `AuthorizeToken` **built** | `S POST {token_uid}/authorize` | CPO, EMSP | `token_uid, type?, location?` | AuthorizationInfo | `tokens:read` |
| `GetToken` **built** | `R GET {o}/{token_uid}` | EMSP, CPO | `owner, token_uid, type?` | Token | `tokens:read` |
| `PutToken` **built** | `R PUT {o}/{token_uid}` | EMSP, CPO | Token | `{}` | `tokens:edit` |
| `PatchToken` **built** | `R PATCH {o}/{token_uid}` | EMSP, CPO | `owner, token_uid, type?, patch` | `{}` | `tokens:edit` |

- `type` is `RFID` unless given, as in OCPI. `location` is OCPI's `LocationReferences`.
- An unknown token is the error `NotFound` with `status_code` `2004`; a known one that may not charge is
  an answer. Too little information is `FormationViolation` with `2002`.
- **This is where the connection pays off most.** A driver stands in front of the station while the CPO
  asks, and no TCP, TLS or HTTP has to be set up first.

### 6.8 Commands

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `StartSession` **built** | `R POST START_SESSION` | EMSP or PTP, CPO | `id`, StartSession, `transaction_limit?` (section 7.2) | CommandResponse | `commands:run` |
| `StopSession` **built** | `R POST STOP_SESSION` | EMSP or PTP, CPO | `id`, StopSession | CommandResponse | `commands:run` |
| `ReserveNow` **built** | `R POST RESERVE_NOW` | EMSP, CPO | `id`, ReserveNow | CommandResponse | `commands:run` |
| `CancelReservation` **built** | `R POST CANCEL_RESERVATION` | EMSP, CPO | `id`, CancelReservation | CommandResponse | `commands:run` |
| `UnlockConnector` **built** | `R POST UNLOCK_CONNECTOR` | EMSP, CPO | `id`, UnlockConnector | CommandResponse | `commands:run` |
| `CommandResult` **built** | `S POST <response_url>` | CPO, EMSP or PTP | `id, result` | `{}` | `commands:edit` |

- The payload is the command as OCPI defines it, with `id` in place of `response_url` (section 5.8).
  `result` in `CommandResult` is OCPI's object of the same name:

```json
[2, "7", "StartSession", {
    "id":                      "5c1e2b3e-6a35-4d5e-9d8a-0f8f3f9b7b10",
    "location_id":             "LOC1",
    "evse_uid":                "3256",
    "connector_id":            "1",
    "authorization_reference": "A-90417",
    "token": { "country_code": "DE", "party_id": "GDF", "uid": "4a1f", "type": "APP_USER",
               "contract_id": "DE-GDF-C12345678-X", "issuer": "GraphDefined EMSP",
               "valid": true, "whitelist": "NEVER", "last_updated": "2026-12-25T14:29:51Z" } }]
```

```json
[2, "512", "CommandResult", { "id":     "5c1e2b3e-6a35-4d5e-9d8a-0f8f3f9b7b10",
                              "result": { "result":  "EVSE_OCCUPIED",
                                          "message": [ { "language": "en",
                                                         "text": "Another car is plugged in." } ] } }]
```

- **Who may stop what.** A CPO MUST check that a session belongs to the asker before it stops it or
  unlocks its connector; otherwise the answer is `UNKNOWN_SESSION` or `REJECTED`.

### 6.9 Charging Profiles

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `SetChargingProfile` | `R PUT {session_id}` | EMSP or SCSP, CPO | `id, session_id, charging_profile` | ChargingProfileResponse | `chargingprofiles:run` |
| `GetActiveChargingProfile` | `R GET {session_id}` | EMSP or SCSP, CPO | `id, session_id, duration` | ChargingProfileResponse | `chargingprofiles:read` |
| `ClearChargingProfile` | `R DELETE {session_id}` | EMSP or SCSP, CPO | `id, session_id` | ChargingProfileResponse | `chargingprofiles:run` |
| `ChargingProfileResult` | `S POST <response_url>` | CPO, EMSP or SCSP | `id, result` | `{}` | `chargingprofiles:edit` |
| `ActiveChargingProfileResult` | `S POST <response_url>` | CPO, EMSP or SCSP | `id, result, profile?` | `{}` | `chargingprofiles:edit` |
| `ClearProfileResult` | `S POST <response_url>` | CPO, EMSP or SCSP | `id, result` | `{}` | `chargingprofiles:edit` |
| `PutActiveChargingProfile` | `S PUT {session_id}` | CPO, EMSP or SCSP | `session_id, active_charging_profile` | `{}` | `chargingprofiles:edit` |

- Like commands, these are answered twice (section 5.8). Over HTTP the body sent to the `response_url`
  is one of three objects, and the receiver has to guess which; here the name of the action says it.
  Its payload is the object of OCPI with the `id` added.
- Because the three results are those objects themselves, `result` is a text here (`ACCEPTED`,
  `REJECTED`, `UNKNOWN`), while in `CommandResult` it is an object. The latter is built that way.
- `PutActiveChargingProfile` is sent whenever the profile changes for another reason, for instance
  because of a limit of the grid operator, but only for a session for which the asker has set a profile.

### 6.10 Hub Client Info

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetClientInfos` **built** | `S GET hubclientinfo` | anybody, hub | section 5.5 | list `client_infos` | `hubclientinfo:read` |
| `GetClientInfo` | `R GET {o}` | hub, anybody | `owner` | ClientInfo | `hubclientinfo:read` |
| `PutClientInfo` **built** | `R PUT {o}` | hub, anybody | ClientInfo | `{}` | `hubclientinfo:edit` |

- **A hub knows at once** who is there, because it holds the connections. It sends `PutClientInfo` to
  everybody else when a party connects (`CONNECTED`) or its last connection has ended (`OFFLINE`).
  It SHOULD wait 30 s before it reports `OFFLINE`, so that a short interruption is no news.
- `PLANNED` and `SUSPENDED` are set by the operator of the hub.

### 6.11 Payments

This module connects a CPO with a **payment terminal provider** (PTP), whose terminals let a driver
pay by card without a contract, as AFIR requires.

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetTerminals` | `S GET terminals` | CPO, PTP | section 5.5 | list `terminals` | `payments:read` |
| `GetTerminal` | `S GET`, `R GET terminals/{terminal_id}` | CPO or PTP, the other | `terminal_id` | Terminal | `payments:read` |
| `ActivateTerminal` | `S POST terminals/activate` | CPO, PTP | Terminal, its `terminal_id` optional | `{}` | `payments:run` |
| `DeactivateTerminal` | `S POST terminals/{terminal_id}/deactivate` | CPO, PTP | `terminal_id` | `{}` | `payments:run` |
| `PutTerminal` | `S PUT terminals/{terminal_id}` | CPO, PTP | Terminal | `{}` | `payments:edit` |
| `PatchTerminal` | `S PATCH terminals/{terminal_id}` | CPO, PTP | `terminal_id, patch` | `{}` | `payments:edit` |
| `PostTerminal` | `R POST terminals` | PTP, CPO | Terminal | `{}` | `payments:edit` |
| `GetFinancialAdviceConfirmations` | `S GET financial-advice-confirmations` | CPO, PTP | section 5.5 | list `financial_advice_confirmations` | `payments:read` |
| `GetFinancialAdviceConfirmation` | `S GET`, `R GET financial-advice-confirmations/{id}` | CPO or PTP, the other | `financial_advice_confirmation_id` | FinancialAdviceConfirmation | `payments:read` |
| `PostFinancialAdviceConfirmation` | `R POST financial-advice-confirmations` | PTP, CPO | FinancialAdviceConfirmation | `{}` | `payments:edit` |

A payment at the terminal then takes these messages:

```mermaid
sequenceDiagram
    participant T as PTP (terminal)
    participant C as CPO
    C->>T: PutTariff {"preauthorize_amount":80.00,...}
    Note over T: the driver chooses an EVSE and presents a card,<br/>80.00 EUR are reserved
    T->>C: StartSession {"id":"...","authorization_reference":"PAY-1",...}
    C-->>T: {"result":"ACCEPTED","timeout":30}
    C->>T: CommandResult {"id":"...","result":{"result":"ACCEPTED"}}
    C->>T: PutSession, PatchSession {...}
    C->>T: PostCDR {"authorization_reference":"PAY-1","total_cost":{...},...}
    Note over T: the real amount is captured
    T->>C: PostFinancialAdviceConfirmation {"authorization_reference":"PAY-1","capture_status_code":"SUCCESS",...}
```

- `authorization_reference` ties the payment, the session, the CDR and the confirmation together.
- `PatchTerminal` is how a CPO assigns locations and EVSEs to a terminal. After an `ActivateTerminal` the
  PTP chooses the `terminal_id` and creates the terminal at the CPO with `PostTerminal`.
- **The role PTP** is described in the terminology of OCPI 2.3.0, but is missing in its enumeration
  `Role`. This paper uses the value `PTP`, as the reference implementation does.

### 6.12 Invoice Reconciliation

New in edition 2: which CDRs an invoice is made of. The owner of a record is whoever writes the invoice:
the CPO in *direct billing*, the EMSP in *reverse billing*.

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetInvoiceReconciliationRecords` | `S GET invoicereconciliation` | the other, owner | section 5.5 | list `invoice_reconciliation_records` | `invoicereconciliation:read` |
| `GetInvoiceReconciliationRecord` | `R GET` | owner, the other | `owner, invoice_reconciliation_record_id` | InvoiceReconciliationRecord | `invoicereconciliation:read` |
| `PostInvoiceReconciliationRecord` | `R POST` | owner, the other | InvoiceReconciliationRecord | `{}` | `invoicereconciliation:edit` |
| `PutInvoiceReconciliationRecord` | `R PUT` | owner, the other | InvoiceReconciliationRecord | `{}` | `invoicereconciliation:edit` |
| `DeleteInvoiceReconciliationRecord` | `R DELETE` | owner, the other | `owner, invoice_reconciliation_record_id` | `{}` | `invoicereconciliation:edit` |

- A record of a large invoice can name tens of thousands of CDRs. It is still one message, far below
  the limit of 64 MiB.
- OCPI allows 39 characters for the id of a CDR, so that a credit CDR can append something, but 36 for
  the ids in `cdrs`. A receiver SHOULD take 39 here as well.

---

## 7. Extensions

### 7.1 What AFIR needs, and where it is

The regulation (EU) 2023/1804 asks for payment without a contract, clear prices and open data. In OCPI
2.3.0 this is spread over several modules. No new action is needed beyond those of section 6.11:

| What | In OCPI 2.3.0 | Message |
|---|---|---|
| Paying by card at a terminal | Payments, `preauthorize_amount` of a Tariff | section 6.11, `PutTariff` |
| Paying by a QR code | not in OCPI | section 7.2 |
| Prices with and without taxes | `tax_included`, `PriceLimit`, `Price` with `taxes` | `PutTariff`, `PutSession`, `PostCDR` |
| Accepted EMSPs at an EVSE | `accepted_service_providers` | `PutLocation`, `PutEVSE` |
| Help for the driver | `help_phone` | `PutLocation` |
| Parking places, also for trucks and for people with disabilities | `parking_places`, `parking` | `PutLocation` |
| Static and dynamic data for the national access point (NAP) | a NAP is a receiver of locations and tariffs | `PutLocation`, `PatchEVSE`, `PutTariff` |

For a NAP the connection is a gain in particular: the regulation wants dynamic data to be current, and
a status change arrives as one small message instead of an HTTP request.

### 7.2 Web payments: Secure Dynamic QR-Codes

A driver scans a [Secure Dynamic QR-Code](../SecureDynamicQRCodes/README.md) at the station and pays in
the browser. While that happens nobody else should start at this EVSE. The QR code backend, in the
role of an EMSP, tells the CPO:

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `NotifyWebPaymentStarted` | `R POST NOTIFY_WEB_PAYMENT_STARTED` | EMSP or PTP, CPO | `id, location_id, evse_uid, evse_id?, connector_id?, timeout, customData?` | CommandResponse, `customData?` | `commands:run` |
| `NotifyWebPaymentFailed` | `R POST NOTIFY_WEB_PAYMENT_FAILED` | EMSP or PTP, CPO | `id, location_id, evse_uid, evse_id?, connector_id?, error_message?, customData?` | CommandResponse, `customData?` | `commands:run` |

```json
[2, "21", "NotifyWebPaymentStarted", { "id": "web-4711", "location_id": "LOC1", "evse_uid": "3256",
                                       "evse_id": "DE*GEF*E12345678*1", "timeout": 180 }]
```

```json
[2, "22", "NotifyWebPaymentFailed",  { "id": "web-4712", "location_id": "LOC1", "evse_uid": "3256",
                                       "error_message": [ { "language": "en",
                                                            "text": "The card was declined." } ] }]
```

- **Which EVSE**: `location_id` and `evse_uid`, as in the other commands of OCPI. The backend knows the
  `evse_id` from the QR code and finds the two in the locations of the CPO (`GetLocations`, `PutLocation`);
  it needs the `location_id` for `StartSession` anyway. The `evse_id` MAY be sent as well, for logs; the
  receiver does not look the EVSE up by it. An unknown location or EVSE is `NotFound` with `2003`.
- **`connector_id`** is required where the EVSE has the capability `START_SESSION_CONNECTOR_REQUIRED`.
- **`timeout`** in seconds, at most 300. Until then the CPO lets nobody else start or reserve there.
  The message may be repeated to extend the time; `0` takes it back without a word to the driver.
- **`id`** is required and brings a `CommandResult`, as for every command (section 5.8), with
  `customData` of the station in `result`.
- **`customData`** goes unchanged to the station in the OCPP message of the same name, and back.
- **Then the session starts** with `StartSession`. The reference of the payment service provider
  (`pspRef`) is the `uid` of a token of the type `AD_HOC_USER` and the `authorization_reference`; the CPO
  starts the station with an idToken of the type `DirectPayment`. At the end `PostCDR` gives the backend
  the real amount to capture.

**Limits of the driver.** On the web page a driver can limit energy, time and cost. OCPI's StartSession has
no property for this. Here it gets an optional `transaction_limit`, after the `transactionLimit` of
OCPP 2.1:

```json
[2, "23", "StartSession", {
    "id":                      "web-4713",
    "location_id":             "LOC1",
    "evse_uid":                "3256",
    "authorization_reference": "psp-90417",
    "transaction_limit": { "max_energy": 20, "max_time": 3600, "max_cost": 15.00 },
    "token": { "country_code": "DE", "party_id": "GDF", "uid": "psp-90417", "type": "AD_HOC_USER",
               "contract_id": "DE-GDF-CADHOC001-X", "issuer": "GraphDefined QR", "valid": true,
               "whitelist": "NEVER", "last_updated": "2026-12-25T14:29:51Z" } }]
```

| Property | Meaning | Unit |
|---|---|---|
| `max_energy` | energy delivered to the vehicle | kWh; OCPP has Wh |
| `max_time` | time since the start of the session | s |
| `max_cost` | total cost **including** taxes, in the currency of the tariff | amount of money |
| `max_soc` | state of charge of the vehicle | % |

- All four are optional. The first limit that is reached ends the session. The CPO passes them on to the
  station, or stops the session itself where the station cannot do it. If it can do neither, it answers
  `REJECTED`.
- **The backend keeps counting.** A CPO that does not know `transaction_limit` ignores it (section 5.4) and
  does not say so. The backend therefore follows the session and sends `StopSession` at the limit.
- The property is not part of OCPI and should be proposed there. It means the same over HTTP.

### 7.3 Bookings

The Bookings extension of OCPI 2.3.0 lets a driver book a charging place for a time slot, which trucks
need most. It is published as a draft of its own ([\[OCPIBookings\]](#references)) and not part of
edition 2; its messages may still change with it.

| Action | Over HTTP | Asked by | Payload | Answer | Right |
|---|---|---|---|---|---|
| `GetBookingLocations` | `S GET` list of booking locations | EMSP, CPO | section 5.5, `timeslot_from?, timeslot_to?` | list `booking_locations` | `bookings:read` |
| `GetBookingLocation` | `S GET`, `R GET` of one | EMSP or CPO, the other | `owner, booking_location_id` | BookingLocation | `bookings:read` |
| `GetCalendar` | `S GET`, `R GET` of a calendar | EMSP or CPO, the other | `owner, booking_location_id, calendar_id` | Calendar | `bookings:read` |
| `PutBookingLocation` | `R PUT` | CPO, EMSP | BookingLocation | `{}` | `bookings:edit` |
| `PatchBookingLocation` | `R PATCH` | CPO, EMSP | `owner, booking_location_id, patch` | `{}` | `bookings:edit` |
| `PutCalendar` | `R PUT` | CPO, EMSP | `owner, booking_location_id, calendar` | `{}` | `bookings:edit` |
| `PatchCalendar` | `R PATCH` | CPO, EMSP | `owner, booking_location_id, calendar_id, patch` | `{}` | `bookings:edit` |
| `GetBookings` | `S GET` list of bookings | EMSP, CPO | section 5.5 | list `bookings` | `bookings:read` |
| `RequestBooking` | `S POST` | EMSP, CPO | BookingRequest | Booking | `bookings:run` |
| `GetBooking` | `R GET` of one | CPO, EMSP | `owner, booking_id` | Booking | `bookings:read` |
| `PutBooking` | `R PUT` | CPO, EMSP | Booking | `{}` | `bookings:edit` |
| `PatchBooking` | `R PATCH` | CPO, EMSP | `owner, booking_id, patch` | `{}` | `bookings:edit` |

- `RequestBooking` makes, changes and cancels a booking, told apart by `request_id` and `canceled`. Its
  answer may be `PENDING`; the decision then comes as `PutBooking`. No `id` or `response_url` is needed,
  as the booking has an id.
- A repeated request with the same `request_id` **and the same content** is not a second booking
  (section 5.2). One with other content is a change.
- In a `BookingRequest`, `country_code` and `party_id` are those of the EMSP, and in a `Booking` those of
  the CPO.

### 7.4 Charging tickets

With [Charging Tickets](../ChargingTickets/README.md) a driver holds a signed right to charge. The EMSP
passes it on when it starts or stops a session, together with the signed request of the driver:

| In | Property | JSON | CBOR |
|---|---|---|---|
| `StartSession`, `StopSession` | `charging_ticket` | COSE_Sign, Base64 | COSE_Sign, byte string |
| `StartSession` | `start_request` | COSE_Sign, Base64 | COSE_Sign, byte string |
| `StopSession` | `stop_request` | COSE_Sign, Base64 | COSE_Sign, byte string |

That paper leaves open how OCPI could carry the status list of the tickets, the double uses and the
roots of the CPOs, which go over an HTTP API of the EMSP today. With messages this would be simple. The
following is a **suggestion to that paper**, not part of this one:

| Action | Asked by | Payload | In place of |
|---|---|---|---|
| `PutTicketStatusList` | EMSP, CPO | `emsp, status` | the CPO asking the EMSP's API again and again |
| `PostTicketDoubleUse` | CPO, EMSP | the two uses | `POST /api/v1/tickets/doubleUses` |
| `PutTicketRoots` | CPO, EMSP | `cpo, roots` | entering them by hand |

### 7.5 Signed CDRs

A hub can read and change what it passes on (section 10.1). For most messages this is only a matter of
trust; a CDR is a bill. A CPO MAY therefore sign its CDRs, so that the EMSP sees whether they are still
as the CPO wrote them. **Signing is voluntary.** A contract, or a certification, can require it.

This is not the signature of the charging station. `signed_data` proves what the meter measured; the
signature here proves what the CPO charged for it. A CDR can have both.

**Where it is.** The CDR gets an optional list `signatures`. Its formats are those of the signed data objects
of [Signed OCPP Messages](../SignedMessages/README.md), sections 4.2 and 4.4. There are two, for CBOR and for
canonical JSON:

| | COSE, **recommended** | JWS |
|---|---|---|
| Signed is | the deterministic CBOR of chapter 8 | the canonical JSON of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS) |
| Form | `COSE_Sign1` ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), tag 18), without its payload | element of a General JWS ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), section 7.2.1), without its payload |
| Element in CBOR | the `COSE_Sign1` itself | map with `protected` as text and `signature` as byte string |
| Element in JSON | `{ "cose": "…" }`, its bytes in Base64url without padding | `{ "protected": "…", "signature": "…" }` |
| `alg` | `ES256`, `ES384`, `ES512` | the same |
| `kid` | COSE Key Thumbprint ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679), SHA-256) | JWK Thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), SHA-256) |
| Also protected | `typ` = `"ocpi-cdr"` and `iat`, the time of signing in whole seconds | the same |

**Which one.** A signer SHOULD use COSE, also where the CDR itself is sent as JSON:

- It protects the units. In JSON the unit of a number is only in the text of OCPI, and a signature over
  JSON does not cover it.
- A point in time and a number have only one form in it, whatever a JSON library made of their text.

JWS is for parties that have JSON and nothing else. A signer may also write both. **Whoever verifies MUST be
able to verify both**, as the signer chooses.

**What is signed** is the CDR without `signatures`. For everybody to get the same bytes, these rules are added:

| | COSE | JWS |
|---|---|---|
| A number | in its shortest form: `12.340` as `4([-2, 1234])`, `5.0` as `5` | JCS does the same: `12.34`, `5`. More than 15 significant digits MUST NOT be used |
| A point in time | in whole milliseconds at most | the text as received |
| A quantity | with the unit and prefix of section 8.4 | without a unit |
| `null`, an empty list, an empty object | left out | as received |
| A property that neither OCPI nor this paper knows, and the `volume` of an unknown type | by its JSON type alone: a text as text, a number without a unit | as received |

- Many JSON libraries drop zeros at the end of a number, and this must not break a signature. Only here do
  the digits of section 8.3 not count.
- **"As received" needs care with JWS.** A CDR that is signed with JWS is sent in the form a translation
  from CBOR would give it: points in time as `2026-12-25T14:31:00Z`, with three decimal places only where the
  milliseconds are not zero, and no `null`, no empty list and no empty object. Then the signature also
  survives a hub that translates to CBOR and back. The receiver verifies before its JSON library turns
  texts into dates.

**One signature per role.** Each role signs with a key of its own, and each signature stands for itself: it
covers the CDR, not the other signatures. One can be added without breaking those that are there.

| Role | What it says with its signature |
|---|---|
| CPO | this is what I charge |
| HUB | this is what I received and passed on |
| EMSP | this is what I accepted; for its own records or a later dispute |

The receiver knows from its configuration which key belongs to which role of which party. A signature does not
name its role, and a receiver MUST NOT believe a role that a message claims. This is the same as for the
[signer roles of OCPP](../RBAC/OCPPRoleBasedAccess.md). Only the signature of the CPO replaces the trust in a hub.

**Who does what:**

- **A hub passes the CDR on as it is**, with `signatures` and with properties it does not know (section 5.6).
  It may add its own signature to the list.
- **Whoever verifies** refuses a CDR with a wrong signature with `SecurityError`, also if another
  signature is right. The CPO MUST NOT just send it again; somebody has to look.
- **A missing signature is not an error in itself.** But a hub that changes a CDR can also remove its
  signature. If a CPO has announced that it signs, the EMSP notes this for the CPO and refuses its unsigned
  CDRs in the same way. Without this, the signature protects against mistakes only, not against a hub.
- **The key comes from the party itself, not from the hub**: its thumbprint is exchanged together with the
  contract. A signature with an unknown key counts as none.
- **Old keys are kept**, marked as no longer valid for new CDRs, as long as CDRs signed with them are.
- An EMSP that does not know `signatures` ignores the property.

This also works over HTTP. A translation between two versions of OCPI changes the CDR and ends the
signature. Appendix A.6 and A.7 have an example of each form.

---

## 8. The CBOR form

A message in a binary frame is one CBOR array and nothing else (section 3.2). The
rules are those of [OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md), chapter 3, applied to OCPI.

### 8.1 Frame and payload

1. The frame is the same array: `[2, tstr, tstr, map]`, `[3, tstr, map]`, `[4, tstr, tstr, tstr, map]`.
2. The keys are the property names of OCPI as texts.
3. A property without a value is left out, never `null`. The same holds for an empty list, except
   where it says something of its own, as in a `patch` that empties a list and in an answer to a list
   request.
4. The encoding is deterministic ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949), section 4.2.1):
   shortest form, definite lengths, sorted keys.
5. There are no binary floating-point numbers. A number with decimal places is a decimal fraction
   (tag 4), all others are integers.
6. Exactly one CBOR item per frame, nothing after it.

### 8.2 Which value becomes what

| OCPI | JSON | CBOR |
|---|---|---|
| `string`, `CiString`, `URL`, enumerations | string | `tstr` |
| `boolean` | `true`, `false` | `true`, `false` |
| `DateTime` | string, always UTC | tag 1 with an integer, or with a decimal fraction where there are fractions of a second |
| a time of day or a date in local time (`start_time`, `start_date`, `period_begin` of regular hours) | string `HH:MM`, `YYYY-MM-DD` | `tstr`; it is not a point in time |
| a quantity or a duration | number, the unit in the text of OCPI | tag 44252 with its unit (section 8.4) |
| an amount of money | number | integer or decimal fraction (section 8.5) |
| a count, a number or a code (`total_count`, `offset`, `limit` of a list, `weekday`, `ad_hoc`, `encoding_method_version`, `status_code`, `width` and `height` in pixels) | number | integer |
| `latitude`, `longitude` | string | `tstr`, unchanged |
| binary data of the extensions (section 7.4) | Base64 string | `bstr` |
| signed meter values | string | `tstr` (section 8.6) |

### 8.3 Numbers keep their digits

`12.340` in JSON is written with three decimal places: the meter resolves 1 Wh. A JSON parser that
turns it into a binary number loses that. In CBOR it is `4([-3, 12340])`, and it stays that way.
Whoever converts from JSON to CBOR MUST read the digits of the number and not its value as a `double`.
The only exception is what a signature of a CDR covers (section 7.5).

### 8.4 Quantities with their units

Every quantity is a [Metrological CBOR](../MetrologicalCBOR/README.md) value, `44252([value, unit,
?prefix])`. **The number is the same as in JSON; the unit is the one OCPI defines for the property**,
now in the data. A maximum power of 150000 W is `44252([150000, 3])`, a session's 12.340 kWh are
`44252([4([-3, 12340]), 2, 3])`.

| Object | Properties | Unit | `unit, prefix` |
|---|---|---|---|
| **Locations** | | | |
| Connector | `max_voltage` | V | `5` |
| | `max_amperage` | A | `4` |
| | `max_electric_power` | W | `3` |
| Parking | `max_vehicle_weight` | kg | `16, 3` |
| | `max_vehicle_height`, `…_length`, `…_width`, `parking_space_length`, `…_width` | cm | `15, -2` |
| | `time_limit` | min | `19` |
| EnergySource | `percentage` | % | `6` |
| EnvironmentalImpact | `amount` | g/kWh | `[[16, 1], [2, -1]], -3` |
| **Sessions, CDRs** | | | |
| Session | `kwh` | kWh | `2, 3` |
| ChargingPreferences | `energy_need` | kWh | `2, 3` |
| CDR | `total_energy` | kWh | `2, 3` |
| | `total_time`, `total_parking_time` | h | `18` |
| CdrDimension | `volume` of `ENERGY`, `ENERGY_IMPORT`, `ENERGY_EXPORT` | kWh | `2, 3` |
| | `volume` of `POWER`, `MIN_POWER`, `MAX_POWER` | kW | `3, 3` |
| | `volume` of `CURRENT`, `MIN_CURRENT`, `MAX_CURRENT` | A | `4` |
| | `volume` of `TIME`, `PARKING_TIME`, `RESERVATION_TIME` | h | `18` |
| | `volume` of `STATE_OF_CHARGE` | % | `6` |
| TaxAmount | `percentage` | % | `6` |
| **Tariffs** | | | |
| PriceComponent | `vat` | % | `6` |
| | `step_size` of `ENERGY` | Wh | `2` |
| | `step_size` of `TIME`, `PARKING_TIME` | s | `8` |
| | `step_size` of `FLAT` | none | plain integer |
| TariffRestrictions | `min_kwh`, `max_kwh` | kWh | `2, 3` |
| | `min_current`, `max_current` | A | `4` |
| | `min_power`, `max_power` | kW | `3, 3` |
| | `min_duration`, `max_duration` | s | `8` |
| **Commands, Charging Profiles** | | | |
| CommandResponse, ChargingProfileResponse | `timeout` | s | `8` |
| `GetActiveChargingProfile` | `duration` | s | `8` |
| ChargingProfile | `duration` | s | `8` |
| | `min_charging_rate` | W or A | `3` or `4` |
| ChargingProfilePeriod | `start_period` | s | `8` |
| | `limit` | W or A | `3` or `4` |
| `NotifyWebPaymentStarted` | `timeout` | s | `8` |
| `transaction_limit` of `StartSession` (section 7.2) | `max_energy` | kWh | `2, 3` |
| | `max_time` | s | `8` |
| | `max_soc` | % | `6` |
| **Bookings** | | | |
| BookingOption | `max_vehicle_weight` | kg | `16, 3` |
| | `max_vehicle_height`, `…_length`, `…_width`, `min_parking_space_length`, `…_width` | cm | `15, -2` |
| BookingRequest | `power_required` | kW | `3, 3` |
| Timeslot | `min_power`, `max_power` | W | `3` |
| Calendar | `timeslot_increment` | min | `19` |
| BookingTerms | `change_until_minutes`, `cancel_until_minutes`, `early_start_time`, `late_stop_time`, `noshow_timeout`, `min_booking_duration`, `max_booking_duration` | min | `19` |

- **A receiver checks the unit.** Another unit of the same kind, or another prefix, is converted:
  `44252([150, 3, 3])` is the same power as `44252([150000, 3])`. A unit of another kind is a
  `FormationViolation`, and so is a plain number where the table has a unit. A receiver never guesses.
- **A sender writes the unit of the table**, so that the conversion to JSON is only a removal and a
  hub can translate without calculating.
- **`charging_rate_unit` stays**, as OCPI requires it. If it says `W` and a `limit` is in `A`, the
  profile is refused with `FormationViolation`.
- **`min_power` and `max_power`** are in kW in a tariff and in W in a time slot. This is OCPI's choice,
  and an example of what the unit in the data is good for.
- **An uncertainty** MAY be added where a sender knows it, for instance for `total_energy`. A
  translation to JSON loses it.
- **The table is complete** for OCPI 2.3.0 edition 2 and the Bookings draft: every property there of the
  type `number` or `int` is in it, is an amount of money, or is a count.

### 8.5 Money

- An amount is an integer or a decimal fraction: `5.80` is `4([-2, 580])`. This concerns `before_taxes`,
  `after_taxes`, `amount` of a TaxAmount, `price`, `preauthorize_amount` and
  `max_cost`. The currency is in the
  property `currency` of the object, as in JSON.
- A currency is not a unit of measurement and is not in the registry of tag 44252. This also holds
  for the `price` of a PriceComponent, which is an amount per kWh or per hour, depending on `type`.
- The digits are significant here as well: `5.80` stays `5.80`.

### 8.6 What is signed stays as it is

`signed_data`, `plain_data` and `public_key` of a CDR are texts and stay texts, character by character,
also where they are Base64. A signature is made over exactly these bytes, and a driver must be able to
check it with a transparency software that knows nothing of OCPI or CBOR.

### 8.7 An example, both ways

A session goes on. In JSON, 237 bytes:

```json
[2, "1041", "PatchSession", { "country_code": "DE", "party_id": "GEF", "session_id": "S-4711",
                              "patch": { "kwh":          12.340,
                                         "total_cost":   { "before_taxes": 5.80,
                                                           "taxes": [ { "name": "VAT", "percentage": 19,
                                                                        "amount": 1.10 } ] },
                                         "last_updated": "2026-12-25T14:30:00Z" } }]
```

In CBOR, 187 bytes, in diagnostic notation:

```cbor-diag
[
  2,
  "1041",
  "PatchSession",
  {
    "patch": {
      "kwh": 44252([4([-3, 12340]), 2, 3]),
      "total_cost": {
        "taxes": [
          {"name": "VAT", "amount": 4([-2, 110]), "percentage": 44252([19, 6])}
        ],
        "before_taxes": 4([-2, 580])
      },
      "last_updated": 1(1798209000)
    },
    "party_id": "GEF",
    "session_id": "S-4711",
    "country_code": "DE"
  }
]
```

The bytes are in appendix A.3. Over 68 of the 72 example files of the OCPI 2.3.0
specification the CBOR form is about 19 % smaller than JSON without white space (the other four use
outdated properties, see chapter 13). Size is not the reason for it, though; the units and the exact
digits are.

---

## 9. Other versions of OCPI

**Older versions**, such as 2.2.1 and 2.1.1, are not part of this paper. It does not define their payloads
as messages, nobody has to support them, and they do not count for the EVQI certification (D22). Two
parties that still use them can do so over HTTP as before.

**Later versions** fit in without a change of the connection, the frames or the rules of chapter 5. A later
version gets a subprotocol named like `ocpi2.3.0`, and its actions can be named with their version
(sections 3.2 and 5.3), so that two parties can change over one action at a time. Its payloads are to be
defined when it exists.

---

## 10. Security considerations

### 10.1 What gets better, and what stays

- **No bearer token.** Nothing in a message can be stolen and used elsewhere. With keys on both sides
  no shared secret exists at all.
- **No callbacks.** Nobody calls a URL that somebody else sent (section 5.8). URLs of images, terms or
  invoices in the objects are for people and are not fetched by a server unasked.
- **One server less.** A party that only dials has no open port.
- **What stays**: the neighbour is trusted. TLS and SSH protect a hop, not a message. A hub reads
  everything and can change everything, except for a signed CDR (section 7.5); what a hub says about a
  sender is the hub's word.

### 10.2 Algorithms

The profile is that of EVQI, and for SSH the table in [OCPP over SSH](../SecureConnections/SSH-Transport.md),
section 11.2:

- TLS 1.3, hybrid key exchange `X25519MLKEM768` first, `X25519` where the other side cannot do it yet.
  CDRs, tokens and movement data keep their worth for years; recorded today, they must not be readable
  in ten years.
- SSH with `mlkem768x25519-sha256` first, and *strict KEX* required.
- Encryption with AES-GCM or ChaCha20-Poly1305. Both sides implement both, so that a flaw in one can be
  answered by configuration.
- Signatures: Ed25519 and ECDSA rest on the same mathematics and count as one family. Which second
  family is required beside them is a question for the EVQI profile, not for this paper.

### 10.3 Personal data

- Tokens, contract ids and sessions are personal data. They MUST NOT be sent by *Broadcast Push*,
  except for tokens, for which OCPI provides it.
- Logs contain the frame id, the action, the parties, the `correlation_id` and the result. Payloads are
  logged only where this is switched on, for a limited time, with contract ids and uids shortened.

### 10.4 Overload

- **Before it is read**: the length of a frame is checked against the limit before memory is taken.
- **Per login**: one connection, at most 100 open requests, and a limit on the messages per
  second that the operator can set. Whoever goes over it is not read for a while; TCP slows the sender
  down. If that does not help, the connection is closed with `1008`. There is no error code of its own for
  this (D17).
- **One party cannot stop the others.** Requests of different logins are worked on independently.
- **Big lists** are answered in pages (section 5.5), so that a full synchronization does not delay an
  `AuthorizeToken`.

### 10.5 Downgrade

- The transport is configured. No node switches from `wss://` to `ws://` or to HTTP by itself because a
  connection failed.
- A side that has been told to use CBOR does not fall back to JSON (section 3.2). Without this setting a
  peer that announces only JSON gets JSON, and with it numbers without a unit.
- A higher version of OCPI is not a security feature, but an attacker who can suppress it can suppress
  its extensions. As subprotocol and encodings are agreed on inside TLS or SSH, only the other side itself can
  do so.

### 10.6 Time

`last_updated`, `expiry_date` and the validity of certificates and one-time passwords depend on the
clock. Both sides keep theirs by an authenticated source, NTS or
[NTS over SSH](../SecureTimeSync/NTS-over-SSH.md). A `last_updated` more than 5 minutes ahead of the
receiver's clock is refused with `FormationViolation`; otherwise one wrong clock would block all later
changes of the object by the rule *older news* of section 5.2.

---

## 11. From HTTP to messages

- **Side by side.** Per partner, a node uses either HTTP or a connection, not both for the same module.
  Otherwise two paths deliver changes in an unknown order.
- **In this order**: agree on the login and exchange keys; connect; compare `GetVersionDetails`; fetch
  everything once with the `Get…s` actions; switch over the pushes; switch off the HTTP token.
- **From one version to the next** and from JSON to CBOR on the same connection, one action at a time
  (sections 3.2 and 5.3).
- **One module at a time** is possible. `AuthorizeToken` and the commands gain the most.
- **Translation.** As objects, codes and rules are those of OCPI, a gateway can translate in both
  directions without knowing the business: the tables of chapter 6 are the mapping. This is how a hub
  serves parties of both kinds.
- **What counts.** For the EVQI certification of a CSMS or EMSP, OCPI over a WebSocket or over SSH is
  required. HTTPS may be offered in addition and is not assessed.

---

## 12. Implementation status

As of WWCP_OCPI, CSMS and EMSP of 2026-12-27.

### 12.1 What is built

| | |
|---|---|
| Subprotocols and subsystem | JSON as `ocpi2.3.0`, CBOR as `ocpi2.3.0cbor`; `ocpi@open.charging.cloud` (`OCPIWireNames`) |
| Frames, ids, timeouts, errors | `OCPIFrames`, `OCPIMessaging`; requests are answered independently of reading, 30 s timeout |
| Transports | WebSocket and SSH, as client and as server, on one networking node (`OCPINetworkingNode`) |
| Connections | CSMS to EMSP, EMSP to CSMS, and parties to the RoamingHub, over `ws://`, `wss://`, `wss://` with client certificate and `ssh://` |
| Logins | password, TOTP, client certificate, SSH key, by the shared sign-in of WWCP_Node |
| Rights | per action and direction (`OCPIActionPermissions`, `RequestGate`, `SendGate`) |
| Messages | all of locations, sessions, CDRs, tariffs, tokens and commands (sections 6.3 to 6.8), and `GetClientInfos` and `PutClientInfo`: 35 in all, each as JSON and as CBOR |
| CPO and EMSP | `CPO_HTTPAPI.AnswerOverTheLine`, `EMSP_HTTPAPI.AnswerOverTheLine`: the same stores as over HTTP |
| What a CSMS sends by itself | `PutLocation`, `PatchEVSE`, `PutTariff`, `DeleteTariff`, `PutSession` to the EMSP of the token alone, `PostCDR`, `AuthorizeToken`, `CommandResult` |
| What an EMSP sends by itself | `PutToken`, `StartSession` and `StopSession` with a charging ticket, `UnlockConnector` |
| After a reconnect (section 3.7) | `OCPICatchUp`: each side sends what the other one has not taken yet, tariffs and tokens that were removed included; what was not delivered is tried again |
| HTTPS or this paper | set by the operator, for all partners or for one: `"transport"` and `"partnerTransports"` with `auto` (a connection where there is one, HTTPS otherwise; the default), `https`, or `websocketOrSSH` |
| Repeats, older news | as in section 5.2; the ids of commands are remembered for 25 hours, in memory |

The code also has subprotocols for OCPI 2.2.1 and 2.1.1, and `GetClientInfos`, `PutClientInfo` and `AuthorizeToken` for 2.2.1.
They are not part of this paper (chapter 9).

### 12.2 What is not built, or differs from this paper

| Paper | Implementation |
|---|---|
| JSON and CBOR on one connection, told apart by the frame, and `EVQI-Encodings` (section 3.2) | a connection has one encoding; CBOR has a subprotocol of its own, `ocpi2.3.0cbor` |
| several versions on one connection, the subprotocol `ocpi`, the actions of vendors (section 5.3) | not there; since 2026-12-31 a receiver reads the namespace and version of an action and answers `AmbiguousAction`, but a connection has one version: an action of another one, or of a vendor, is answered with `NotImplemented`. A sender writes the name alone, and its request of another version ends locally with `WrongVersion` |
| `transaction_limit` in `StartSession` (section 7.2), `signatures` of a CDR (section 7.5) | not there |
| at most 100 open requests (section 5.2) | no limit |
| all other actions of chapters 6 and 7: Versions, Credentials, Charging Profiles, Payments, bookings, Invoice Reconciliation, `GetClientInfo` | over HTTP only, as far as they exist there |
| quantities with units in CBOR (section 8.4), timestamps as tag 1 | CBOR is the JSON, value by value |
| a PTP as receiver (section 6.6) | a PTP may ask a CPO; what a CPO sends to a PTP (`PutTariff`, `DeleteTariff`, `GetTariff`) has its messages, but no PTP behind them |
| lines of a hub (section 5.6) | a hub may send none of these messages, and forwards none; `from_…` is only checked against the party of the line |
| `details.status_code` in errors (section 5.7) | in the messages of sections 6.3 to 6.8, but not in the errors of `AuthorizeToken` and `CommandResult` |
| ids of 1 to 36 characters | sent so where the implementation chooses them; any text that is not empty is taken |
| a CDR is unique by its CPO and its id (section 6.5) | an EMSP stores CDRs by their id alone; a second CPO with the same id is answered `InternalError` |
| the ids of commands are remembered for 24 hours (section 5.2) | not beyond a restart |
| after a reconnect, objects that are gone are told (section 3.7) | not beyond a restart: a tariff or token removed without a connection is not told if the sender restarts before the next one |
| sessions and commands at a CSMS (sections 6.4 and 6.8) | the CSMS sends the sessions in its store, but makes none from its OCPP transactions; of the commands it carries out only `UnlockConnector` and answers the others `NOT_SUPPORTED` |
| a CPO checks whose reservation is cancelled | the handler of the CPO is told who asks, and has to check it |
| `4000`, `4001` and the connection token (section 3.8) | the newer connection replaces the older one, as in OCPP over SSH |
| limits per login (section 10.4) | only the limit of the message size |

### 12.3 Tests

`OCPIMessagingTests` in WWCP_OCPI covers the frames, both encodings over a WebSocket, the errors, the
timeout and a login that is no party. `AllActionsOverTheLineTests` covers every message of sections 6.3 to
6.8 but `AuthorizeToken`, between a CPO and two EMSPs, with their stores, on four ways: over a WebSocket and over SSH, each as
JSON and as CBOR. That includes repeats, older news, objects of another party, lists page by page, and
the result of a command after a reconnect. `CSMS_2_EMSP` and `EMSP_2_CSMS` in EVChargingTestEnvironment
connect both ways over all transports. `ACS_2_CSMS_2_EMSP` has a real CSMS and EMSP send each other cards,
tariffs, sessions, CDRs, and starts and stops with a charging ticket on the same four ways, with no HTTP
between them, what changed without a connection once it is back, and that the setting of the transport is kept to. Tests for the rest of this paper
are to come with its implementation, and with the EVQI conformance tests.

---

## 13. Decisions

| | Question | Answer | Status |
|---|---|---|---|
| D1 | Names on the wire | `ocpiX.Y.Z` and `ocpi`, `ocpi@open.charging.cloud` | decided 2026-11-21, built without `ocpi` |
| D2 | JSON and CBOR | no subprotocols of their own; the kind of frame tells them apart, both can be mixed (section 3.2) | decided anew 2026-12-26, not built |
| D3 | The login check is shared with OCPP | yes, in WWCP_Node | decided 2026-11-21, built |
| D4 | One model for connections of OCPP and OCPI | the smallest form, with the connection types `EMSP` and `CPO` | decided 2026-11-21, built |
| D5 | Can a login change its protocol | no: a station does not speak OCPI, a party does not speak OCPP | built |
| D6 | HTTPS as a third equal way | no, not for the EVQI certification | decided 2026-12-25 |
| D7 | One paper for both transports | yes, only section 3.3 and 3.4 differ | decided 2026-12-25 |
| D8 | Names of the actions | the method and the object, section 5.3 | decided 2026-12-26, built for 35 |
| D9 | The object is the payload where it names its owner and id | yes | decided 2026-12-26, built |
| D10 | `id` instead of `response_url` | yes, `response_url` is left out and never called | decided 2026-12-26, built |
| D11 | Units of the CBOR form | those of OCPI, not converted to SI | decided 2026-12-26, not built |
| D12 | How a web payment names the EVSE | by `location_id` and `evse_uid`, as OCPI and the code do; `evse_id` is only additional | decided 2026-12-26, the QR code paper says the same |
| D13 | Limits of the driver in StartSession | an optional `transaction_limit` after OCPP 2.1; the backend keeps counting (section 7.2) | decided 2026-12-26, not built |
| D14 | More than one open request | yes, up to 100 | decided 2026-12-26, built without the limit |
| D15 | Names of the two headers for a second connection | `EVQI-Connection-Token` and `EVQI-Previous-Connection`, for OCPP and OCPI | decided 2026-12-26, not built |
| D16 | Signed messages | CDRs only, voluntary, one signature per role; over CBOR (COSE, recommended) or canonical JSON (JWS), section 7.5 | decided 2026-12-26, not built |
| D17 | A code of its own for too many requests | no; the connection is slowed down, and closed if need be | decided 2026-12-26 |
| D18 | IANA registration of the subprotocols and of the subsystem | when a second, independent implementation exists | decided 2026-12-26 |
| D19 | What a subprotocol means | only the default namespace; every action can name its namespace and version (section 5.3) | decided 2026-12-26, built for the version of the connection (section 12.2) |
| D20 | An action without a version, where the receiver has several and no default applies | `AmbiguousAction`; nothing is guessed | decided 2026-12-26, built |
| D21 | How a side learns that the other one can read CBOR | `EVQI-Encodings`, or `encodings` over SSH; without it JSON | decided 2026-12-26, not built |
| D22 | Older versions of OCPI | not part of this paper, and they do not count for the EVQI certification (chapter 9) | decided 2026-12-26 |

**Points in OCPI** that came up while writing this and that should be reported there: the role PTP is
missing in the enumeration `Role`; StartSession has no limits for energy, time and
cost; the ids in `cdrs` of an InvoiceReconciliationRecord are shorter than the id of a CDR; the examples of the Payments module still use `excl_vat` and `incl_vat` of 2.2.1; and
one example of an EVSE uses `floor` instead of `floor_level`.

---

## 14. Relation to other papers

- [OCPP over SSH](../SecureConnections/SSH-Transport.md): the framing over SSH, key management, access
  rules and the takeover of connections. This paper adds only what OCPI needs.
- [EVQI Transport](../SecureConnections/Multi-Channel%20Communication.md): duplicates of a connection,
  reconnecting, and the security profile.
- [Connection Roles and Rights](../SecureConnections/ConnectionRolesAndRights.md): logins, groups and
  rights profiles; the rights of chapters 6 and 7 extend its catalogue for OCPI.
- [Key Pins and Raw Public Keys](../SecureConnections/RawPublicKeys.md): keys without a public CA, also
  between two companies.
- [TOTP for OCPI](OCPIwithTOTPAuth.md): the second factor for OCPI over HTTP, and here for logins that
  have no key.
- [OCPP over CBOR](../MetrologicalCBOR/OCPP-over-CBOR.md) and
  [Metrological CBOR](../MetrologicalCBOR/README.md): the encoding, the tag 44252 and its units.
- [Secure Dynamic QR-Codes](../SecureDynamicQRCodes/README.md): the web payments of section 7.2.
- [Signed OCPP Messages](../SignedMessages/README.md): the format of the signatures in section 7.5.
- [Charging Tickets](../ChargingTickets/README.md): the properties of section 7.4, and the open
  questions which messages could answer.

## References

- \[OCPI230\] EVRoaming Foundation, *Open Charge Point Interface 2.3.0, Edition 2*, 2026,
  <https://github.com/ocpi/ocpi>, CC BY-ND 4.0
- \[OCPIBookings\] EVRoaming Foundation, *OCPI 2.3.0 Bookings extension*, branch
  `2.3.0/release/bookings` of the same repository
- \[AFIR\] [Regulation (EU) 2023/1804](https://eur-lex.europa.eu/eli/reg/2023/1804/oj) on the deployment
  of alternative fuels infrastructure
- [RFC 2119: Key words for use in RFCs to Indicate Requirement Levels](https://datatracker.ietf.org/doc/html/rfc2119)
- [RFC 4254: The Secure Shell (SSH) Connection Protocol](https://datatracker.ietf.org/doc/html/rfc4254)
- [RFC 6455: The WebSocket Protocol](https://datatracker.ietf.org/doc/html/rfc6455)
- [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
- [RFC 7515: JSON Web Signature (JWS)](https://datatracker.ietf.org/doc/html/rfc7515)
- [RFC 7638: JSON Web Key (JWK) Thumbprint](https://datatracker.ietf.org/doc/html/rfc7638)
- [RFC 8785: JSON Canonicalization Scheme (JCS)](https://datatracker.ietf.org/doc/html/rfc8785)
- [RFC 8949: Concise Binary Object Representation (CBOR)](https://datatracker.ietf.org/doc/html/rfc8949)
- [RFC 9052: CBOR Object Signing and Encryption (COSE): Structures and Process](https://datatracker.ietf.org/doc/html/rfc9052)
- [RFC 9679: CBOR Object Signing and Encryption (COSE) Key Thumbprint](https://datatracker.ietf.org/doc/html/rfc9679)
- OCPP 2.1, Part 4 (OCPP-J)

---

## Appendix A: Test vectors

Hexadecimal, white space for reading only. Computed from the rules of this paper by a small encoder
written for it, not yet by the reference implementation.

### A.1 HELLO over SSH

```json
{"subprotocols":["ocpi2.3.0","ocpi"],"encodings":["cbor","json"],"maxMessageSize":67108864}
```

```hex
00 00 00 5C 01 7B 22 73 75 62 70 72 6F 74 6F 63 6F 6C 73 22 3A 5B 22 6F 63 70 69 32 2E 33 2E 30
22 2C 22 6F 63 70 69 22 5D 2C 22 65 6E 63 6F 64 69 6E 67 73 22 3A 5B 22 63 62 6F 72 22 2C 22 6A
73 6F 6E 22 5D 2C 22 6D 61 78 4D 65 73 73 61 67 65 53 69 7A 65 22 3A 36 37 31 30 38 38 36 34 7D
```

### A.2 WELCOME over SSH

```json
{"subprotocol":"ocpi2.3.0","encodings":["cbor","json"],"maxMessageSize":67108864}
```

```hex
00 00 00 52 02 7B 22 73 75 62 70 72 6F 74 6F 63 6F 6C 22 3A 22 6F 63 70 69 32 2E 33 2E 30 22 2C
22 65 6E 63 6F 64 69 6E 67 73 22 3A 5B 22 63 62 6F 72 22 2C 22 6A 73 6F 6E 22 5D 2C 22 6D 61 78
4D 65 73 73 61 67 65 53 69 7A 65 22 3A 36 37 31 30 38 38 36 34 7D
```

### A.3 PatchSession as CBOR

The message of section 8.7, as it is in a binary frame of a WebSocket. Over SSH the length and `11`
go before it.

```hex
84 02 64 31 30 34 31 6C 50 61 74 63 68 53 65 73 73 69 6F 6E A4 65 70 61 74 63 68 A3 63 6B 77 68
D9 AC DC 83 C4 82 22 19 30 34 02 03 6A 74 6F 74 61 6C 5F 63 6F 73 74 A2 65 74 61 78 65 73 81 A3
64 6E 61 6D 65 63 56 41 54 66 61 6D 6F 75 6E 74 C4 82 21 18 6E 6A 70 65 72 63 65 6E 74 61 67 65
D9 AC DC 82 13 06 6C 62 65 66 6F 72 65 5F 74 61 78 65 73 C4 82 21 19 02 44 6C 6C 61 73 74 5F 75
70 64 61 74 65 64 C1 1A 6B 2E 7D E8 68 70 61 72 74 79 5F 69 64 63 47 45 46 6A 73 65 73 73 69 6F
6E 5F 69 64 66 53 2D 34 37 31 31 6C 63 6F 75 6E 74 72 79 5F 63 6F 64 65 62 44 45
```

### A.4 CommandResult as CBOR, with its SSH frame

```json
[2, "512", "CommandResult", { "id": "cmd-81", "result": { "result": "ACCEPTED" } }]
```

```hex
00 00 00 38 11 84 02 63 35 31 32 6D 43 6F 6D 6D 61 6E 64 52 65 73 75 6C 74 A2 62 69 64 66 63 6D
64 2D 38 31 66 72 65 73 75 6C 74 A1 66 72 65 73 75 6C 74 68 41 43 43 45 50 54 45 44
```

### A.5 Single values

| Property | JSON | CBOR, diagnostic | Bytes |
|---|---|---|---|
| Connector `max_electric_power` | `150000` | `44252([150000, 3])` | `D9 AC DC 82 1A 00 02 49 F0 03` |
| Parking `max_vehicle_height` | `420` | `44252([420, 15, -2])` | `D9 AC DC 83 19 01 A4 0F 21` |
| CDR `total_time` | `1.973` | `44252([4([-3, 1973]), 18])` | `D9 AC DC 82 C4 82 22 19 07 B5 12` |
| CdrDimension `volume` | `149.8` | `44252([4([-1, 1498]), 3, 3])` | `D9 AC DC 83 C4 82 20 19 05 DA 03 03` |
| EnvironmentalImpact `amount` | `38.5` | `44252([4([-1, 385]), [[16, 1], [2, -1]], -3])` | `D9 AC DC 83 C4 82 20 19 01 81 82 82 10 01 82 02 20 22` |
| PriceComponent `step_size` | `300` | `44252([300, 8])` | `D9 AC DC 82 19 01 2C 08` |
| PriceComponent `price` | `0.49` | `4([-2, 49])` | `C4 82 21 18 31` |
| Session `last_updated` | `"2026-12-25T14:30:00.250Z"` | `1(4([-3, 1798209000250]))` | `C1 C4 82 22 1B 00 00 01 A2 AD 9B D3 3A` |

### A.6 A CDR signed over CBOR (COSE)

The CDR, without `signatures`:

```json
{ "country_code": "DE", "party_id": "GEF", "id": "CDR-2026-4711",
  "start_date_time": "2026-12-25T13:30:00Z", "end_date_time": "2026-12-25T14:30:00Z",
  "session_id": "S-4711",
  "cdr_token": { "country_code": "DE", "party_id": "GDF", "uid": "4a1f", "type": "APP_USER",
                 "contract_id": "DE-GDF-C12345678-X" },
  "auth_method": "AUTH_REQUEST",
  "cdr_location": { "id": "LOC1", "address": "Biberweg 18", "city": "Jena", "country": "DEU",
                    "coordinates": { "latitude": "50.927054", "longitude": "11.589237" },
                    "evse_uid": "3256", "evse_id": "DE*GEF*E12345678*1", "connector_id": "1",
                    "connector_standard": "IEC_62196_T2", "connector_format": "SOCKET",
                    "connector_power_type": "AC_3_PHASE" },
  "currency": "EUR",
  "charging_periods": [ { "start_date_time": "2026-12-25T13:30:00Z",
                          "dimensions": [ { "type": "ENERGY", "volume": 12.340 } ] } ],
  "total_cost": { "before_taxes": 5.80,
                  "taxes": [ { "name": "VAT", "percentage": 19, "amount": 1.10 } ] },
  "total_energy": 12.340, "total_time": 1,
  "last_updated": "2026-12-25T14:31:00Z" }
```

What is signed of it are 720 bytes, with the SHA-256

```hex
62 11 9A C0 C6 7F 5B 95 93 C9 AC 8A 5B 75 81 FC B7 CD 5A 86 F5 6F F7 F6 AF D0 ED 28 50 15 D1 46
```

The key is the P-256 key of [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.5), appendix
A.2.5. It is public and for tests only. The signature is made with `ES256` and is deterministic after that RFC.
The protected header is `{1: -7, 4: kid, "iat": 1798209060, "typ": "ocpi-cdr"}`; its bytes are

```hex
A4 01 26 04 58 20 75 0C A4 07 95 AB 23 E5 1A 75 DC 76 FA 12 C0 52 F6 F6 C5 7B A8 A7 32 33 7B 91
F0 96 59 2B 6E F6 63 69 61 74 1A 6B 2E 7E 24 63 74 79 70 68 6F 63 70 69 2D 63 64 72
```

The `COSE_Sign1`, as it is an element of `signatures` in CBOR:

```hex
D2 84 58 3C A4 01 26 04 58 20 75 0C A4 07 95 AB 23 E5 1A 75 DC 76 FA 12 C0 52 F6 F6 C5 7B A8 A7
32 33 7B 91 F0 96 59 2B 6E F6 63 69 61 74 1A 6B 2E 7E 24 63 74 79 70 68 6F 63 70 69 2D 63 64 72
A0 F6 58 40 B5 6E 83 F3 53 A9 F7 14 A8 E9 80 39 29 77 60 03 B3 2D 74 0B DE 77 C4 16 2D 8E 17 78
27 CF E1 95 E7 25 76 98 63 9E DB 1B 4D 18 F7 AB BC F5 28 C4 4C 60 55 01 15 41 D1 1A A9 EA 8A 3A
3B 8E 00 FF
```

and in JSON:

```json
{ "signatures": [ { "cose": "0oRYPKQBJgRYIHUMpAeVqyPlGnXcdvoSwFL29sV7qKcyM3uR8JZZK272Y2lhdBprLn4kY3R5cGhvY3BpLWNkcqD2WEC1boPzU6n3FKjpgDkpd2ADsy10C953xBYtjhd4J8_hlecldphjntsbTRj3q7z1KMRMYFUBFUHRGqnqijo7jgD_" } ] }
```

The same signature verifies if the JSON says `12.34` instead of `12.340` or `14:31:00.000Z` instead of
`14:31:00Z`, and after a translation to CBOR and back. It fails if the energy or the price is changed.

### A.7 The same CDR signed over canonical JSON (JWS)

The CDR of A.6 and the same key. Its canonical JSON has 912 bytes, with the SHA-256

```hex
4A 8A BE CE B7 C5 7E BA E3 06 14 44 8A 4B 20 7E AB AC 3D 51 0F 72 88 2D D7 63 80 0A D0 FF 3A 47
```

The protected header, encoded without white space, is

```json
{"alg": "ES256", "kid": "DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0", "typ": "ocpi-cdr", "iat": 1798209060}
```

What is signed is, as in every JWS, `protected`, a dot, and the canonical JSON in Base64url. The element in JSON:

```json
{
  "signatures": [
    {
      "protected": "eyJhbGciOiJFUzI1NiIsImtpZCI6IkRPdnh2SmlBZElxVldJa0Z0NWhEdEN1blhMRjBCVjQtSkd2NGYtQUxTbTAiLCJ0eXAiOiJvY3BpLWNkciIsImlhdCI6MTc5ODIwOTA2MH0",
      "signature": "75geNDzQCrczt2P9TQ-j_jiMh0IOJE7Bv7rHczMPTE7gHcJ05En7jH6YNjlbgAbFNcOH0FSTKfcmBR3m1_7b8g"
    }
  ]
}
```

This signature verifies if the JSON says `12.34` instead of `12.340`, and after a translation to CBOR and
back. It fails if the JSON says `14:31:00.000Z` instead of `14:31:00Z`, where the one of A.6 still holds.
Both can be in the list `signatures` of one CDR.

## License

This document is licensed under
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/).
