# DNS over the Secure Shell (SSH) Connection Protocol

**Internet-Draft** draft-friedland-dns-over-ssh-00, 2026-12-07 (not yet submitted)
Intended status: Experimental · Expires: 2027-06-09

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · white paper: [DNS over SSH](DNS-over-SSH.md) · reference implementation: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod/tree/master/Hermod/DNS)

This document specifies DNS over SSH, section 3 of the white paper [DNS over SSH](DNS-over-SSH.md)
and its decisions, as an Internet-Draft of its own (decision 11 of the white paper), so that the
subsystem name `dns` can be registered and the protocol reviewed outside of the charging
industry, where nothing of it is specific. The white paper keeps what concerns charging stations,
Local Controllers and the OCPP Device Model.

Editor: Achim Friedland, GraphDefined GmbH.
Stable URL: <https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureDNS/draft-friedland-dns-over-ssh.md>

*Before submission* the boilerplate of BCP 78 and BCP 79, the copyright notice of the IETF Trust
and the table of contents are added in the format of the IETF tools; this text is then also made
available under the IETF Trust's Legal Provisions.


## Abstract

This document specifies how DNS messages are carried in a subsystem of the Secure Shell (SSH)
Connection Protocol. The subsystem carries the byte stream of DNS over TCP unchanged: a two-octet
length and a DNS message, in both directions. The server is authenticated by its SSH host key,
pinned or certified, which needs neither a certificate issued for the name or address the server
is dialled at nor a correct clock, and the client is authenticated by its SSH login. Several
services, such as DNS, time and an application protocol, can share one SSH connection as channels
of it. DNS Stateful Operations and DNS Push Notifications work in the subsystem as they do over TCP
and TLS, and a zone can publish its push servers over SSH by the SRV service
`_dns-push-ssh._tcp`.


## 1. Introduction

DNS over TLS [RFC7858] puts the byte stream of DNS over TCP into a TLS connection and inherits what
TLS needs: a certificate issued for the name or IP address the resolver is dialled at, a
certificate authority that issued it, and a clock to check its validity. In private networks -
industrial sites, private mobile networks (APNs), networks of embedded devices such as electric
vehicle charging stations behind a local controller, laboratories - these three needs are often
as hard to meet as the resolution of names itself:

- A resolver is dialled by its IP address, because its name cannot be resolved before a resolver
  is reached [RFC8310, Section 6.1]. A certificate for an IP address is rarely issued by a public
  certificate authority to an address in a private network.
- A private certificate authority has to be installed on every device and kept.
- A device without a battery-backed real-time clock cannot check the validity of a certificate
  before it has the time, and it needs names to get the time [RFC8915].

Many such devices already use SSH, for management or as the transport of their application
protocol, and hold an SSH key. An SSH host key that is pinned names no host and has no validity
period: a resolver dialled by its address needs neither an address in a certificate nor an
authentication domain name, and a device without a correct clock can resolve names at once. The
device itself is authenticated by its SSH login, so that a resolver knows *who* asks, not only
from which address: it can answer, limit and log per device even behind NAT.

This document defines a subsystem of the SSH Connection Protocol [RFC4254] that carries DNS, and
stays as close to DNS over TLS as it can: no framing of its own, no handshake beyond opening the
subsystem, and every rule of DNS over TCP [RFC7766] applies.

### 1.1. Relation to Other DNS Transports

| | DNS over TLS [RFC7858] | DNS over HTTPS [RFC8484] | DNS over QUIC [RFC9250] | DNS over SSH (this document) |
|---|---|---|---|---|
| Server authenticated by | X.509 certificate | X.509 certificate | X.509 certificate | SSH host key: pinned, or an SSH host certificate |
| Client authenticated by | (none, or a TLS client certificate) | (none, or HTTP) | (none, or a TLS client certificate) | SSH login: public key, or `none` |
| Framing | two-octet length | HTTP message | one stream per query | two-octet length |
| Shares its connection with other protocols | no | with HTTP | no | yes, as channels of one SSH connection |

### 1.2. What This Document Does Not Do

- It does not replace DNS over TLS, HTTPS or QUIC where a Web PKI certificate is available.
- It does not define how a client learns that a server offers the subsystem: the client is
  configured with the server, its port and the means to authenticate its host key. The one
  exception is a push server, which a zone can publish by an SRV record (Section 3.8).
- It does not use SSH port forwarding (Section 9.3).


## 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown
here.

- *Client*: the DNS client that opens the subsystem; the SSH client.
- *Server*: the DNS server, stub-facing recursive resolver or authoritative server that serves the
  subsystem; the SSH server, or a program the SSH server hands the subsystem to.
- *Channel*: an SSH `session` channel on which the subsystem was opened [RFC4254, Section 6.5].
- *Host key pin*: the SHA-256 hash of an SSH host key's public key blob, as OpenSSH writes it in
  the form `SHA256:<base64>`.


## 3. The DNS Subsystem

### 3.1. Name

The subsystem is named `dns`. It carries DNS as DNS over TCP carries it, between whoever asks and
whoever answers, and says nothing of whether the server is a stub-facing resolver or an
authoritative server.

- **No version in the name.** The byte stream of DNS over TCP has been the same since [RFC1035], and
  DNS negotiates its extensions inside its messages: EDNS(0) [RFC6891], its options, DNS Stateful
  Operations [RFC8490]. An incompatible change of the stream would get a new name.
- **Until it is registered** (Section 10), implementations use the private name
  `dns@open.charging.cloud` [RFC4251, Section 6]. A server SHOULD offer both names for as long as
  clients of the private name exist; a client SHOULD try `dns` first.

### 3.2. Opening the Subsystem

The client opens a `session` channel and sends the channel request `subsystem` with the name `dns`
and *want reply* set [RFC4254, Section 6.5]. It MUST wait for `SSH_MSG_CHANNEL_SUCCESS` before it
writes to the channel. A server that does not offer the subsystem to this login answers
`SSH_MSG_CHANNEL_FAILURE`; the client then treats the server as unreachable over this transport and
MUST NOT fall back to another transport of the same server unless it is configured to (Section 8.6).

### 3.3. The Byte Stream

From `SSH_MSG_CHANNEL_SUCCESS` on, the channel carries in both directions what a TCP connection
carries for DNS [RFC1035, Section 4.2.2]:

```
uint16  length    in network byte order: the length of the message, without these two octets
byte[]  message   one DNS message
```

- **The client writes first.** The first two octets of the channel are the length of the first
  query.
- **Every rule of DNS over TCP applies** [RFC7766], and, where [RFC7858] speaks of a TLS session, its
  Section 3.3 applies to the channel.
- **One message per length.** A message is at most 65,535 octets long, as over TCP.
- **SSH packets do not delimit messages.** A channel's packets carry at most its maximum packet
  size, so a long message spans several `SSH_MSG_CHANNEL_DATA` messages, and one of them may hold
  the end of one DNS message and the start of the next. A receiver MUST read lengths and messages
  from the stream and MUST NOT assume one DNS message per SSH packet, as [RFC7766, Section 8]
  requires for TCP segments.
- **One writer at a time.** A side that writes several messages concurrently, such as a server
  answering pipelined queries in parallel, MUST write each length and its message completely
  before the next one begins. It SHOULD write length and message to the channel in one operation.

### 3.4. Rules Carried Over from DNS over TCP and TLS

- **Pipelining.** A client MAY send its next query without waiting for the answer to the previous
  one [RFC7766, Section 6.2.1.1].
- **Answers out of order.** A server MAY answer in any order. A client MUST match answers to
  outstanding queries on the same channel by their Message ID and question [RFC7858, Section 3.3].
- **Reuse.** A client SHOULD keep the channel open for further queries [RFC7858, Section 3.4]. One
  channel per server is enough.
- **Idle timeouts.** A server closes a channel that has been idle for longer than its policy allows
  [RFC7766, Section 6.2.3]. It closes the channel, not the SSH connection (Section 3.6).
- **Robustness.** Both sides MUST be prepared for the other to close an idle channel at any time. A
  client re-sends the queries left unanswered on a closed channel over a new one.

### 3.5. EDNS(0) Options

- **`edns-tcp-keepalive`** [RFC7828] is used as over TCP; its timeout applies to the channel.
- **Padding** [RFC7830]. SSH hides the content of a message, not its length (Section 8.3). Clients
  SHOULD pad their queries to a multiple of 128 octets and servers SHOULD pad their answers to a
  multiple of 468 octets, the policy [RFC8467] recommends for encrypted transports.
- **DNS Cookies** [RFC7873] MAY be sent. They protect against off-path spoofing, which an
  authenticated channel already excludes.
- **EDNS Client Subnet** [RFC7871] SHOULD NOT be sent by a client; a server knows the client by its
  login (Section 4.2).
- **The UDP payload size** of the OPT record has no meaning in the channel: an answer is limited by
  the two-octet length only, as over TCP.

### 3.6. The End of a Channel

- **The client** ends a channel by sending `SSH_MSG_CHANNEL_EOF` once it expects no further answers,
  or `SSH_MSG_CHANNEL_CLOSE`.
- **The server** ends a channel - after an idle timeout, when it stops, or after a protocol error -
  by sending the channel request `exit-status` [RFC4254, Section 6.10], then `SSH_MSG_CHANNEL_EOF`
  and `SSH_MSG_CHANNEL_CLOSE`, as an SSH server does when the program behind a subsystem exits. The
  exit status is `0` for an idle timeout, after the client's EOF, or when the server stops, and `1`
  after a protocol error.
- **Protocol errors** end the channel: a length of 0, or a message too short to hold the 12 octets
  of a DNS header. A message whose header can be read but whose remainder cannot be parsed is
  answered with `FORMERR`, as over TCP.
- **A channel ends, the connection stays.** Neither side ends the SSH connection because a DNS
  channel ended; it may carry other channels.

### 3.7. DNS Stateful Operations and DNS Push Notifications

The channel provides what DNS Stateful Operations require of their transport: in-order delivery
and a clear end of the session [RFC8490, Section 5.1]. DSO and all its TLVs MAY be used in the
channel as over TCP and TLS. The DSO session is the channel: its end ends the session.

DNS Push Notifications [RFC8765] MAY be used in the channel. They are specified for TLS; the
channel meets the same requirements with the authentication of Section 4: a client MUST NOT accept
`PUSH` messages on a channel whose server it has not authenticated as Section 4.1 requires. A
client subscribes at the server it is configured with and already talks to over the channel, or
at a push server it found by Section 3.8, and treats an answer of `DSOTYPENI` or `NOTIMP` as "push
not offered" and keeps resolving as before.

### 3.8. Discovering Push Servers over SSH

[RFC8765, Section 6.1] lets a zone publish its push servers by SRV records [RFC2782] of the
service `_dns-push-tls._tcp`, which finds servers over TLS only. A zone MAY publish push servers
that serve DNS Push Notifications in this subsystem by SRV records of the service
`_dns-push-ssh._tcp`, in the same way:

```
_dns-push-ssh._tcp.example.org.  3600  IN  SRV  0 1 22 push.example.org.
```

- **Finding them.** A client finds the zone apex of the name it wants to subscribe to as
  [RFC8765, Section 6.1] describes, by a query for the SOA record of the name, and then asks for
  the SRV records of `_dns-push-ssh._tcp.<zone>`. It orders and tries their targets as [RFC2782]
  says. The port of a record is the port of the SSH server; the subsystem is `dns`, or its private
  name until it is registered (Section 3.1).
- **TLS or SSH.** Whether a client looks for `_dns-push-tls._tcp`, `_dns-push-ssh._tcp` or both,
  and which of them it prefers, is its configuration. The priorities and weights of SRV records
  order the targets of one service, never the two services against each other. A zone MAY
  publish both, and one server MAY serve both.
- **The host key.** An SRV record names a host, not a key. The client MUST authenticate the host
  key of a target as Section 4.1 requires before it opens the subsystem, with the target name as
  the name the server is dialled at. Where it is configured with no pin and no certificate
  authority for the target, it MAY use the SSHFP records [RFC4255] of the target name, as Section
  4.1 allows them.
- **The SRV records** decide where a client sends its subscriptions, and a client SHOULD validate
  them, and the SOA record before them, as it validates SSHFP records. An SRV record that is not
  validated can at worst send the client to another server whose host key it can authenticate.
- **The login.** An SRV record names no account. The login and key a client uses at a push
  server it found are its configuration, per zone or per target. A client without one MAY try
  `none` (Section 4.2) where it is configured to, and otherwise does not use the target.
- **No push offered.** A target that refuses the subsystem, or answers a `SUBSCRIBE` with
  `DSOTYPENI` or `NOTIMP`, is treated as one that does not offer push, and the client tries the
  next one.

A server needs nothing beyond Section 3.7 to be found this way: the records are the zone
operator's.


## 4. Authentication

### 4.1. Server Authentication

A client MUST authenticate the server's host key before it opens the subsystem, by one of:

- **A host key pin**: the host key's SHA-256 hash is one of a set of pins the client is configured
  with for this server. A set lets a server change its key: it is pinned with both keys for the time
  of the change. MD5 fingerprints MUST NOT be used.
- **An SSH host certificate** issued by a certificate authority the client is configured to trust for
  this server, naming the name or address the server is dialled at among its principals, and valid
  at the client's time where the certificate limits its validity.
- **The authentication of the SSH connection** the channel is opened on, where that connection was
  established for other purposes and authenticated by one of the above (Section 4.3).
- **An SSHFP record** [RFC4255] of the name the server is dialled at, that the client validated
  itself as Secure [RFC4035, Section 4.3], from a trust anchor it is configured with. This is meant
  for push servers found by Section 3.8. A resolver the client depends on for its names SHOULD be
  authenticated by a pin or a certificate instead: validation needs names before that resolver
  can answer them.

A client MUST NOT authenticate a host key by an SSHFP record it has not validated itself: obtained
through the server it is about to authenticate, it would vouch for itself, and obtained through any
other resolver, it is only as trustworthy as that resolver's path. A host key that nothing vouches
for is not trusted, and the server is not used. A client SHOULD NOT trust a host key on first use
for a resolver: the resolver on probation would answer the very names the client needs to confirm
it.

This is the strict usage profile of [RFC8310]; DNS over SSH has no opportunistic profile. Of the
profiles of DNS over TLS it is closest to the out-of-band key-pinned profile of [RFC7858, Section
4.2]: a key, not a name, is what the client checks.

### 4.2. Client Authentication

- **`publickey`** [RFC4252, Section 7] is the normal case: the client's key, under the client's
  identity as the login. A server MAY accept SSH user certificates for large numbers of clients.
- **`none`** [RFC4252, Section 5.2] MAY be accepted by a server that wants no identity, as an
  anonymous resolver over TLS.
- **Passwords** SHOULD NOT be used: a password proves less than a key.

The login gives a server what a source address does not: it MAY answer per identity (views by login
or group of logins), refuse names a client does not need, limit and log per identity. Section 9
says what this means for privacy.

### 4.3. Channels of a Shared Connection

The subsystem MAY be opened on an SSH connection that was established for other purposes, such as
an application protocol in another subsystem. The client is then who it signed in as on that
connection, and the server is authenticated as that connection's server was: the client MUST NOT
open the subsystem on a connection whose host key it has not authenticated as Section 4.1 requires,
even where the other purpose of the connection would tolerate it.


## 5. Server Considerations

### 5.1. Confinement

A login admitted only for DNS MUST NOT be given a shell, `exec`, other subsystems, a
pseudo-terminal, port forwarding or agent forwarding. A key admitted for another subsystem SHOULD
NOT be admitted for DNS by that alone: a server grants each subsystem explicitly.

### 5.2. Limits

- **Channels per connection**: a server MAY limit the number of DNS channels per SSH connection; two
  are enough.
- **Outstanding queries per channel**: a server that holds as many queries of a channel as it allows
  stops reading from that channel. The channel's window then fills, and further queries wait in the
  client, not in the server.
- **Idle timeout**: as for TCP [RFC7766, Section 6.2.3], announced with `edns-tcp-keepalive`.
- **Rate limits per login**, not per source address, which many clients behind NAT share.

### 5.3. Revocation

When a client's key or its grant of the subsystem is withdrawn, the server SHOULD end the client's
DNS channels without waiting for the SSH connection to end.

### 5.4. Serving the Subsystem with an Unmodified DNS Server

Since the channel carries the stream of DNS over TCP, an SSH server can hand the subsystem to a
program that relays it to the TCP port of an unmodified DNS server. Appendix C shows OpenSSH,
`socat` and BIND. What is lost is the identity: the DNS server sees connections from the relay,
which can map logins onto source addresses (Appendix C) but not end open channels when a key is
withdrawn.


## 6. Latency

| | Round trips to the first answer |
|---|---|
| DNS over TLS 1.3, new connection | about 3: TCP, TLS, the query |
| DNS over SSH, new connection | about 7 to 9: TCP, version and key exchange, user authentication, channel, subsystem, the query |
| DNS over SSH, new channel of an open connection | about 3: channel, subsystem, the query |
| Either, on an open channel or connection | 1 |

The handshake is paid once per connection, the subsystem once per channel. A client keeps both open,
as it keeps a connection of DNS over TLS open, so that the steady state costs one round trip per
query.


## 7. Operational Considerations

- **Ports.** The subsystem is served on the port of the SSH server, 22 by default; no port is
  assigned for it. A server that offers SSH only for DNS can listen on another port.
- **Configuration.** A client is configured per server with: the address and port, the login, its
  key, and the host key pins or host certificate authorities of Section 4.1. A URI of the form
  `ssh://<login>@<address>:<port>` with the subsystem implied is a convenient notation; this
  document does not register a URI scheme. For push servers found by Section 3.8, the login, the
  key and the trust anchors or host certificate authorities are configured per zone instead.
- **Key rotation.** A server that changes its host key is pinned with the old and the new key until
  every client has the new pin; an SSH host certificate avoids touching clients at all.


## 8. Security Considerations

### 8.1. Authentication

Host key verification is mandatory (Section 4.1). A client that cannot authenticate the server does
not use it, and falls back neither to another transport of that server nor to unencrypted DNS. A
client configured to tolerate a host key that does not match its pins - for a test bench or a
migration - gives up all authentication of the server: over SSH, unlike TLS, nothing else remains
that names the server.

### 8.2. Algorithms

Clients and servers SHOULD prefer a hybrid post-quantum key exchange such as
`mlkem768x25519-sha256`, Ed25519 or ECDSA P-256 host and user keys, and AEAD ciphers or
encrypt-then-MAC. They MUST implement the strict key exchange of [SSH-STRICT-KEX] and require it
from the peer, which defends against prefix truncation [TERRAPIN].

Compression MUST NOT be used on connections that carry the subsystem: compression of a channel's
stream as a whole makes a query for a name that appeared before shorter, and its length tells an
observer so.

### 8.3. Traffic Analysis

SSH encrypts a message, not its length: the length of an SSH packet, padded to the cipher's block
size and with 4 to 255 octets of random padding [RFC4253, Section 6], still tells roughly how long
the DNS message was, and the length of a name narrows down which name it was. This is why padding
inside DNS is RECOMMENDED (Section 3.5).

### 8.4. What SSH Does Not Authenticate

SSH authenticates the server, not the data it returns. A compromised or misconfigured resolver
answers wrongly over the best channel. DNSSEC [RFC4033] authenticates the data itself. A client
MUST NOT rely on the AD bit of an answer except from a resolver it reaches over a secure channel
[RFC4035, Section 4.9.3]; a channel of DNS over SSH to a server authenticated as Section 4.1
requires is one.

### 8.5. Denial of Service

- A two-octet length bounds a message at 65,535 octets; a server reads no more than it allows per
  channel (Section 5.2) before it allocates.
- An SSH key exchange costs a server about as much as a TLS handshake, once per connection.
- On a shared connection (Section 4.3), DNS fails with everything else on it. One TCP connection
  also means one head-of-line: a lost segment holds up every channel, which DNS over QUIC avoids.
  The channels do not hold each other up at the SSH layer: each has a window of its own.

### 8.6. Downgrade

The transport of a server is configured, not negotiated: nothing switches from SSH to TLS, TCP or
UDP by itself. A client that asks servers over different transports in parallel has the security
of the weakest of them. Likewise, a client that discovers push servers by both SRV services
(Section 3.8) has the security of the weaker of the two authentications it is configured with: an
attacker who suppresses the records of one service gains no more than the other allows.

### 8.7. Confinement

A key admitted for DNS that reaches a shell, a forwarded port or another subsystem turns a name
service into a foothold. Section 5.1 is therefore a MUST.


## 9. Privacy Considerations

### 9.1. Towards Observers

Towards passive observers of the network, nothing is revealed but the server's address, lengths
(Section 8.3) and timing. With a hybrid post-quantum key exchange (Section 8.2), a recording of the
connection does not reveal the queries when it is decrypted later.

### 9.2. Towards the Server

The login identifies the client to the server: this is the intent in a managed network, and the
opposite of anonymous DNS over TLS. A server that does not want to know who asks accepts `none`
(Section 4.2). A server that logs queries per identity holds personal data where a client belongs
to a person: it SHOULD log refusals, policy decisions and errors per identity, and keep a log of
every query only for a stated purpose and a limited time.

### 9.3. Compared with Port Forwarding

DNS through an SSH port forwarding (`direct-tcpip`) is common practice. The resolver behind the
forwarding sees a connection from the SSH server and no identity, and a login that may forward may
forward to anything. The subsystem gives the resolver the identity and confines the login to DNS.


## 10. IANA Considerations

IANA is requested to register the following name in the "Connection Protocol Subsystem Names"
registry of the "Secure Shell (SSH) Protocol Parameters", whose registration procedure is Expert
Review [RFC9519]:

| Subsystem Name | Reference |
|---|---|
| dns | this document |

Until then, implementations use the private name `dns@open.charging.cloud` (Section 3.1).

IANA is further requested to register the following service name in the "Service Name and
Transport Protocol Port Number Registry" [RFC6335], without a port number:

| Field | Value |
|---|---|
| Service Name | dns-push-ssh |
| Transport Protocol | tcp |
| Assignee | the author of this document |
| Contact | the author of this document |
| Description | DNS Push Notifications in the SSH subsystem `dns` |
| Reference | this document, Section 3.8 |
| Port Number | none |

The node name `_tcp` it is used under is registered already in the "Underscored and Globally
Scoped DNS Node Names" registry [RFC8552].


## 11. References

### 11.1. Normative References

- **[RFC1035]** Mockapetris, P., "Domain names - implementation and specification", STD 13,
  RFC 1035, November 1987.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14,
  RFC 2119, March 1997.
- **[RFC2782]** Gulbrandsen, A., Vixie, P., and L. Esibov, "A DNS RR for specifying the location of
  services (DNS SRV)", RFC 2782, February 2000.
- **[RFC4035]** Arends, R., Austein, R., Larson, M., Massey, D., and S. Rose, "Protocol
  Modifications for the DNS Security Extensions", RFC 4035, March 2005.
- **[RFC4251]** Ylonen, T. and C. Lonvick, Ed., "The Secure Shell (SSH) Protocol Architecture",
  RFC 4251, January 2006.
- **[RFC4252]** Ylonen, T. and C. Lonvick, Ed., "The Secure Shell (SSH) Authentication Protocol",
  RFC 4252, January 2006.
- **[RFC4253]** Ylonen, T. and C. Lonvick, Ed., "The Secure Shell (SSH) Transport Layer Protocol",
  RFC 4253, January 2006.
- **[RFC4254]** Ylonen, T. and C. Lonvick, Ed., "The Secure Shell (SSH) Connection Protocol",
  RFC 4254, January 2006.
- **[RFC4255]** Schlyter, J. and W. Griffin, "Using DNS to Securely Publish Secure Shell (SSH) Key
  Fingerprints", RFC 4255, January 2006.
- **[RFC6335]** Cotton, M., Eggert, L., Touch, J., Westerlund, M., and S. Cheshire, "Internet
  Assigned Numbers Authority (IANA) Procedures for the Management of the Service Name and Transport
  Protocol Port Number Registry", BCP 165, RFC 6335, August 2011.
- **[RFC7766]** Dickinson, J., Dickinson, S., Bellis, R., Mankin, A., and D. Wessels, "DNS
  Transport over TCP - Implementation Requirements", RFC 7766, March 2016.
- **[RFC7858]** Hu, Z., Zhu, L., Heidemann, J., Mankin, A., Wessels, D., and P. Hoffman,
  "Specification for DNS over Transport Layer Security (TLS)", RFC 7858, May 2016.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14,
  RFC 8174, May 2017.
- **[RFC8310]** Dickinson, S., Gillmor, D., and T. Reddy, "Usage Profiles for DNS over TLS and DNS
  over DTLS", RFC 8310, March 2018.
- **[RFC8552]** Crocker, D., "Scoped Interpretation of DNS Resource Records through "Underscored"
  Naming of Attribute Leaves", BCP 222, RFC 8552, March 2019.
- **[RFC8765]** Pusateri, T. and S. Cheshire, "DNS Push Notifications", RFC 8765, June 2020.
- **[RFC9519]** Yee, P., "Update to the IANA SSH Protocol Parameters Registry Requirements",
  RFC 9519, January 2024.
- **[SSH-STRICT-KEX]** "SSH Strict KEX extension", Work in Progress, Internet-Draft,
  draft-ietf-sshm-strict-kex.

### 11.2. Informative References

- **[RFC4033]** Arends, R., Austein, R., Larson, M., Massey, D., and S. Rose, "DNS Security
  Introduction and Requirements", RFC 4033, March 2005.
- **[RFC6891]** Damas, J., Graff, M., and P. Vixie, "Extension Mechanisms for DNS (EDNS(0))",
  STD 75, RFC 6891, April 2013.
- **[RFC7828]** Wouters, P., Abley, J., Dickinson, S., and R. Bellis, "The edns-tcp-keepalive EDNS0
  Option", RFC 7828, April 2016.
- **[RFC7830]** Mayrhofer, A., "The EDNS(0) Padding Option", RFC 7830, May 2016.
- **[RFC7871]** Contavalli, C., van der Gaast, W., Lawrence, D., and W. Kumari, "Client Subnet in DNS
  Queries", RFC 7871, May 2016.
- **[RFC7873]** Eastlake 3rd, D. and M. Andrews, "Domain Name System (DNS) Cookies", RFC 7873,
  May 2016.
- **[RFC7942]** Sheffer, Y. and A. Farrel, "Improving Awareness of Running Code: The Implementation
  Status Section", BCP 205, RFC 7942, July 2016.
- **[RFC8467]** Mayrhofer, A., "Padding Policies for Extension Mechanisms for DNS (EDNS(0))",
  RFC 8467, October 2018.
- **[RFC8484]** Hoffman, P. and P. McManus, "DNS Queries over HTTPS (DoH)", RFC 8484, October 2018.
- **[RFC8490]** Bellis, R., Cheshire, S., Dickinson, J., Dickinson, S., Lemon, T., and T. Pusateri,
  "DNS Stateful Operations", RFC 8490, March 2019.
- **[RFC8915]** Franke, D., Sibold, D., Teichel, K., Dansarie, M., and R. Sundblad, "Network Time
  Security for the Network Time Protocol", RFC 8915, September 2020.
- **[RFC9250]** Huitema, C., Dickinson, S., and A. Mankin, "DNS over Dedicated QUIC Connections",
  RFC 9250, May 2022.
- **[TERRAPIN]** Baeumer, F., Brinkmann, M., and J. Schwenk, "Terrapin Attack: Breaking SSH Channel
  Integrity By Sequence Number Manipulation", CVE-2023-48795, <https://terrapin-attack.com>.
- **[DNS-SSH-WP]** Open Charging Technology, "DNS over SSH", white paper (draft),
  <https://github.com/OpenChargingTechnology/Whitepapers/blob/master/SecureDNS/DNS-over-SSH.md>.


## Appendix A. Test Vectors

The DNS messages below were written by a script after [RFC1035] and [RFC7830], sent through
`ssh -s ... dns@open.charging.cloud` to OpenSSH 10.0, relayed by `socat` to BIND 9.20 (Appendix
C), and BIND's answers read back octet for octet ([DNS-SSH-WP], Appendix A). The first two octets
of each block are the length of DNS over TCP, which is all the subsystem adds to a DNS message.

### A.1. Query for `csms.example.org`, Type A

ID `0x0001`, RD set, an OPT record with a UDP payload size of 1232 and a Padding option of 79
octets, which pads the message to 128 octets.

```
0000  00 80 00 01 01 00 00 01 00 00 00 00 00 01 04 63
0010  73 6d 73 07 65 78 61 6d 70 6c 65 03 6f 72 67 00
0020  00 01 00 01 00 00 29 04 d0 00 00 00 00 00 53 00
0030  0c 00 4f 00 00 00 00 00 00 00 00 00 00 00 00 00
0040  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0050  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0060  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0070  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
0080  00 00
```

130 octets: the length `0x0080`, then the 128 octets of the message.

### A.2. Answer to A.1

`csms.example.org. 300 IN A 192.0.2.10`, with an OPT record whose Padding option of 403 octets
pads the message to 468 octets. Flags `0x8500`: QR, AA, RD.

```
0000  01 d4 00 01 85 00 00 01 00 01 00 00 00 01 04 63
0010  73 6d 73 07 65 78 61 6d 70 6c 65 03 6f 72 67 00
0020  00 01 00 01 c0 0c 00 01 00 01 00 00 01 2c 00 04
0030  c0 00 02 0a 00 00 29 04 d0 00 00 00 00 01 97 00
0040  0c 01 93 00 00 00 00 00 00 00 00 00 00 00 00 00
....  zeros up to and including offset 01d5
```

470 octets: the length `0x01d4`, then the 468 octets of the message.

### A.3. Answer to a Query for `nosuch.example.org`, Type A

ID `0x0003`, sent in the same write as A.1 and a query of ID `0x0002` for type AAAA. `NXDOMAIN`,
with the SOA record of the zone, padded to 468 octets.

```
0000  01 d4 00 03 85 03 00 01 00 00 00 01 00 01 06 6e
0010  6f 73 75 63 68 07 65 78 61 6d 70 6c 65 03 6f 72
0020  67 00 00 01 00 01 c0 13 00 06 00 01 00 00 01 2c
0030  00 26 02 6e 73 c0 13 0a 68 6f 73 74 6d 61 73 74
0040  65 72 c0 13 00 00 00 01 00 00 0e 10 00 00 02 58
0050  00 01 51 80 00 00 01 2c 00 00 29 04 d0 00 00 00
0060  00 01 73 00 0c 01 6f 00 00 00 00 00 00 00 00 00
....  zeros up to and including offset 01d5
```

470 octets.

### A.4. The Channel Request

The request of [RFC4254, Section 6.5] for recipient channel 0, with *want reply*, as the payload of
an SSH packet before encryption: message number 98, the channel, `string "subsystem"`,
`boolean TRUE`, `string "dns"`.

```
0000  62 00 00 00 00 00 00 00 09 73 75 62 73 79 73 74
0010  65 6d 01 00 00 00 03 64 6e 73
```

26 octets. With the private name of Section 3.1 the last string is `00 00 00 17` followed by the
23 octets of `dns@open.charging.cloud`, 46 octets in all ([DNS-SSH-WP], Appendix A.4).


## Appendix B. Implementation Status

*Note to the RFC Editor: remove this appendix before publication, as [RFC7942] asks.*

- **Hermod** (GraphDefined GmbH, <https://github.com/Vanaheimr/Hermod>): an SSH stack, a DNS client
  that asks over the subsystem, pipelined on one channel, on an SSH connection of its own or on one
  it is handed and never closes; a DNS server that serves the subsystem on a channel of an SSH
  server with the exit statuses of Section 3.6, and a forwarding request handler. The server
  serves DNS Stateful Operations and DNS Push Notifications in the subsystem (Section 3.7); a push
  client and the discovery of Section 3.8 are in progress. Uses the private name of Section 3.1.
- **WWCP_Node** (<https://github.com/OpenChargingCloud/WWCP_Node>): host key pins and SSH host
  certificate authorities per name server, no trust on first use; a node that serves the
  subsystem to the logins of a station network on its shared SSH listener and forwards their
  queries to its own name servers.
- **DNSConformanceTests** (<https://github.com/Vanaheimr/DNSConformanceTests>): tests of the client
  against a subsystem scripted by the suite, and against OpenSSH, `socat` and BIND (Appendix C).
- **OpenSSH with a relay**: OpenSSH 10.0 with a `Subsystem` line and `socat` in front of BIND 9.20
  served the subsystem unmodified (Appendix C). Any DNS client of DNS over TCP used it through
  `ssh -s`.

No second, independent implementation of the server side exists as of this version.


## Appendix C. DNS over SSH with OpenSSH, socat and BIND

This appendix is informative. It was run on Debian 13 with OpenSSH 10.0p2, `socat` 1.8.0.3 and
BIND 9.20.29 ([DNS-SSH-WP], Appendix B).

`sshd` accepts the subsystem by a `Subsystem` line, and one account holds the keys of all clients,
each with `restrict` and a forced command that connects to BIND from a loopback address of the
client's own, so that BIND can hold a view per client:

```
# sshd_config (excerpt)
Port 2222
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers stations
Subsystem dns /usr/bin/socat STDIO TCP:127.0.0.1:5300

# authorized_keys of the account "stations"
restrict,command="/usr/bin/socat STDIO TCP:127.0.0.1:5300,bind=127.0.1.1" ssh-ed25519 AAAA... cs001
restrict,command="/usr/bin/socat STDIO TCP:127.0.0.1:5300,bind=127.0.1.2" ssh-ed25519 AAAA... cs002
```

`restrict` refuses forwarding and a pseudo-terminal, the forced command runs instead of anything the
client asks to execute, and a subsystem that is not configured is refused by `sshd` before any
forced command. When the client ends its side, `socat` exits with 0, which `sshd` passes on as the
`exit-status` of Section 3.6.

A client of DNS over TCP uses the subsystem through `ssh -s`, with the host key pinned in its
`known_hosts`:

```
exec ssh -i cs001 -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=yes -o UserKnownHostsFile=known_hosts \
         -p 2222 -s stations@192.0.2.53 dns
```

`dig +tcp` and `kdig +tcp +keepopen`, connected through `socat` to this command, got their answers
padded by BIND to 468 octets, the views per client, and the idle timeout BIND announced with
`edns-tcp-keepalive` as the idle timeout of the channel.


## Appendix D. Changes

- **-00** (2026-12-06): first version, from section 3 and chapters 4, 5 and 8 of [DNS-SSH-WP]
  version 0.3, with DNS Stateful Operations and DNS Push Notifications in the channel (Section
  3.7). Amended on 2026-12-07, before submission: the SRV service `_dns-push-ssh._tcp` (Sections
  3.8 and 10), and SSHFP records that the client validated itself as a way to authenticate a host
  key (Section 4.1).


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/). On submission as an Internet-Draft, its text is also contributed under the IETF Trust's Legal Provisions.
