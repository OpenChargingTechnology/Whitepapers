# SSH Host Key Fingerprints in the DNS (SSHFP)

**Version 0.5**, 2026-12-27
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · building blocks in: [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod) (SSHFP records, DNSSEC validation), [OpenChargingCloud/WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node) (SSH clients of every node), [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP Device Model)

Every SSH client of a charging station - its OCPP connection over SSH, its time servers and name
servers over SSH, its SSH peers and its SFTP file servers - believes its server by a host key that
is pinned, or by a host certificate of a pinned SSH certificate authority. Where neither is
configured, the station either refuses the server or, for OCPP connections only, trusts the first
host key it sees (*trust on first use*, TOFU). TOFU leaves a window: whoever answers the first
connection is pinned.

[RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255) lets the operator of a server publish the
fingerprints of its host keys in the DNS, as `SSHFP` records under the server's name. This paper
specifies how a charging station, and every other node built on the same code, looks these records
up before it connects, and adopts a matching one as a host key pin, written into its configuration
as if somebody had typed it. It is a variant of trust on first use: the first key is not believed
because it came first, but because the DNS vouches for it - and only as far as the configuration
says the DNS answer is to be believed.

**Status:** built, as decided in section 10, for every SSH client of a node. The rules, the
lookup and the settings in WWCP_Node 499e13e; time servers, name servers, SSH peers and file
servers in 794ff82; `ssh://` connections in 36cade9; the OCPP Device Model and OCPP 1.6 keys in
WWCP_OCPP 12449fa2 with WWCP_Node 908db20; the pages in WWCP_Node e7722c1; a mismatch under
`Follow` tried again rather than given up (section 6) in WWCP_Node ff8c01a. Station tests in
ChargingStation 8bc02db and 7d345a8; pinned in ChargingStationCLI fae02af, ea78e2f and 1b8087b.
The pages SSH peers and File servers in WWCP_Node de1d68b, in the station's menu in
ChargingStation 9b5fed0, pinned in 8f5b250. Whose AD bit counts at `Resolver` (section 3) in
WWCP_Node c419cae. Hermod brings the SSHFP record, its lookup and the
DNSSEC validator.


## Contents

1. [The record](#1-the-record)
2. [Settings per SSH client](#2-settings-per-ssh-client)
3. [Which answers count: not a back door](#3-which-answers-count-not-a-back-door)
4. [Adopting a pin](#4-adopting-a-pin)
5. [Several servers under one name](#5-several-servers-under-one-name)
6. [Updates](#6-updates)
7. [Where it applies](#7-where-it-applies)
8. [Logging and security events](#8-logging-and-security-events)
9. [Configuration and the OCPP Device Model](#9-configuration-and-the-ocpp-device-model)
10. [Decisions](#10-decisions)
11. [Publishing SSHFP records](#11-publishing-sshfp-records)
12. [Test criteria](#12-test-criteria)
13. [References](#13-references)


## 1. The record

```
csms.example.com.  IN  SSHFP  4 2  1f4c8e...  ; Ed25519, SHA-256
csms.example.com.  IN  SSHFP  3 2  9a03b1...  ; ECDSA,   SHA-256
```

- **Algorithm**: 1 RSA, 2 DSA, 3 ECDSA ([RFC 6594](https://datatracker.ietf.org/doc/html/rfc6594)),
  4 Ed25519 ([RFC 7479](https://datatracker.ietf.org/doc/html/rfc7479)), 6 Ed448
  ([RFC 8709](https://datatracker.ietf.org/doc/html/rfc8709)).
- **Fingerprint type**: 1 SHA-1, 2 SHA-256 ([RFC 6594](https://datatracker.ietf.org/doc/html/rfc6594)).
- **Fingerprint**: the hash of the public key blob as the server sends it in the key exchange.

A type 2 fingerprint is exactly what `ssh-keygen -l` shows as `SHA256:` and 43 characters of
base64. It is therefore a host key pin in the notation every SSH client of the station already
takes, with nothing to convert.

**Only SHA-256 records are adopted.** SHA-1 records are ignored, as MD5 pins are refused everywhere
else ([OCPP over SSH](../SecureConnections/SSH-Transport.md), decision Q3). A host that publishes
SHA-1 records only has, for the station, no SSHFP records.


## 2. Settings per SSH client

Three settings, on every SSH client entry: an OCPP connection over SSH, a time server or name
server reached over SSH, an SSH peer, an SFTP file server.

| Setting | Values | Default | Meaning |
|---------|--------|---------|---------|
| `SSHFP` | `Off`, `Any`, `Resolver`, `DNSSEC` | `DNSSEC` | Whether SSHFP records are looked up, and which answers count (section 3). |
| `SSHFPUpdates` | `Keep`, `Follow`, `FollowAndReport` | `Follow` | What changed records do to a pin adopted from them (section 6). |
| `SSHFPHostKeyPins` | SHA-256 fingerprints | none | The host key pins adopted from SSHFP records, written by the station. |

The pins adopted from SSHFP are kept apart from the pins somebody configured (`HostKeyPins`,
`SSHHostKeyPins`), so that `Follow` replaces only what the DNS brought and never what an admin, the
CSMS or a signed pin set wrote. Both are believed alike.

The setting is per entry, not per node: one host may be fine with an answer over plain UDP inside a
closed network, while another must be signed, and the signature checked by the station itself.


## 3. Which answers count: not a back door

> **Warning.** `SSHFP` decides who may pin the host key of a server: whoever can produce an answer
> that counts. A level weaker than the network deserves hands the authentication of the server to
> anybody who can forge a DNS answer - and with `Follow`, not only once, but at every connection. A
> host key pin is often the *only* check of an SSH server. Choose the level per entry, write down
> why, and prefer `DNSSEC`.

| Level | An answer counts when | Who must be trusted | Use it for |
|-------|-----------------------|---------------------|------------|
| `Off` | never; no lookup is made | - | entries pinned by hand or by the CSMS only |
| `DNSSEC` *(default)* | the station validated it itself, from the IANA root trust anchors down to the SSHFP RRset: `Secure` | the signing zone | everything on the Internet, and every name in a signed private zone |
| `Resolver` | it is `Secure` as above, **or** it carries the AD bit and came from a name server reached over `TLS`, `HTTPS` or `SSH` and believed by a pin, a root CA or an SSH CA of its own | the zone, or the resolver | signed zones behind resolvers that strip the signatures, private zones signed by the resolver's own trust anchors |
| `Any` | any answer, plain UDP included | everybody on the path to the name server | closed networks only, as a replacement for trust on first use: an attacker must forge DNS and answer the connection |

Rules for all levels:

- With `DNSSEC` and `Resolver`, the query asks for signatures (the DO bit), whatever the node's
  `dnssecOK` says.
- The AD bit of a name server counts only under `Resolver`, and only from a name server reached over
  an authenticated, encrypted transport: never from `UDP` or `TCP`, never from a name server that is
  still believed on first use and on probation, never from Multicast DNS.
- The name server has to be believed by what is configured for it on the node: over `TLS` and `HTTPS` by a
  pin of its certificate or root, or by a root CA of the node's own; over `SSH` by a pinned host key or an
  SSH CA - on a shared connection, by those of the SSH peer. A mismatch that is only recorded or
  accepted (`OnPinMismatch`) does not make its AD bit count: over `SSH`, that is whoever answered. Nor
  does a root the machine came with, which vouches for every name server there is, nor a host key
  adopted from SSHFP records: what the DNS vouched for does not vouch for more of the DNS.
- An answer that does not count is treated as **no answer**: nothing is adopted, and the entry goes
  on as if `SSHFP` were `Off` - trust on first use where it is configured, otherwise refusal.
- `Bogus` (signatures that fail) is no answer either, and is written to the security log.
- A server dialled by an IP address has no name, and no SSHFP records. A name under `.local` is
  never looked up: Multicast DNS cannot be signed, and a connection to such a host keeps trust on first use by asking an admin.
  Nor are `localhost`, `invalid` and the names below them: no name server answers for them
  (RFC 6761, sections 6.3 and 6.4).
- An entry that pins nothing, has no CA and no trust on first use is accepted, and dialled, only where
  SSHFP records can name its server's key: a level other than `Off`, and a name - for an `ssh://`
  connection, pins adopted before as well. Dialled by an address, by `localhost`, under `.invalid`
  or under `.local`, it is refused when it is saved
  (time servers, name servers, SSH peers, file servers) or before anything is tried (`ssh://`
  connections), with a sentence that says to pin a key, look up SSHFP records, or trust on first use.


## 4. Adopting a pin

The order in which a server is believed does not change; SSHFP slots in before trust on first use:

1. **Pins and CAs configured** (`HostKeyPins`/`SSHHostKeyPins`, `HostCAs`/`SSHHostCAs`): believed
   by them, and SSHFP is not looked up at all. A configured pin always wins over the DNS. A signed
   pin set that arrives for a connection replaces its configured pins and leaves
   `SSHFPHostKeyPins` alone - which from then on are not consulted, since configured pins exist.
2. **Pins adopted from SSHFP** (`SSHFPHostKeyPins`): believed by them like configured pins;
   `OnPinMismatch` applies to them as it does to every pin.
3. **SSHFP records that count**, where nothing of 1 and 2 is there yet: looked up **before the
   connection is made**, and matched against the key the server shows in the key exchange.
4. **Trust on first use**, where the entry has it and step 3 brought no answer that counts.
5. Otherwise the server is refused.

In step 3:

- **A match** is adopted: the fingerprint of the key the server showed - only that one, see
  section 5 - goes into `SSHFPHostKeyPins` and into the configuration file, and the connection goes
  on. It is not on probation: unlike a key learned on first use, it was vouched for.
- **Records that count, but none matching** are a pin mismatch: the server is refused, or recorded or
  accepted as `OnPinMismatch` says - never handed to trust on first use. Records that exist and say
  "not this key" are an answer.
- **A key learned on first use and on probation** is confirmed by a matching record that counts: it
  moves to `SSHFPHostKeyPins` and its probation ends.

A password is never sent to a server that is believed by nothing but `Any`, for the same reason a
mismatch is never tolerated where a password may be sent: an unauthenticated server is whoever
answered.


## 5. Several servers under one name

RFC 4255 has no port and no service label: the SSHFP records hang directly under the host name, and
every SSH server reached under that name, on whatever port, is matched against all of them. OpenSSH
(`VerifyHostKeyDNS`) does the same. Two servers on one host with different host keys - OpenSSH on
port 22, the node's own listener on port 2222 - must both be published under the same name, and
each is then believed with the key of the other as well.

Two rules keep this apart:

1. **One name per service** (operators). Give every SSH service with a host key of its own a DNS name
   of its own, with its own SSHFP records, even where all of them point to the same address:
   `ntske.lc.example.com`, `ocpp.lc.example.com`, `sftp.lc.example.com`. The station looks up the
   records of the name it dials, so separate names keep the keys apart. Where several services share
   one listener and one host key - the subsystems `ntske`, `dns` and `ocpp` on the shared SSH listener
   of a node - one name is enough.
2. **Only the record that matched is adopted** (stations). The lookup is made before the connection,
   but the pin is written at the key exchange, and it is the fingerprint of the key the server
   actually showed - not the whole set of records. From then on the entry is bound to that server; a
   second server under the same name can be mistaken for it only at the very first connection, as
   with trust on first use. The same holds when `Follow` looks the records up again (section 6).

Port-specific labels (e.g. `_2222._ssh.host`, after the model of TLSA) are not used: no standard
defines them, and neither OpenSSH nor DNS tooling knows them.


## 6. Updates

A server's host key changes: rotated, the server reinstalled, a new key algorithm. With a pin
adopted from SSHFP, `SSHFPUpdates` says what happens:

| Value | On a host key that matches no adopted pin |
|-------|-------------------------------------------|
| `Keep` | Nothing is looked up. The adopted pin is fixed like a configured one; the mismatch is handled by `OnPinMismatch`, and only an admin or the CSMS changes the pin (clearing `SSHFPHostKeyPins` makes the next connection adopt anew). |
| `Follow` *(default)* | The records are looked up again. Where an answer that counts names the key now shown, it replaces the adopted pins, and the change goes into the metrological log. |
| `FollowAndReport` | As `Follow`, and the change is reported to the CSMS as a security event (section 8). |

At `Any` and `Resolver`, whoever can forge an answer could re-pin a server at every connection, not
only at the first. `Follow` is allowed there all the same, but **every pin replaced from an answer
that counted only at `Any` or `Resolver` is reported to the CSMS**, as under `FollowAndReport`.

Under `Follow` and `FollowAndReport` the records are looked up before every connection and again on
a mismatch, and:

- **Only adopted pins are replaced** (`SSHFPHostKeyPins`); configured pins and CAs are never touched;
  where any exist, SSHFP is not looked up in the first place (section 4).
- **Only the record that matches the key shown is adopted** (section 5, rule 2).
- **Nothing is ever removed by silence**: an answer that is missing, failed, `Bogus`, or does not count
  at the entry's level leaves the adopted pins as they are. Withdrawing records from the DNS does not
  unpin a server; an attacker who suppresses answers cannot either.
- **Records that count, but none of them the key shown**: a pin mismatch, as in section 4.
- A changed record set whose adopted key is still among the records changes nothing.
- **A mismatch is no final answer.** A server whose key was rotated shows the new key before its new
  records have reached every name server and cache - for as long as the TTL of the old ones. An
  `ssh://` connection refused by the SSHFP rules is therefore not given up: it keeps trying with
  its back-off, looks the records up again before every attempt, and adopts the key as soon as
  records that count name it. Nothing is signed in until then, and the refusal is told once per
  key shown (section 8), not at every attempt. Time servers, name servers, SSH peers and file
  servers look the records up before every connection anyway, and try again when they are next
  needed. Under `Keep`, and where a password would go to a server that only an answer at `Any`
  vouches for (section 4), a refusal stays final.


## 7. Where it applies

To every SSH client of every node built on WWCP_Node: charging stations, Local Controllers, energy
meters, vehicles.

| Client | Paper | Configured pins and CAs |
|--------|-------|-------------------------|
| OCPP connection over SSH (`ssh://`) | [OCPP over SSH](../SecureConnections/SSH-Transport.md) | `SSHClientController.HostKeyPins` (with `@cert-authority` entries) |
| Time server, NTS-KE over SSH | [NTS over SSH](../SecureTimeSync/NTS-over-SSH.md) | `NTPClientController.SSHHostKeyPins`, `SSHHostCAs` |
| Name server over SSH | [DNS over SSH](DNS-over-SSH.md) | `DNSServerController.SSHHostKeyPins`, `SSHHostCAs` |
| SSH peer, SFTP file server | [SFTP File Transfers](../SFTP-FileTransfers/README.md) | `SSHPeerController` |

Until now only OCPP connections had trust on first use; the other clients knew pins and CAs only.
SSHFP gives them all the same way to start without a pin.

**Name servers over SSH.** The SSHFP records of a name server are looked up through the *other* name
servers of the node that are already believed - never through the name server itself, whose answer
about its own key would prove nothing. A node whose only name server is reached over SSH cannot
use SSHFP for it, and needs a pin.

**Shared connections.** A time server or name server that shares the node's SSH connection to an SSH
peer (`SSHConnection` `Shared`) has no host key of its own: SSHFP applies to the SSH peer, not to the
server.


## 8. Logging and security events

| Event | Metrological log | Security log | Security event to the CSMS |
|-------|------------------|--------------|----------------------------|
| A pin adopted from SSHFP for the first time | yes | yes | - |
| An adopted pin replaced under `Follow` | yes | yes | - |
| An adopted pin replaced under `FollowAndReport` | yes | yes | yes |
| Records that count, none matching | - | yes | the existing `Invalid…HostKey` of the client, as for every pin mismatch |
| A `Bogus` answer | - | yes | - |

Every entry names the client, the host name looked up, the level the answer counted at
(`DNSSEC`, `Resolver` or `Any`), the name server that answered, and the fingerprints before and
after. A change of the three settings themselves goes into the metrological log by whoever made it,
as every change of host keys or CAs does.

The security event of a replaced pin is one per kind of client, after the names the clients report
host key changes with already, with `techInfo` `SSHFP <level> <old> -> <new>`:

| Client | Security event |
|--------|----------------|
| OCPP connection over SSH | `CsmsHostKeyChanged` |
| Time server | `TimeServerHostKeyChanged` |
| Name server | `NameServerHostKeyChanged` |
| SFTP file server | `FileServerHostKeyChanged` |
| SSH peer | `SSHPeerHostKeyChanged` |

A pin replaced from an answer that counted only at `Any` or `Resolver` is always reported, as under
`FollowAndReport`, whatever `SSHFPUpdates` says (section 6).


## 9. Configuration and the OCPP Device Model

**Configuration file.** In every `ssh` object of a time or name server, of an SSH peer and of a file
server, and in an `ssh://` connection:

```json
"ssh": {
  "hostKeyPins":       [],
  "hostCAs":           [],
  "sshfp":             "dnssec",
  "sshfpUpdates":      "follow",
  "sshfpHostKeyPins":  [ "SHA256:N09YbIseXi6qHT4L2l3MQ1bXfYFg8SSZmtmYTdOfsUI" ]
}
```

In an `ssh://` connection the three stand beside `sshHostKey` and `sshTrustOnFirstUse`, not in an
`ssh` object of their own, and the connections API takes them under the same names.

`sshfp` and `sshfpUpdates` are written only where they differ from the default; an entry that says
nothing looks up SSHFP at the level `DNSSEC` and follows updates. This holds for entries written
before as well: an `ssh://` connection without pins and without trust on first use, refused until
now, adopts from signed records after the update - and the first adoption is logged as in
section 8, so nothing changes unseen.

**Saving.** A page or a tool that saves an entry without `sshfpHostKeyPins` keeps the pins adopted
from SSHFP - it may know nothing of them, and they may have been adopted while it was open. Only an
entry that says `sshfpHostKeyPins` sets them, and `[]` or `null` clears them. An `ssh://`
connection that is saved with another host or port forgets them: the key was shown by the server at
that host and port, and SSHFP has no port. Writing an adopted pin is no change of how a connection
is made: a connection that is up stays up, and so does the time or name server that showed the key.
Changing `sshfp`, `sshfpUpdates`, or the adopted pins by hand is one, as for every other pin.

**Lookups.** For an `ssh://` connection the records are looked up before the node dials it, and
again after every drop, so that the client coming back by itself judges by records not older than
the drop. A connection test, and the dry run of a name server configuration, look nothing up: a
test believes the first key shown and writes nothing down.

**OCPP 2.x Device Model.** Three variables in each instance of the component that holds the
client's pins:

| Variable | Mutability | Values |
|----------|------------|--------|
| `SSHFP` | ReadWrite | OptionList `Off,Any,Resolver,DNSSEC` |
| `SSHFPUpdates` | ReadWrite | OptionList `Keep,Follow,FollowAndReport` |
| `SSHFPHostKeyPins` | ReadWrite | Comma separated SHA-256 fingerprints, as `HostKeyPins`; written by the station, `""` clears them so that the next connection adopts anew; any other value written is refused - adopted pins come from the DNS, configured ones go into `HostKeyPins`/`SSHHostKeyPins` |

in `SSHClientController`, `NTPClientController`, `DNSServerController` and `SSHPeerController`.
`SSHFP` set to `Any` or `Resolver` by the CSMS is accepted, and goes into the metrological log like
every other change.

- A change of anything else of a server or a peer keeps the three: the Device Model writes the
  entry anew, and what it says of SSHFP, and the pins adopted meanwhile, go with it.
- A server over SSH on a connection of its own that pins nothing and has no CA is taken where
  `SSHFP` is not `Off` and its address is a name that can have records (section 3), and refused
  with `InvalidSSHHostKeyConfig` otherwise - also when `SSHFP` is set to `Off` for it.
- Where SSH does not apply - another mode or transport, a shared connection - the three are refused
  as the other SSH variables of the component are; `DNSServerController` takes their defaults
  there, so that a list of OCPP 1.6 can name every server.
- Another `Address` of an SSH peer clears its adopted pins: they were the keys of the host before.
- In `SSHClientController` the three are taken as `TrustOnFirstUse`, `OnPinMismatch` and
  `ProbationTime` are: from a signed pin set, within the time window of its signature.

**OCPP 1.6.** The keys follow the scheme of each paper:

| Client | Keys |
|--------|------|
| Time server | `ntske.<group>.sshfp` and `ntske.<group>.sshfpUpdates`, lists per server as `sshPorts`; `ntske.<group>.sshfpHostKeyPins.`*n* |
| Name server | `dns.sshfp` and `dns.sshfpUpdates`, lists per server whose empty or missing entry is the default; `dns.sshfpHostKeyPins.`*n* |
| SSH peer, file server | `sshPeer.<name>.sshfp`, `.sshfpUpdates`, `.sshfpHostKeyPins` |

The adopted pins are cleared by an empty value, as in 2.x. An SSH peer may be added by the `url`
of a name alone, without pins after the `#`: its SSHFP records then name its host key at the level
`DNSSEC`. An `ssh://` connection has no keys of OCPP 1.6 for any of its host key settings.

**Pages.** The shared SSH fieldset of the NTS and DNS pages, the SSH dialog of the Connections page
and the dialog of the SSH peers page - a file server is an SSH peer - show the level as a choice,
with the warning of section 3 next to `Any` and `Resolver`, the update mode, and the adopted pins
read-only with a button to clear them.


## 10. Decisions

Taken by Achim Friedland on 2026-12-10:

1. **A switch on every SSH client** of every kind of node, looking up SSHFP records before the
   connection is made; a matching answer counts like a pinned host key and is written into the
   configuration - a variant of trust on first use.
2. **The level is a setting per entry**: `Off`, `Any`, `Resolver`, `DNSSEC` - some hosts are fine over
   UDP, others must be signed and checked by the node itself. Documented prominently so that it
   cannot become a back door (section 3).
3. **Default on, at the level `DNSSEC`.**
4. **Updates** `Keep`, `Follow`, `FollowAndReport`; `Follow` writes the metrological log,
   `FollowAndReport` also reports to the CSMS. **Default `Follow`.** Looked up again before every
   connection and on a mismatch; missing, failed or insecure answers never remove a pin.
5. **`Follow` replaces only pins adopted from SSHFP**; configured pins, pin sets and CAs stay.
6. **All SSH clients**: OCPP connections, time and name servers over SSH, SSH peers, SFTP file
   servers. Order: pins and CAs, then SSHFP, then trust on first use.
7. **Several servers under one name** (section 5): one name per service as operator guidance, and only
   the record matching the key shown is adopted. Port-specific labels are not used.
8. **`Any` and `Resolver` with `Follow`** are allowed, but every pin replaced from such an answer is
   reported to the CSMS, whatever `SSHFPUpdates` says (Q1 of version 0.1).
9. **Entries written before** are read with the defaults: SSHFP at `DNSSEC`, `Follow`; the first
   adoption is logged (Q2).
10. **Security events** one per kind of client: `CsmsHostKeyChanged`, `TimeServerHostKeyChanged`,
    `NameServerHostKeyChanged`, `FileServerHostKeyChanged`, `SSHPeerHostKeyChanged`, with
    `techInfo` `SSHFP <level> <old> -> <new>` (Q3).
11. **Signed pin sets** leave `SSHFPHostKeyPins` alone; with configured pins in place, SSHFP is no
    longer looked up for that connection (Q4).

Taken by Achim Friedland on 2026-12-11:

12. **A mismatch under `Follow` is no final answer** for an `ssh://` connection: it keeps trying with
    its back-off, looks the records up again before every attempt, and adopts the key once records
    that count name it; the refusal is told once per key shown. `Keep` and configured pins stay
    final (section 6).


## 11. Publishing SSHFP records

- `ssh-keygen -r <name>` prints the records of a server's host keys; publish the type 2 (SHA-256)
  lines, and drop the type 1 lines.
- Sign the zone. Without DNSSEC, the records count only at `Any`.
- One name per SSH service with a host key of its own (section 5).
- Publish the new key's record before the server shows it, and withdraw the old one only after the
  stations followed - with `Follow`, every station adopts the new key at its next connection. A
  station that meets the new key before its record reaches it keeps trying until it does (section 6).
- Short TTLs make a rotation take effect sooner; validation by the station does not depend on them.


## 12. Test criteria

1. An entry without pins, `SSHFP` `DNSSEC`, a signed matching record: the server is believed, its
   fingerprint is in `SSHFPHostKeyPins` and in the configuration file, and the metrological log names
   the adoption.
2. The same record unsigned: nothing is adopted; the entry refuses, or trusts on first use where it
   is configured.
3. The same record unsigned, from a pinned DoT name server with the AD bit: adopted at `Resolver`, not
   at `DNSSEC`.
4. A record over plain UDP: adopted at `Any` only.
5. Records that count, none matching the key shown: refused, `Invalid…HostKey` reported; trust on
   first use is not tried.
6. Two records under one name, two servers on two ports: each entry adopts only the key of its own
   server.
7. `Follow`: the server shows a new key and the signed records name it - the adopted pin is replaced
   and logged; under `FollowAndReport` the CSMS gets the security event.
8. `Keep`: the same - refused, the adopted pin unchanged.
9. The records disappear, or the lookup fails: the adopted pin stays, the server is still believed.
10. An entry with a configured pin: no SSHFP query is made.
11. A name server over SSH: its records are asked through another name server, never through itself.
12. A SHA-1 record only: nothing is adopted.
13. `Follow` at `Any`: a replaced pin is reported to the CSMS although `SSHFPUpdates` is `Follow`.
14. A signed pin set arrives for a connection with adopted pins: the configured pins are believed, no
    SSHFP query is made, `SSHFPHostKeyPins` is unchanged.
15. `Follow`: the server shows a new key before its records name it - refused, the connection is not
    given up, the refusal is told once; once the records name the key, the next attempt adopts it.
    Under `Keep` the refusal is final.
16. The record of criterion 3 with the AD bit from a name server over TLS or SSH whose mismatch is only
    recorded or accepted, that only a root of the machine vouches for, or whose host key was adopted
    from SSHFP: not adopted at `Resolver`.


## 13. References

- [RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255): Using DNS to Securely Publish Secure Shell (SSH) Key Fingerprints
- [RFC 6594](https://datatracker.ietf.org/doc/html/rfc6594): Use of the SHA-256 Algorithm with RSA, DSA, and ECDSA in SSHFP Resource Records
- [RFC 7479](https://datatracker.ietf.org/doc/html/rfc7479): Using Ed25519 in SSHFP Resource Records
- [RFC 8709](https://datatracker.ietf.org/doc/html/rfc8709): Ed25519 and Ed448 Public Key Algorithms for the Secure Shell (SSH) Protocol
- [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033), [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034), [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035): DNS Security Introduction and Requirements, Resource Records, Protocol Modifications
- [Secure Name Resolution for OCPP](README.md), [DNS over SSH](DNS-over-SSH.md), [DNS Client Configuration](DNSClientConfiguration.md)
- [OCPP over SSH](../SecureConnections/SSH-Transport.md), [NTS over SSH](../SecureTimeSync/NTS-over-SSH.md), [SFTP File Transfers](../SFTP-FileTransfers/README.md)
