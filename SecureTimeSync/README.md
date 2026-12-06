White Paper

# Secure Time Synchronization for OCPP

This white paper offers a technical guide for configuring electric vehicle (EV) charging stations compliant with [Open Charge Point Protocol (OCPP)](https://openchargealliance.org/protocols/open-charge-point-protocol/) v1.6 (+ [Security Whitepaper Edition 3+](https://openchargealliance.org/whitepapers/)) and OCPP v2.x to enable secure and accurate time synchronization — an essential requirement for compliance with emerging time-based and dynamic tariff regulations. Two implementation strategies are detailed:
- **Direct NTS Integration**: Direct synchronization with legal [Network Time Security (NTS)](https://datatracker.ietf.org/doc/html/rfc8915) servers, such as those operated by Germany’s National Metrology Institute, using Network Time Security Key Establishment (NTS-KE) and Network Time Security (NTS) protected Network Time Protocol (NTPv4). This approach supports multiple prioritized time sources with parallel querying to ensure high performance and resilience.
- **NTP-over-TLS via SMGW**: Technical Guideline [TR-03109-1](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Smart-metering/Smart-Meter-Gateway/TechnRichtlinie/TR_03109-1_node.html) of the [German Federal Office for Information Security](https://www.bsi.bund.de) outlines a Germany-specific option for using NTP-over-TLS in combination with a local Smart Meter Gateway (SMGW). As SMGWs already provide legal time based on operational security, this approach is suitable for existing smart metering infrastructures, but comes with technical and legal limitations.

The paper also includes operational guidance on configuring internal network components—such as firewalls, NAT, and IP addressing—for secure backend communication within Charge Point Operator (CPO) environments. It concludes with test criteria and recommended parameters for validating the correct and compliant implementation of time synchronization mechanisms.
<!--  -->
<!--  -->
## 1. Introduction

Precise and secure time synchronization is vital for electric vehicle (EV) charging stations to ensure accurate transaction logging, reliable billing, and adherence to regulatory mandates, particularly with the rise of ***time-based*** and ***dynamic charging tariffs***. The Open Charge Point Protocol (OCPP) v1.6 (+ Security Whitepaper Edition 3+) and OCPP v2.x facilitate communication between charging stations and Charging Station Management Systems (CSMS), relying on consistent timekeeping for secure operations, such as validating TLS certificates, scheduling smart charging profiles and billing. Traditionally, OCPP heartbeats and the [Network Time Protocol (NTP)](https://datatracker.ietf.org/doc/html/rfc5905) have been employed for time synchronization. However, OCPP heartbeats lack the precision required for high-latency mobile networks, and NTP’s inherent lack of security exposes it to vulnerabilities like [man-in-the-middle (MITM)](https://en.wikipedia.org/wiki/Man-in-the-middle_attack) attacks. Securing NTP with [Virtual Private Networks (VPNs)](https://en.wikipedia.org/wiki/Virtual_private_network) or [Datagram Transport Layer Security (DTLS)](https://www.rfc-editor.org/rfc/rfc9147) introduces additional latency and jitter, which can significantly degrade time precision for time-sensitive applications.

Network Time Security (NTS), as defined in [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915), addresses these shortcomings by providing authenticated and encrypted time synchronization with minimal delay, making it an ideal solution for modern EV charging infrastructure. NTS combines NTS Key Establishment (NTS-KE) for secure key exchange with NTS-protected NTP for robust time queries, ensuring both security and accuracy. This white paper provides a comprehensive guide for configuring OCPP v1.6 and v2.x compliant charging stations to implement NTS, enabling Charge Point Operators (CPOs) to meet emerging regulatory requirements, such as those for time-based and dynamic tariffs in markets. It details the setup of NTS-KE and NTS-protected NTP, including support for multiple prioritized servers with parallel querying to optimize performance and reliability.

The use of [AEAD symmetric authenticated encryption](https://en.wikipedia.org/wiki/Authenticated_encryption) complicates the authenticity gurantees of NTS responses, as local attackers with access to the server-to-client crypto keys could still fake responses. An optional extension is presented to add a digital signature to a second NTS response (section 2.3). This does not disturb the normal time synchronization and provides a ***digital signed proof*** that can be added to the secure metrological log book whenever a larger time discrepancy was detected and corrected.

When multiple charging stations are colocated at a single charging location, maintaining a consistent time across all units may be more critical — such as for load balancing applications — than strict synchronization with legal time sources. To address this, we also present an approach where **OCPP Local Controllers** act as *"auxiliary NTS servers"*. This setup enables charging stations to maintain a highly consistent shared time reference, while still receiving cryptographic proofs that the legal time source does not significantly deviate, even if precise alignment is not guaranteed.

Additionally, the paper includes a comprehensive **operational guide** tailored for network operators, detailing precise configurations required to support secure and reliable time synchronization within private IP network environments commonly found in Charge Point Operator (CPO) backends. This includes explicit recommendations for firewall rules, port allowances, and protocol whitelisting necessary to enable outbound communication with public NTS time sources, while preserving network segmentation and security. Special attention is given to handling stateful firewalls and connection tracking mechanisms, which can interfere with NTS session establishment or unexpected NTP packet sizes if improperly configured.

An alternative approach centers on integrating charging infrastructure with a local Smart Meter Gateway (SMGW) using NTP-over-TLS. This method is particularly relevant within the German regulatory framework, where compliance with the Mess- und Eichrecht (calibration law) requires metrologically traceable and verifiable time sources. By leveraging the SMGW — which already synchronizes time via operationally trusted channels and is subject to strict regulatory controls — charging stations can obtain a secure and regulation-compliant time reference without needing direct access to public NTS servers. However, this approach comes with certain limitations. First, it introduces a single-point-of-failure by making the system dependent on the availability and correct configuration of a single SMGW, which may not be practical in heterogeneous or non-residential deployment scenarios. Second, it imposes additional legal restrictions on how the system can be used.

Why time has to be treated as legal evidence, why a charging station must rather refuse time than accept wrong time, and what a provider of legal time should publish for its clients is the subject of the companion white paper [Critical Legal Time Services](../CriticalLegalTimeServices/README.md). This paper is its counterpart on the side of the charging station: how the requirements found there are configured via OCPP.

The paper concludes with recommended testing parameters to validate these configurations, ensuring robust and compliant time synchronization.


## 2. Network Time Security Process Flow

Network Time Security (NTS), as specified in [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915), enhances the Network Time Protocol (NTP) by adding authentication and encryption, ensuring secure and accurate time synchronization with minimal latency which is not possible with normal TLS connections (TCP+TLS handshakes) or digital signatures using asymmetric cryptography (UDP+DTLS). NTS operates in two distinct phases: the NTS Key Establishment (NTS-KE) phase, which securely negotiates cryptographic keys over TLS-protected TCP connections, and the NTS-protected NTP phase, which uses these keys to secure classical time synchronization NTPv4 queries over UDP. This section outlines the NTS-KE request and response process, the NTS-protected NTP request and response, and how the client processes the results, providing a clear understanding of NTS’s operational mechanics.

### 2.1 NTS Key Establishment (NTS-KE) Phase

The NTS-KE phase establishes a secure channel to derive cryptographic keys and parameters for the subsequent NTP communication. This phase uses TLS 1.3 (or higher) over TCP port 4460 to ensure confidentiality and authenticity.


#### NTS-KE Request:
The client, an OCPP Charging Station or an OCPP Local Controller, initiates a TLS v1.3 connection to the NTS-KE server and ensures the server’s identity by validating its certificate, mitigating MITM risks. Which root certification authorities (root CAs) are used to validate the server certificate is a configuration option. For security reasons this should not be the entire World Wide Web root CA bundle used within web browsers.

Then the client sends an NTS-KE request message, which includes:
- The protocols it wants keys for, NTPv4 and, where it is configured to, NTPv5 (NTS Next Protocol Negotiation, `Versions`, section 3.2.4).
- Supported cryptographic algorithms (e.g., AES-SIV-CMAC for message authentication).
- Optionally the NTP server and port it would prefer (NTPv4 Server Negotiation and NTPv4 Port Negotiation, [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915) §4.1.7 and §4.1.8).
- Optional parameters, such as a request for an additional digital signed NTP response.

The NTS-KE request carries no nonce. Protection against replay belongs to the NTS-protected NTP phase, where every request carries a Unique Identifier extension field (RFC 8915 §5.3).

#### Key Derivation
A set of cryptographic keys for Client-to-Server (C2S) and Server-to-Client (S2C) encryption will be derived from the key material of the TLS connection and later be used to encrypt and authenticate the NTP communication via an [Authenticated Encryption with Associated Data (AEAD)](https://en.wikipedia.org/wiki/Authenticated_encryption#Authenticated_encryption_with_associated_data_(AEAD)) algorithm. This method is based on TLS 1.3 exporter mechanism, as defined in [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446), using `EXPORTER-network-time-security` as constant. The keys for NTPv5 are derived as those for NTPv4, with the Protocol ID `0` in the exporter context: the NTPv5 draft does not say otherwise, and chrony-ntp5, the implementation of one of its authors, derives them so.

Some NTS-KE servers also support a non-standardized way to generate both keys at the server and include them in the NTS-KE response. Supporting this feature can be an option for TLS libraries that do not support the key-exporter functions.


#### NTS-KE Response:
The server responds with:
- Confirmation of the selected cryptographic algorithm.
- The protocols the cookies may be used for, a subset of those the client asked for. Where these are several, the client chooses (section 3.2.4).
- Multiple opaque NTS-KE cookies, which encapsulates server state as the NTS-KE server discards all state after the TLS session closes and all further communication
relies purely on the client to store cookies containing key material or references to it.
- The NTS client stores these cookies within a secure storage.

The NTS-KE response may also name the NTP server and port that will accept the cookies (NTPv4 Server Negotiation and NTPv4 Port Negotiation records, RFC 8915 §4.1.7 and §4.1.8). Both records are part of the standard. Without them, the client uses the NTP service at the address of the NTS-KE server, on port 123.
 

### 2.2 NTS-Protected NTP Phase

The NTS-protected NTP phase uses the keys and cookies obtained from NTS-KE to secure time synchronization queries over UDP port 123, maintaining low latency.


#### NTS-Protected NTP Request

The client sends an NTP packet to the specified NTP server, augmented with NTS extensions:
- The packet includes a standard NTPv4 header with timestamp fields, or the NTPv5 header where NTPv5 was agreed on. The NTS extension fields are the same for both.
- An unique identifier extensions to prevent replay attacks.
- An NTS cookie, which allows the server to retrieve session state without maintaining per-client data.
- An NTS authenticator extension, using the C2S key to compute a message authentication code (MAC) via authenticated encryption (e.g., AES-SIV-CMAC).


#### NTS-Protected NTP Response

The server verifies the cookie and the AEAD MAC, ensuring the request’s authenticity and integrity and responds with:
- A standard NTPv4 response containing timestamps (origin, receive, transmit, and reference).
- A new cookie to replace the used one, ensuring continued stateless operation.
- An NTS authenticator extension, using the S2C key to authenticate the response.


#### Client Processing of NTS Results

Upon receiving the NTS-protected NTP response, the client performs several steps to validate and utilize the time data:
- Authentication: The client verifies the response’s MAC using the S2C key, ensuring the response originates from the trusted server and has not been altered.
- Timestamp Extraction: If authenticated, the client extracts the timestamps to calculate the network delay and clock offset. The standard NTP algorithm
computes the round-trip time and adjusts the local clock based on the server’s reference time.
- Cookie Management: The client stores the new cookie from the response, using it for subsequent NTS requests to maintain session continuity without
repeated NTS-KE negotiations.
- Clock Adjustment: The client applies the calculated offset to its local clock, either gradually (slewing) for small corrections or immediately (stepping) for large discrepancies, depending on configuration (e.g., Chrony’s makestep setting).

**Error Handling**: If the response fails authentication or contains invalid data (e.g., high jitter or stratum), the client discards it and may query another server from its configured pool, leveraging prioritized parallel querying for reliability.

**Setting or Verifying the Clock**: A charging station may also leave the discipline of its clock to the operating system, e.g. to chrony (section 3.4), and use NTS only to *verify* it. At every check it then measures the offset of its own clock against the servers of a group and decides whether its time is legal time (section 3.2.3), without setting the clock itself. This is an admissible variant of the process above, and a well auditable one: the metrological log records not what the clock was set to, but how far the clock was from the legal time sources, measured with authenticated responses. The thresholds below then apply to the measured offset instead of to a correction. *Reference implementation*: verifies; the clock is set by the operating system. An offset of at least the threshold below, 5 seconds unless configured otherwise, is reported once, and again only after a check has found the clock closer: an offset that persists until the operating system corrects the clock is the same offset. An empty threshold reports none.

**Logging and Compliance**: For OCPP charging stations, the client logs synchronization events (e.g., successful updates or failures) to support regulatory audits, particularly for time-based or dynamic tariffs requiring traceable time sources. Three quantities must be kept apart:
- The **correction** of the station's clock or, where the clock is only verified, its measured **offset**. One equal to or greater than a threshold (e.g. 5 seconds) shall be logged as a security critical event and appended to the metrological log book. In OCPP v2.x this threshold is the standard variable `ClockCtrlr.TimeAdjustmentReportingThreshold`, and such a correction or offset is reported as the security event `SettingSystemTime` (sections 3.2.1 and 3.2.6).
- The **spread** between the servers of a group in one round: how far their answers are apart (`MaxDeviation`, section 3.2.3). A spread equal to or greater than `MaxDeviation` is always recorded, and it decides whether the round has a time at all: only when a majority of the answers still agree within it.
- The **tolerance**: how far the station's own clock may be from the time of the legal group and still count as legal time (`LegalTimeTolerance`, section 3.2.3).

**Notes**
- On 8 February 2036 the NTP era 1 begins. Converting NTP timestamps into system time and back needs particular care then.
- On 19 January 2038 at 03:14:08 UTC, implementations that count seconds in signed 32 bit integers overflow.
- Where leap second announcements are evaluated when converting into system time, the synchronization with the system time needs particular care.
- [RFC 5905](https://datatracker.ietf.org/doc/html/rfc5905) Appendix A.5.1 and A.5.1.1 give hints on checking received messages for plausibility before they are used for time synchronization.


### 2.3 Signed Responses

The NTS authenticator of a response is computed with a symmetric key, which the client holds as well as the server. It proves to the client that the response is the server's, and proves nothing to anybody else: the client could have computed it itself. A response that is to be shown to a third party, e.g. in the secure metrological log book (section 4), therefore carries a digital signature of the server in addition. This is an extension to RFC 8915.

#### Public Keys

In its NTS-KE request the client asks for the public keys of the server. The NTS-KE response then carries one record per key, each with:
- the **id** of the key, 1 to 65535, by which requests and signatures name it,
- the **public key** itself, its **elliptic curve** and its **signature algorithm**,
- optionally the time from which the key is valid (*notBefore*) and the time until which it is valid (*notAfter*).

The keys come over the authenticated key exchange. This is what binds them to the server that was asked, and a client SHALL check a signature against these keys and no others.

#### Request and Second Response

In its NTS-protected NTP request the client asks for a signed response, and names the key it wants it signed with by its id. The id 0 asks for no key in particular and leaves the choice to the server.

The server answers as it would have answered anyway, and adds the authenticated announcement that a second response follows. This first response is the time measurement. The second response repeats the first and carries the signature over it. A server never signs the first response: the time the signature takes would lie between receiving the request and sending the response, and so within the measurement, and a small request would cost the server a signature before anything is sent back.

A server signs with the key that was asked for, as long as it has that key and the key is valid, and otherwise does not sign at all. It does not sign with another key in its place.

Signed responses are asked for in either version of NTP the NTS-KE handshake agreed on (section 3.2.4), with the same three extension fields under the same field types: `0xFF00` for the request, `0xFF01` for the announcement and `0xFF02` for the signature. The two versions frame them differently.

#### In NTPv4

In NTPv4 the three fields are extension fields of [RFC 7822](https://datatracker.ietf.org/doc/html/rfc7822), as the fields of NTS are, and like them the length of a field counts its padding:
- **Request** (`0xFF00`), 16 octets of data: the id of the key, then 14 octets of zero.
- **Announcement** (`0xFF01`), 16 octets of data: the first octet is `0x80` where a second response follows and `0` where none does, the others are zero.
- **Signature** (`0xFF02`): the id of the key, the length of the signature in two octets, and the signature, padded with zeros to a multiple of 4. For an ECDSA signature in DER the field is at most 80 octets long for P-256, 112 for P-384 and 152 for P-521.

The request and the announcement count only where the NTS authenticator covers them: the client puts the request field before the NTS Authenticator and Encrypted Extension Fields field, and the server puts the announcement there as well. A field after the authenticator could have been added by anybody on the way; a server does not answer such a request, and a client does not wait for a second response on such an announcement. Under NTS the authenticator always follows the two fields, so their 20 octets never make the last field of a packet, which RFC 7822 section 7.5.1.4 requires to be at least 28 octets long where no MAC follows it, as an NTPv4 reader otherwise takes it for a legacy MAC.

An NTPv4 response need not be as long as its request, and so no room is reserved for the signature. The second response is the first one, octet for octet and its NTS authenticator included, with the signature field appended as its last field. The signature is over the whole first response: the octets of the second response before the signature field. Nothing may follow it. A client checks that a second response begins with the first one, and passes over a datagram that does not as somebody else's.

The client measures with the first response, and the time it arrived is its T4. The second repeats the first response's timestamps but arrives later by the time the signature took, so it is no measurement.

A server that does not sign, because it has no valid key or not the key asked for, sends no announcement at all. To the client that means *Not signed*, as does an announcement of `0`.

*(Reference implementation: Norn's server and client, `NTSRequestSignedResponseExtension`, `NTSSignedResponseAnnouncementExtension` and `NTSSignedResponseExtension`, and `QueryTime` with `SignedResponseMode.Scheduled`. The client measures with the first response since [Norn 3d880e7](https://github.com/Vanaheimr/Norn/commit/3d880e7). The [NTS Conformance Tests](https://github.com/Vanaheimr/NTSConformanceTests) check both ends, in NTPv4 and in NTPv5.)*

#### In NTPv5

In NTPv5 the three fields are framed as the extension fields of section 7 of the draft are, with the length of a field not counting its padding:
- **Request** (`0xFF00`), 4 octets of data: the id of the key, then two octets of zero.
- **Announcement** (`0xFF01`), 4 octets of data: the first octet is `0x80` where a second response follows and `0` where none does, the others are zero.
- **Signature** (`0xFF02`): the id of the key, the length of the signature in two octets, and the signature.

An NTPv5 response is exactly as long as its request (section 10 of the draft), and so is the second response. The client therefore reserves the room the signature needs in its request: after the request field and before the NTS authenticator it adds a Padding field as long as the signature field can become for the key it asks for, or for the longest of the keys the key exchange named when it asks for none in particular. For an ECDSA signature in DER that is 8 octets plus two integers of the length of the curve's order, each with one octet more for the sign, rounded up to a multiple of 4: 80 octets for P-256, 112 for P-384 and 152 for P-521.

The server answers the request field in its place with the announcement, under the NTS authenticator, and puts the room after the authenticator of the first response as Padding. The second response is the first one up to the end of its NTS authenticator, then the signature field in place of that Padding, then Padding up to the length of the request. Everything the authenticator covers is therefore the same in both responses, and it is what the signature is over: the octets of the second response before the signature field. A Correction (section 7.7 of the draft), which devices on the way change, is in the first response only. The second response is no measurement.

A server that has no valid key to sign with, or finds less room in the request than the signature needs, answers with the announcement that no second response follows, as long as the request field was. It keeps the room for its cookies rather than for a signature. The client concludes as for NTPv4 below.

*(Reference implementation: Norn's server and client since [Norn 2beb757](https://github.com/Vanaheimr/Norn/commit/2beb757), `NTPv5SignedResponse` and `QueryNTPv5` with `SignedResponseMode.Scheduled`. A node of Open Charging Cloud asks a server for signed responses in the version it is asked in, and records the version of each signed response in the metrological log, since [WWCP_Node 32d7f0e](https://github.com/OpenChargingCloud/WWCP_Node/commit/32d7f0e).)*

#### Several Keys and Their Rotation

A server may have several signing keys. Asked for no key in particular, it signs with the valid key whose *notBefore* is the latest; a key without *notBefore* counts as the oldest. Nothing is switched for a rotation: the successor of a key is given to the server with its *notBefore* still in the future and takes over at that time. Several servers that have been given the same keys change at the same time.

The NTS-KE response names every key a response may be signed with while the cookies of this key exchange are in use: all keys that are valid, and those that become valid within a **lead time**. A key that is past its *notAfter* is no longer named. The lead time SHALL be longer than the time a client uses the result of one key exchange, as otherwise a client meets a signature of a key it has not been told of.

*Reference implementation*: the lead time is one day unless configured otherwise (`PublicKeyLeadTime` of the NTS server of [Norn](https://github.com/Vanaheimr/Norn)). The key in use is named first, the others in the order of their *notBefore*. Keys are added to and removed from a running server.

#### What the Client Concludes

The client checks the signature of the second response and records the outcome. Whether a key was valid is judged at the transmit timestamp of the response, not at the time of the client's own clock: the response is asked for because that clock may be wrong, and the timestamp is covered by the NTS authenticator.

| Outcome | Meaning | The query |
|---|---|---|
| Verified | The signature is that of a key the key exchange named, over this response, and the key was valid at the time the response gives. | succeeds |
| Invalid | The signature is not that of the key it names. | fails |
| Key not valid | The signature is that of the key it names, and the key was not yet or no longer valid at the time the response gives. | fails |
| Wrong key | A key was asked for by its id, and the response is signed with another. | fails |
| Unknown key | The response is signed with a key the key exchange did not name. | fails where a key was asked for by its id, and otherwise succeeds |
| Not signed | A signed response was asked for and none came: the server does not sign, or did not sign with the key that was asked for. | succeeds |

A query that fails here has failed as one whose NTS authenticator did not verify, and its time is not used. A query that succeeds without *Verified* still has a time the NTS authenticator vouches for, but no proof for a third party; the outcome is recorded beside it. Whoever asks for a key by its id says that no other proof will do, which is why *Wrong key* and *Unknown key* fail such a query.


## 3. Network Time Security OCPP Client Configuration

OCPP v1.6+SE and v2.x are very different in the way a charging station is configured. While OCPP v1.x uses a simple Key-Value-Store for configuration data OCPP v2.x provides its own Device Model. At the time of writing this white paper OCPP v1.6 still has by far the largest market share, so we have to provide solutions for both.

Since OCPP time synchronization serves two main use cases: ***legal time*** for billing and ***local time*** for load balancing, many settings are organized around these purposes and can differ significantly. In practice, it is often beneficial to synchronize local time every few seconds, whereas legal time may only need to be synchronized once or twice per hour, or on demand, e.g. shortly before scheduled dynamic tariff changes will be applied (section 3.2.7).

**Logging.** Each group of time servers (section 3.2.3) writes to one log: the **secure metrological log** (section 4) for the legal group, the **security log** for every other group. This applies to
- every change of the configuration of the group, naming what changed and who changed it: the CSMS via OCPP, a local web interface, a service technician,
- every new, changed or refused certificate of one of its servers, and every pin mismatch (section 3.2.4),
- the start and the end of a run of failed measurements (`ErrorLogging`, `MaxErrors`), and every spread equal to or greater than `MaxDeviation`, whether the round still produced a time or not.

Changes of the root CA certificates for time servers (`NetworkTimeRootCertificate`, section 3.2.5) are always written to the secure metrological log, because they decide which servers can vouch for the legal time.

**Who may change the legal group.** The CSMS may change the legal group via OCPP like any other group; there is no switch that locks it. What protects legal time is not a lock but the record: every change of the legal group is an entry in the metrological log that names who made it, and changes made by anybody but the CSMS are reported to the CSMS (section 3.2.6).



### 3.1 OCPP vNext Client Configuration

### 3.2 OCPP v2.x Client Configuration

OCPP v2.x already has the standard component `ClockCtrlr`, with one list of NTP servers. This paper adds three logical components for groups of time servers, and relates `ClockCtrlr` to them:

| Component | Instance | What it holds | How instances come and go |
|-----------|----------|---------------|---------------------------|
| `ClockCtrlr` *(OCPP standard)* | none | The clock of the charging station, and the legal group as a CSMS sees it that does not know this paper. | fixed |
| `NTPController` | none | Time synchronization as a whole: which groups exist, and whether the time is legal time. | fixed |
| `NTPClientGroupController` | the group id, e.g. `legal`, `local` | One group of time servers: its quorum, its schedule, its error handling. | via `NTPController.ClientGroups` |
| `NTPClientController` | the client id | One time server of exactly one group. | via `NTPClientGroupController.Clients` |

The names of the new components end in `…Controller` rather than in the `…Ctrlr` of the standard components, as in earlier versions of this paper and in its reference implementation. The components of the [Secure Name Resolution](../SecureDNS/README.md) white paper are named alike.

**Creating and removing instances.** The Device Model has no way to create component instances via *SetVariablesRequest*. Groups and clients therefore come into existence through a list variable of the component above them: a new id in `NTPController.ClientGroups` creates a group, a new id in `NTPClientGroupController.Clients` creates a client of that group, and an id taken out of such a list removes the instance. A *GetBaseReportRequest* afterwards reports the new instances. Ids are case-insensitive strings of at most 50 characters, the length of a component instance in OCPP. A client id is unique across all groups. It should not be derived from the host name of its server, because a new host name would then rename the instance.

**A client belongs to exactly one group.** In earlier versions of this paper groups could share clients. But the priorities of clients are only meaningful within one group, and the quorum and the error counters belong to the group, so a client shared by two groups would have to mean two things at once. When two groups are to ask the same server, each of them gets a client of its own for it.

**Lists.** The value of a list variable of this paper (`ClientGroups`, `Clients`, `CertificatePins`, `RootPins`) is a comma separated list and not a `MemberList`, because a `MemberList` only takes values of its `valuesList`. Writing a list is limited by `SetVariableData.attributeValue` (1000 characters in OCPP 2.0.1, 2500 in OCPP 2.1), reading it by `ReportingValueSize`.

*Reference implementation*: The column *Reference Implementation* of the following tables names the key of the configuration section `nts.groups.<group id>` of [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSConfiguration.cs) that a variable is read from and written to. The web interface, the HTTP API and OCPP all change this one section, so they can never disagree. Group ids are lower case letters, digits and hyphens, beginning with a letter, at most 32 characters. A client is an entry of the group's `servers` list, identified by its `id` (*not implemented yet*: by its host name). Two clients with the same host name share their NTS-KE state: cookies, keys and certificate judgements.


#### 3.2.1 Clock Controller

A CSMS that does not know this paper knows only the standard component `ClockCtrlr`. The charging station fills it from the legal group, so that every CSMS sees where the legal time comes from, and it takes changes of `NtpServerUri` into the legal group.

| Variable Name | Relation to this paper |
|---------------|------------------------|
| DateTime | The clock of the charging station. |
| TimeSource | Contains `NTP` while the legal group is enabled. The source is decided by the groups of this paper, so a value other than the current one may be `Rejected`. |
| NtpSource | `manual`: the servers are those of the legal group, not ones received via DHCP. |
| NtpServerUri | The enabled clients of the legal group, by position (see below). |
| TimeAdjustmentReportingThreshold | The threshold of section 2.2: a correction of the clock, or a measured offset, equal to or greater than this many seconds is logged in the metrological log and reported as the security event `SettingSystemTime` (section 3.2.6). |
| TimeOffset, TimeZone, NextTimeOffsetTransitionDateTime | Local time; not affected by this paper. |

**Writing `NtpServerUri`.** In OCPP the instance of `NtpServerUri` is a single digit, the NTP priority (1 = highest). A group, however, asks the clients of one `Priority` together, and their answers must reach the quorum `MinServers` on their own (section 3.2.3). A priority of its own for every server would make sets of one server, which never reach a quorum of two. The instance therefore stands for the position in the order in which the legal group asks its clients: by `Priority`, then in the order of `Clients`.

- `NtpServerUri[k]` is the k-th enabled client of the legal group, written as `nts://` and its `ServerURL`, followed by `:` and its `NTSKEServerPort` when that is not 4460. Up to nine clients are shown. When fewer than nine are enabled, the next instance is reported with an empty value, so that a CSMS sees where a server can be added.
- Setting `[k]` of an existing client replaces its `ServerURL`, and its `NTSKEServerPort` when the value names a port. The client keeps its id, its `Priority`, its `RootCAs` and `RootPins`, `OnPinMismatch` and `TrustOnFirstUse`. It loses its `CertificatePins`, which name a certificate of the old server.
- Setting the first empty instance adds an enabled client with that server, in mode `NTS` with `Versions` `v4`, with the default ports and with the `Priority` of the last client, so that it counts towards the same quorum. Setting an instance beyond it is `Rejected`.
- Setting `[k]` to `""` removes the k-th client; the clients behind it move up one position.
- Values are host names, IP addresses, or `nts://` followed by one of them and an optional `:port`. `ntp://` and every other scheme are `Rejected` with `reasonCode` `InvalidValue`: the legal group must not use NTP without NTS (`Mode`, section 3.2.4).
- Every change of `NtpServerUri` is applied on its own, so a CSMS can use `IndependentRequests`. A change is `Rejected` when it would leave fewer enabled clients than `MinServers`.

What `NtpServerUri` cannot express, such as further priorities, the NTP port, pins, the quorum or more than nine servers, is changed via the components of this paper.


#### 3.2.2 NTP Controller

The component `NTPController` has no instance. It holds what applies to time synchronization as a whole.

| Variable Name     | req/opt  | Mutability | Data Type  | Default Value | Values List / Limits | Description | Reference Implementation |
|-------------------|----------|------------|------------|---------------|----------------------|-------------|--------------------------|
| ClientGroups      | required | rw         | string     | "legal"       | comma separated ids, each ≤ 50 characters | The ids of the `NTPClientGroupController` instances. A new id creates a group, disabled and without clients. An id taken out removes the group; this is `Rejected` while the group is enabled. | the groups of `nts.groups` |
| SuggestedGroups   | optional | ro         | string     | "local"       | comma separated ids  | Group ids the charging station knows a meaning for and does not have yet. | `legal`, `local` and `grid`, minus the existing groups |
| LegalTime         | optional | ro         | boolean    | false         | -                    | Whether the time of the charging station is legal time now (section 3.2.3). Can be monitored. | `legal` of the clock |
| LegalTimeReason   | optional | ro         | OptionList | ""            | `NotClaimed`, `Disabled`, `NeverChecked`, `Stale`, `OffBy` | Why the time is not legal time: the legal group names no `LegalTimeAuthority`, it is disabled, it was never checked, its last check is older than `LegalTimeMaxAge`, or the clock was further than `LegalTimeTolerance` from it. Empty while the time is legal time. | `why` of the clock: `notClaimed`, `ntsOff`, `neverChecked`, `stale`, `offBy` |


#### 3.2.3 NTP Client Group Controller

The *Instance* of the component is the group id. Well-known ids are:
- `legal`: the group whose time is legal time, e.g. the time servers of a national metrology institute. Dynamic tariffs and everything else calibration law rests on use its time.
- `local`: servers on site, e.g. OCPP Local Controllers acting as auxiliary NTS servers, for a time that is consistent across the charging stations of a location, e.g. for local load management.

Further groups may be defined, e.g. `grid` for the time source of a grid operator.

**Rounds.** The clients of a group are asked together, in rounds. A round asks the enabled clients of the lowest `Priority` in parallel. When fewer than `MinServers` of them answer, or when their answers do not agree, the clients of the next priority are asked, and so on. The time of the round is that of the first priority whose answers reach the quorum and agree. When none does, the round fails, and counts as a measurement error for `ErrorLogging` and `MaxErrors`.

**Agreement.** The time of a priority is the median of the offsets its clients gave, so that one wrong server does not move it while it is outnumbered. While the spread of the answers is less than `MaxDeviation`, all of them agree. Otherwise the answers that agree are the largest set of them that lie within `MaxDeviation` of one another, and

- when they are more than half of the answers, and at least `MinServers`, the time is *their* median: the others are outvoted. The spread is recorded.
- when they are not, the servers disagree and the priority has **no time**. Two servers 90 seconds apart are the simplest case: their median would be a time that neither of them gave. The spread is recorded here as well.

A single faulty server can therefore not take the time away from a group of three or more, and a group whose servers contradict each other does not pretend to know the time. In earlier versions of this paper a spread equal to or greater than `MaxDeviation` was recorded only, and the round kept its time.

**Legal time.** The time of the charging station is legal time only while all of the following hold; otherwise it is not, and `NTPController.LegalTimeReason` says why:
- the legal group names a `LegalTimeAuthority`: the operator states who stands behind its servers, which the charging station cannot find out by itself;
- the legal group is enabled;
- its last round that produced a time is no older than `LegalTimeMaxAge`;
- in that round, the clock of the charging station was no further than `LegalTimeTolerance` from the time of the group.

A time that is not legal time must not be used for anything calibration law rests on: correctness takes precedence over continuity (*fail closed*, [Critical Legal Time Services](../CriticalLegalTimeServices/README.md) section 1.4).

The variables marked *legal only* exist only in the instance `legal`; in any other instance they are `UnknownVariable`.

| Variable Name      | req/opt  | Mutability | Data Type  | Default Value | Values List / Limits | Description | Reference Implementation |
|--------------------|----------|------------|------------|---------------|----------------------|-------------|--------------------------|
| Enabled            | optional | rw         | boolean    | true          | -                    | Whether the group is asked. A disabled group keeps its clients. A group created via `NTPController.ClientGroups` starts disabled, and a group must be disabled before it is removed. | `enabled` |
| Clients            | required | rw         | string     | ""            | comma separated client ids | The ids of the `NTPClientController` instances of this group. A new id creates a client, which needs its `ServerURL` in the same request (section 3.2.5). An id taken out removes the client. The order is the order in which clients of the same `Priority` are listed (section 3.2.1); it is not a priority. | the entries of `servers` |
| MinServers         | optional | rw         | integer    | 2             | 1 … 255              | The quorum: how many clients of one priority must answer in a round for its time to count. A change that leaves an enabled group with fewer enabled clients is `Rejected`. | `minServers`; when not set, lowered to the number of enabled clients |
| MaxDeviation       | optional | rw         | decimal    | 60            | 0.001 … 3600 (s)     | The spread between the answers of one round that is accepted silently: the difference between the largest and the smallest offset the clients of the deciding priority gave. A spread equal to or greater than it is recorded in the log of the group, and the round then has a time only when a majority of the answers, at least `MinServers` of them, lie within it of one another (*Agreement*, above). It is not the offset of the station's own clock, which is held to `LegalTimeTolerance`. Unit: `s`. | `maxDeviationSeconds` |
| MinInterval        | optional | rw         | integer    | -             | 10 … 86400 (s)       | The shortest time between the start of two rounds. Unit: `s`. | `checkEverySeconds` (see `MaxInterval`) |
| MaxInterval        | optional | rw         | integer    | -             | 10 … 86400 (s)       | The longest time between the start of two rounds. Each round is due at a random time between `MinInterval` and `MaxInterval` after the last one, so that many charging stations do not ask the same servers at the same moment. For the legal group, `MaxInterval` shall be shorter than `LegalTimeMaxAge`, or the time ceases to be legal time between two rounds. Unit: `s`. | `checkEverySeconds`, 900 s when not set: one fixed period. Both variables are reported as it, and only the same value can be written to both, in one `ACID` request. |
| Preflight          | optional | rw         | integer    | -             | 1 … 86400 (s)        | Occasional requests to an NTP/NTS server may be delayed by network caching effects such as ARP or DNS resolution, firewall state establishment or TLS tunnel setup. After this long without a round, every client is first sent a *preflight* NTP packet whose response is ignored, so that these delays stay out of the measurement. It is chrony's `presend`. Not set: no preflight packets. Unit: `s`. | `preflightSeconds`, false for never: the NTS-protected query of the round is sent a first time and its answer ignored, which costs no cookie, as every answer brings a new one |
| Timeout            | optional | rw         | decimal    | -             | 0.1 … 3600 (s)       | How long one exchange with a client may take. Unit: `s`. | `timeoutSeconds`, 10 s when not set |
| ErrorLogging       | optional | rw         | integer    | 5             | 1 … 65535            | The number of consecutive failed rounds that leads to an entry in the log of the group (section 3). When a round produces a time again, another entry is added. | `errorLogging` |
| MaxErrors          | optional | rw         | integer    | 10; 50 for `local` | 1 … 65535       | The number of consecutive failed rounds after which what rests on the time of the group is limited, until a round produces a time again: dynamic tariff changes for the legal group, load management for the local group. The start and the end are entered in the log of the group, shown by `Limited` and reported as security events (section 3.2.6). | `maxErrors` |
| Limited            | optional | ro         | boolean    | false         | -                    | `true` from the moment `MaxErrors` is reached until a round produces a time again. Can be monitored. | `limited` |
| ErrorsInARow       | optional | ro         | integer    | 0             | -                    | The number of consecutive failed rounds so far. | `errorsInARow` |
| LastCheck          | optional | ro         | dateTime   | -             | -                    | When the last round that produced a time took place. | `checkedAt` |
| LastOffset         | optional | ro         | decimal    | -             | -                    | The offset of the station's clock against the time of that round. Unit: `s`. | `offset_ms`, in milliseconds |
| LegalTimeAuthority | optional, *legal only* | rw | string | ""        | ≤ 80 characters      | Who stands behind the time of the group, e.g. `"PTB"`. Without it the time is not legal time. An empty value removes it. | `legalTimeAuthority` |
| LegalTimeTolerance | optional, *legal only* | rw | decimal | 1        | 0.001 … 60 (s)       | How far the station's own clock may be from the time of the group and still be legal time. Unit: `s`. | `legalTimeToleranceSeconds` |
| LegalTimeMaxAge    | optional, *legal only* | rw | integer | 3600     | 10 … 86400 (s)       | How old the last round that produced a time may be and still be legal time. PTB-A 50.7, section 3.1.7, recommends connecting to the PTB time servers hourly. Unit: `s`. | `legalTimeMaxAgeSeconds` |

See also: [C# Reference Implementation](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/NTPClientGroupController.cs)


#### 3.2.4 NTP Client Controller

The *Instance* of the component is the client id (section 3.2). A client is one time server of exactly one group, and is listed in that group's `Clients`.

| Variable Name     | req/opt  | Mutability | Data Type  | Default Value | Values List / Limits | Description | Reference Implementation |
|-------------------|----------|------------|------------|---------------|----------------------|-------------|--------------------------|
| Enabled           | optional | rw         | boolean    | true          | -                    | Whether the client is asked. A disabled client keeps its configuration. | `servers[n].enabled` |
| ServerURL         | required | rw         | string     | ""            | ≤ 253 characters     | The server to ask, as a host name or an IP address, not a URL. In mode *NTS* this is the NTS-KE server, unless *NTSKEServerURL* names another one. The NTP server is then the one the NTS-KE response names (NTPv4 Server Negotiation, RFC 8915 §4.1.7), or the address of the NTS-KE server when the response names none. In modes *NTP* and *NTPTLS* it is the NTP server, and in mode *NTPSSH* the SSH server whose channel carries NTP. May depend on the device’s country or location. | `servers[n].hostname`, the NTS-KE server |
| ServerPort        | optional | rw         | integer    | 123           | 1 … 65535            | The NTP port. In mode *NTS* the port the NTS-KE response names (NTPv4 Port Negotiation, RFC 8915 §4.1.8) takes precedence, and this value is only what the client asks for. | `servers[n].ntpPort`; 443 in mode `NTPTLS` when not set; refused in mode `NTPSSH`, whose port is `SSHPort` |
| Mode              | optional | rw         | OptionList | `NTS`         | `NTP`, `NTS`, `NTSSSH`, `NTPTLS`, `NTPSSH` | How the time is protected. `NTS`: NTS ([RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915)). `NTSSSH`: NTS whose key exchange runs over SSH instead of TLS ([NTS Key Establishment over SSH](NTS-over-SSH.md), whose section 7 adds the variables of SSH). `NTPTLS`: NTP over TLS to a smart meter gateway (section 6). `NTPSSH`: NTP over SSH, the NTP messages themselves in a channel of an SSH connection ([NTP over SSH](NTP-over-SSH.md), whose section 7 says which variables of SSH apply). `NTP`: NTP without any authentication. Clients of the legal group MUST NOT use `NTP`; other clients should not, unless further security measures protect it. Which version of NTP is spoken is `Versions`. The `valuesList` shall list only what the charging station supports. | `servers[n].mode`, all five values; when not set `NTSSSH` where the entry has `ssh`, `NTS` otherwise. Refused: `NTP` for a client of the legal group, and the values of earlier versions of this paper (see *Modes* below) |
| Versions          | optional | rw         | SequenceList | `v4`        | `v5`, `v4`           | The versions of NTP the client may speak with this server, the preferred one first (see *NTP versions* below). In modes `NTS` and `NTSSSH` they are the next protocols of the NTS-KE request. | `servers[n].versions`, e.g. `["v5", "v4"]`; `v4` when not set. In every mode |
| Priority          | optional | rw         | integer    | 0             | 0 … 255              | Clients with lower values are asked first. Clients with the same value are asked in parallel, and their answers must reach the quorum of the group on their own (section 3.2.3). | `servers[n].priority` |
| DelayAsymmetry    | optional | rw         | decimal    | 0             | -                    | A correction applied to the offsets measured with this server, to compensate known stable asymmetries in network or processing delays. For example, if packets sent to the server were on average delayed by 100 microseconds more than packets sent back, the correction would be -0.05 (-50 microseconds). It is chrony's `offset`. Unit: `ms`. | `servers[n].delayAsymmetryMs`, at most 1000 either way |
| DelayVarAsymmetry | optional | rw         | decimal    | 0             | -0.5 … 0.5           | Where a measurement whose delay is longer than the shortest of the last ones was held up: -0.5 all on the way to the server, +0.5 all on the way back, 0 half each, as the offset assumes. The offset is corrected by this value times the hold-up, the delay minus that shortest delay: a hold-up all on the way there made the offset too large by half of it. It is chrony's `asymmetry`. Use it only where the network is known to be asymmetric in this way. | `servers[n].delayVarAsymmetry`; the shortest of the last 16 delays of the server |
| NTSKEServerURL    | optional | rw         | string     | ""            | ≤ 253 characters     | An NTS-KE server other than *ServerURL*, as a host name or an IP address. When it is set in mode *NTS*, the client asks this server for the keys and cookies, and asks for *ServerURL* as its NTP server (NTPv4 Server Negotiation in the request). The NTP server it then uses is still the one the NTS-KE response names, or the address of this NTS-KE server when the response names none (RFC 8915 §4.1.7). When it is empty, *ServerURL* is the NTS-KE server. | `servers[n].ntsKEHostname`; the request carries an NTPv4 Server Negotiation record naming `hostname`, over TLS and over SSH |
| NTSKEServerPort   | optional | rw         | integer    | 4460          | 1 … 65535            | The NTS-KE port. | `servers[n].ntsKEPort` |
| RootCAs           | optional | rw         | string     | ""            | ≤ 50 characters      | The `certificateGroup` of `NetworkTimeRootCertificate` root CAs (section 3.2.5) the certificate of the NTS-KE or NTP-over-TLS server must chain to. When it is not set, every `NetworkTimeRootCertificate` root CA may vouch for the server, and when there are none, the root CAs of the system (not recommended). | `servers[n].rootGroup`: the server is anchored at the roots of the store marked `ntsca-<group>` alone; a group has up to 24 letters, digits, '-' or '_' |
| CertificatePins   | optional | rw         | string     | ""            | comma separated, ≤ 16 | SHA-256 fingerprints (64 hexadecimal digits, with or without colons) of the certificates the server may show. Only for *NTS* and *NTPTLS*. | `servers[n].certificates` |
| RootPins          | optional | rw         | string     | ""            | comma separated, ≤ 16 | SHA-256 fingerprints of the root CA certificates the server's chain may end at. Only for *NTS* and *NTPTLS*. | `servers[n].roots` |
| OnPinMismatch     | optional | rw         | OptionList | `Refuse`      | `Refuse`, `Record`, `Accept` | What a pin mismatch leads to. `Refuse`: the server is not used. `Record`: it is used, and the mismatch is entered in the secure metrological log as evidence. `Accept`: it is used, and the mismatch is entered in the log of the group. | `servers[n].onMismatch`; every mismatch of a time server is entered in the metrological log |
| TrustOnFirstUse   | optional | rw         | OptionList | `None`        | `None`, `Root`, `Certificate` | Whether the client learns a root pin or a certificate pin from the first certificate the server is believed with. When a pin of that kind is set already, nothing is learned. Only for *NTS* and *NTPTLS*: an SSH host key is never learned on first use ([NTS Key Establishment over SSH](NTS-over-SSH.md), section 7). | `servers[n].trustOnFirstUse` |
| NoCertTimeCheckAfterReboot | optional | rw | boolean  | false         | -                    | Whether the *notBefore* and *notAfter* checks of NTS-KE and NTP-over-TLS server certificates can be skipped for the first time sync request per server immediately after a reboot, as the device might have started with a wrong internal time, e.g. due to not having an RTC or backup battery. | *not implemented* |
| MinRefresh        | optional | rw         | integer    | 43200         | ≥ 60 (s)             | The time since the last NTS-KE handshake after which a new one is started, at a random time between `MinRefresh` and `MaxRefresh`. Unit: `s`. | `servers[n].minRefreshSeconds`, 43200 s when not set |
| MaxRefresh        | optional | rw         | integer    | 86400         | ≥ `MinRefresh` (s)   | The time since the last NTS-KE handshake within which a new one must have succeeded. Unit: `s`. | `servers[n].maxRefreshSeconds`, 86400 s when not set. A handshake that fails when it is due is not made up for with the old keys: the server is not asked until a new one succeeds. By the server's host name across every group, the first entry that sets either deciding |
| AEADAlgorithm     | optional | rw         | OptionList | `AES-SIV-CMAC-256` | `AES-SIV-CMAC-256`, `AES-128-GCM-SIV` | The Authenticated Encryption with Associated Data (AEAD) algorithm the client offers for NTS authentication of NTP messages. | `servers[n].aead`. Empty: both are offered, AES-128-GCM-SIV first, and the server chooses; it then reads the algorithm the last NTS-KE handshake agreed on |
| SignedResponses   | optional | rw         | boolean    | false         | -                    | Whether a digitally signed second response is requested (section 2.3). | `servers[n].signedResponses`: after every measurement, not in it, a second, scheduled response is asked for, its signature checked against the public keys the NTS-KE handshake fetched, and every one written into the metrological log, the response itself included |
| Problem           | optional | ro         | boolean    | false         | -                    | `true` while the last NTS-KE handshake with this server was refused, or its last exchange failed. Standardized variable name of OCPP; can be monitored. | last judgement |
| CertificateFingerprint | optional | ro    | string     | ""            | -                    | The SHA-256 fingerprint of the certificate the server showed at its last NTS-KE handshake. | last key exchange |
| LastKeyExchange   | optional | ro         | dateTime   | -             | -                    | When the last NTS-KE handshake with this server succeeded. | last key exchange |
| Cookies           | optional | ro         | integer    | 0             | -                    | The number of unused NTS cookies the client holds for this server. | `cookies` |
| NegotiatedVersion | optional | ro         | string     | ""            | `v5`, `v4` or empty  | The version of NTP the client spoke with this server at its last exchange that got an answer. Empty before the first one. Can be monitored. | In modes `NTS` and `NTSSSH` the version the last NTS-KE handshake agreed on; in modes `NTP`, `NTPTLS` and `NTPSSH` the version of the server's last answer: `v4` while `v5, v4` waits for the echo, `v5` after it |

In earlier versions of this paper, `MinInterval`, `MaxInterval`, `Preflight` and `ErrorLogging` were variables of each client. A quorum needs the clients of a group to be asked in the same round, so they are variables of the group now (section 3.2.3).

**NTP versions.** `Versions` is a `SequenceList`: unlike the lists of section 3.2, its values are those of its `valuesList`, and their order is a preference. The client never speaks a later version of it where an earlier one is to be had.
- In modes `NTS` and `NTSSSH` the client sends one NTS-KE request whose NTS Next Protocol Negotiation record lists the versions in the order of `Versions`: `0x8001` for `v5` (the value of the drafts) and `0` for `v4`. The server answers with those it issues cookies for, a subset of them (RFC 8915 §4.1.2), and the client speaks the first version of `Versions` among them. When the server agrees to none, the key exchange has failed (stage `KeyExchange`, section 3.2.7). The NTS-KE runs over TLS or SSH, so its answer is authenticated: a server that agrees to `v4` only has decided so, and nobody on the way can have decided it for it. The cookies of the answer are for the version agreed on, and a change of `Versions` discards them (section 7.3).
- In modes `NTP`, `NTPTLS` and `NTPSSH`, `v4` makes the client speak NTPv4, and `v5` NTPv5. `v5, v4` makes it ask in NTPv4, offer NTPv5 as section 12 of the draft describes it, and change to NTPv5 once the server answers that it speaks it; when NTPv5 then gets no answers, it goes back to NTPv4. In mode `NTP` anybody on the way can remove the offer, so the version is protected no better than the time. In modes `NTPTLS` and `NTPSSH` the offer and the answer travel inside the TLS connection or the SSH channel, and are as well protected as the time. A smart meter gateway that knows only NTPv4 ignores the offer and goes on answering in NTPv4, so `v5, v4` works with it as well, and `v5` alone does not (section 6).
- NTPv5 is an Internet-Draft ([draft-ietf-ntp-ntpv5](https://datatracker.ietf.org/doc/draft-ietf-ntp-ntpv5/)). Which draft a client implements is a property of its firmware, not of its configuration: a server that implements another draft does not answer it (section 7.1 of the draft), and the client counts it as a server that did not answer. Over NTS the draft is known before that: the client names its draft in the NTS-KE request (record type `0x4001`, section 11 of the draft), and the server agrees to `0x8001` only for a draft it implements. As long as NTPv5 is not an RFC, `v5` is meant for trials with servers known to implement the same draft.

In earlier versions of this paper `Mode` took `NTPv4`, `NTSv4` and `NTPv4TLS`, and `NTSv4SSH` of NTS Key Establishment over SSH, and so named the version of NTP together with the protection, as did `ntp.<group>.mode` of section 3.3. A list of such values would have let a client fall back from NTS to NTP without any authentication, which an attacker can bring about by blocking the NTS-KE port. The two are separate now: `Mode` is the protection and `Versions` the version, and no value of `Versions` changes the protection. The old values are no longer accepted.

**Modes.** *(Reference implementation: Switched to another `Mode`, a client leaves behind what the new mode does not have. Without NTS that is the key exchange: `NTSKEServerURL`, `NTSKEServerPort`, `MinRefresh`, `MaxRefresh`, `AEADAlgorithm` and `SignedResponses`. In `NTPSSH` it is `ServerPort`. Over SSH and in `NTP` it is `RootCAs`, the pins and `TrustOnFirstUse`. Outside `NTSSSH` and `NTPSSH` it is the variables of SSH. Setting one of them in a mode it does not apply to is refused, naming the mode. In `NTPTLS` the certificate of the gateway is judged as that of an NTS-KE server, by `RootCAs`, the pins, `OnPinMismatch` and `TrustOnFirstUse`. The client connects to the addresses the node's own name servers resolved, never to those of the operating system. In `NTPSSH` one channel per server stays open from one round to the next, on the connection `SSHConnection` names. A server whose way fails gives no time in that round, and is never asked another way. Tests set each mode through SetVariables, and a server of Norn in that mode answers the station's next check of the time: over SSH in NTPv4, and with `v5, v4` in NTPv5 once the server has echoed the offer; over TLS to a gateway whose root CA the station holds, in NTPv4 and in NTPv5, and refused where no root vouches for it; and over UDP in NTPv5. `NTP` is refused for the legal group.)*

**Pins.** `CertificatePins` and `RootPins` narrow what `RootCAs` allows and never widen it. When *trust on first use* learns a pin, the value of `CertificatePins` or `RootPins` changes without a request of the CSMS; a CSMS that wants to know sets a `Delta` monitor on them. Pins, `OnPinMismatch` and `TrustOnFirstUse` mean the same as for name servers in the [Secure Name Resolution](../SecureDNS/README.md) white paper (section 2.3). As there, a fingerprint is the SHA-256 hash of the whole certificate, not of its public key.

**Revocation.** Whether a certificate in the chain of an NTS-KE or NTP-over-TLS server is revoked is checked as for name servers (Secure Name Resolution, section 2.3): wherever the chain ends, and where a certificate of it names a CRL distribution point or an OCSP responder. A certificate known to be revoked is refused; a status that cannot be obtained within a short time is not held against it, because the fetch holds up the handshake, and an attacker who can intercept the handshake can usually block the fetch as well. Pins and `RootCAs` are the stronger protection. *(Reference implementation: Norn leaves the question to the node that judges the certificate, which asks for at most 3 seconds and refuses a revoked certificate as `Untrusted`, naming it. Norn used on its own asks itself, online, with the same time limit, and holds an unknown status against no certificate either.)*

**Refreshing NTS-KE.** The NTS-KE handshake is the only moment at which a client checks the certificate of its server: its name, its chain and its pins. Cookies alone would keep a client going for much longer, because every NTS-protected response brings a fresh one. A new handshake about once a day keeps a replaced server certificate from going unnoticed for longer than that, renews the C2S and S2C keys, and still keeps the load of TLS handshakes on public time servers low. Hence the defaults of 12 and 24 hours, with a random time in between, so that many charging stations do not reach the same servers at the same moment. A client whose cookies run out or are refused makes a new handshake at once, whatever these values say. Earlier versions of this paper gave these values in days (30 and 60) for OCPP v1.6; they are given in seconds now, for both OCPP versions.

See also: [C# Reference Implementation](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Components/Logical/NTPClientController.cs), and the configuration of a server in [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/NTSServerConfiguration.cs) with its [pins](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/Configuration/ServerPins.cs)


#### 3.2.5 OCPP v2.x Command Extensions

*SetVariablesRequest*

Several variables of a group depend on each other: `MinServers` on the number of enabled clients, a new client on its `ServerURL`, the removal of a group on its being disabled. Applied one by one, the same changes succeed or fail depending on the order of the *SetVariableData* entries. Therefore:

- **`IndependentRequests`** (standard OCPP, and the default): the entries are applied one by one, in the order of the request, each validated against the configuration as it is after the entries before it, each with its own result. A CSMS has to order them: enable clients before it raises `MinServers`, and lower `MinServers` before it disables clients. A new client id in `Clients` is `Rejected`, because a client cannot exist without its `ServerURL`; its `additionalInfo` says to use `ACID`. A server can still be added to the legal group via `ClockCtrlr.NtpServerUri` (section 3.2.1).
- **`ACID`** (the *DataConsistencyModel* of [Safe & Secure Device Model Updates](../SafeAndSecureDeviceModelUpdates/README.md)): all entries of the request that address `ClockCtrlr.NtpServerUri` or a component of this paper are validated and applied as **one change**. Groups added via `NTPController.ClientGroups` are created first, groups taken out of it are removed last. Either all entries are `Accepted`, or the entries that caused the refusal are `Rejected` and all others `Rolledback`.
- **`BASE`**: like `ACID`, but each group, together with its clients, is one change of its own.
- A refused entry is `Rejected`, and its `statusInfo.additionalInfo` says what is wrong. Entries that are wrong by themselves get the usual results: `UnknownComponent`, `UnknownVariable` (e.g. for a *legal only* variable of another group), `NotSupportedAttributeType` for anything but `Actual`, `Rejected` with `reasonCode` `ReadOnly` for a read-only variable, `InvalidValue` for a value that cannot be parsed and `ValueOutOfRange` for one out of range.
- An entry that names the value it expects to replace (conditional update, Safe & Secure Device Model Updates) is `Rejected` when the current value differs, e.g. because it was changed via a local web interface in the meantime.
- A change that could not be persisted SHALL be rejected with `reasonCode` `InternalError`, and SHALL NOT be put into effect: what is in effect must survive a reboot.
- Changes take effect at once, without a reboot.
- The CSMS may change every writable variable of the legal group. Every such change is an entry in the secure metrological log (section 3).

*InstallCertificateRequest*

The following defines a small extension for the *InstallCertificateRequest*. The *CertificateUseEnumType* had been extended by *"NetworkTimeRootCertificate"*. The new *certificateGroup* property allows to group rootCAs of the same *CertificateUseEnumType*. Such a rootCA group can later specify which root CAs should be used to validate the TLS certificate presented by a TLS server configured in the network settings.

Different certificates of the same type and group will be combined into a single set. Duplicate certificates will be silently ignored.

The same certificate can belong to multiple groups, but must be uploaded separately for each group.

```
{
    "$schema": "http://json-schema.org/draft-06/schema#",
    "$id": "urn:OCPP:Cp:2:2025:1:InstallCertificateRequest",
    "comment": "OCPP 2.1 Edition 1 (c) OCA, Creative Commons Attribution-NoDerivatives 4.0 International Public License",
    "definitions": {
        "InstallCertificateUseEnumType": {
            "description": "Indicates the certificate type that is sent.",
            "javaType": "InstallCertificateUseEnum",
            "type": "string",
            "additionalProperties": false,
            "enum": [
                "V2GRootCertificate",
                "MORootCertificate",
                "ManufacturerRootCertificate",
                "CSMSRootCertificate",
                "OEMRootCertificate",
                "NetworkTimeRootCertificate"
            ]
        },
        "CustomDataType": {
            "description": "This class does not get 'AdditionalProperties = false' in the schema generation, so it can be extended with arbitrary JSON properties to allow adding custom data.",
            "javaType": "CustomData",
            "type": "object",
            "properties": {
                "vendorId": {
                    "type": "string",
                    "maxLength": 255
                }
            },
            "required": [
                "vendorId"
            ]
        }
    },
    "type": "object",
    "additionalProperties": false,
    "properties": {
        "certificateType": {
            "$ref": "#/definitions/InstallCertificateUseEnumType"
        },
        "certificateGroup": {
          "description": "A X.509 certificate group.",
          "type": "string",
          "maxLength": 50
        },
        "certificate": {
            "description": "A PEM encoded X.509 certificate.",
            "type": "string",
            "maxLength": 10000
        },
        "customData": {
            "$ref": "#/definitions/CustomDataType"
        }
    },
    "required": [
        "certificateType",
        "certificate"
    ]
}
```

See also: [C# Reference Implementation](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv2.1/Messages/Certificates/InstallCertificateRequest.cs)

*GetInstalledCertificateIdsRequest* and *DeleteCertificateRequest* accept the type `NetworkTimeRootCertificate` as well. Installing or deleting such a root CA is an entry in the secure metrological log (section 3).

*Reference implementation*: Root CAs for time servers are TLS roots of the node's certificate store with the usage `nts`, whether a CSMS installed them or they were uploaded locally. One installed with a `certificateGroup` carries the usage `ntsca-<group>` as well, once per group. A server whose `RootCAs` names the group is anchored at those roots alone: not at a root the system trusts, not at a root never told what it is for, and not at a pinned root outside the group. A root that vouches for every service is not deleted for the time servers alone, and a root kept for another service as well stays for that one.


#### 3.2.6 Security Events and Monitoring

The following *SecurityEventNotificationRequest* types are used. `SettingSystemTime` and `ReconfigurationOfSecurityParameters` are security events of OCPP 2.x; the others are proposed by this paper.

| Type | When |
|------|------|
| `SettingSystemTime` | A correction of the clock, or a measured offset of it, equal to or greater than `ClockCtrlr.TimeAdjustmentReportingThreshold` (section 2.2). The `techInfo` gives the offset. |
| `ReconfigurationOfSecurityParameters` | The configuration of a group was changed by anybody but the CSMS itself, e.g. via a local web interface, or a pin was learned on first use. The `techInfo` says what changed; the log has it in full. |
| `LegalTimeLimited` | The legal group reached `MaxErrors`. |
| `LegalTimeRestored` | A round of the legal group produced a time again after it had reached `MaxErrors`. |
| `InvalidTimeServerCertificate` | An NTS-KE or NTP-over-TLS handshake was refused: wrong name, untrusted chain, or a pin mismatch with `OnPinMismatch = Refuse`. Sent once per change of the verdict, not at every attempt. |
| `TimeServerCertificateChanged` | A server was believed with another certificate or root CA than before. |

`NTPController.LegalTime`, `NTPClientGroupController.Limited` and `NTPClientController.Problem` are meant to be monitored: a CSMS sets a `Delta` monitor on them via *SetVariableMonitoringRequest* and receives a *NotifyEventRequest* when they change.

*Reference implementation*: Every one of these security events is sent, `SettingSystemTime` once per offset that reaches the threshold (section 2.2). They are kept in a queue in a file while the CSMS is out of reach, and sent oldest first once it is back. The queue holds up to 1000 messages and 30 days, and lets monitor events go before security events. A change the CSMS made itself is not told back to it. Monitors of the kinds `Delta`, `UpperThreshold` and `LowerThreshold` can be set on every variable of the NTP controllers, and on every variable of `ClockCtrlr` but `DateTime`.


#### 3.2.7 Synchronization and Server Tests on Demand

Rounds come when they are due (section 3.2.3), and the read-only variables of sections 3.2.3 and 3.2.4 say how the last one went. Two questions they cannot answer: whether the time is legal time *now*, e.g. shortly before a dynamic tariff changes or right after a repair, and *where* a time server fails: in name resolution, at the connection, at its certificate, in the key exchange or at the time request. Two requests answer them. A CSMS sends them on behalf of an operator, or of a diagnostic agent ([Advanced Diagnostics](../AdvancedDiagnostics/README.md), *TestNetworkTimeSecure*):

| Request (CSMS → CS) | What the charging station does | Is it a round? |
|---------------------|--------------------------------|----------------|
| `SyncNetworkTime`   | It asks a group of time servers now, in a round as in section 3.2.3. | Yes, with every consequence of a round. |
| `TestTimeServer`    | It asks one client, step by step, and reports every step. | No. It changes nothing the legal time rests on. |

**Answered at once, reported later.** Both requests are answered at once, before anything is asked, and the outcome follows in a *NotifyNetworkTimeResultRequest* (CS → CSMS) with the `requestId` of the request, as a *GetReportRequest* is followed by *NotifyReportRequest*s. A round can take several times the `Timeout` of its group, once for every priority it needs, and OCPP-J asks each side to have only one request outstanding at a time: a response held back until the end of the round would hold up every other request of the CSMS to the charging station.

**Who may send them.** Neither request changes anything a scheduled round would not change anyway. They are therefore no *Diagnostic Control* requests, and may be used in production. Under [Signed OCPP Messages](../SignedMessages/README.md) they need the permission `nts:run` (its section 5.3). Before anything is asked, a `SyncNetworkTime` is entered in the log of the group (section 3) and a `TestTimeServer` in the security log, naming who asked: the CSMS, and the signer where the request was signed. The entries that follow record what was asked and what came of it, and nothing in them says who wanted it.

**Many charging stations.** A CSMS that asks many charging stations to synchronize, e.g. all of them before a tariff change, SHALL spread its requests over time, as the random intervals of section 3.2.3 spread the scheduled rounds: legal time servers are shared by everybody.

**New actions.** The three messages are new actions. Like every message, they may carry `customData` and `signatures`, which the tables below leave out.

*SyncNetworkTimeRequest*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|integer|Number *(Integer)*|Chosen by the CSMS. The *NotifyNetworkTimeResultRequest* carries it.|
|group|O|string[50]|String|The group to ask: an instance of `NTPClientGroupController`. Default: `legal`.|

- The round is a round as in section 3.2.3, begun now: with the enabled clients of the group, their priorities, the quorum `MinServers`, `Preflight` and `Timeout`.
- It counts as a round in every respect. A round that produces a time sets `LastCheck` and `LastOffset`, may make the time legal time again, and ends a run of failed rounds. A round that fails counts towards `ErrorLogging` and `MaxErrors`. Its offset is reported as `SettingSystemTime` when it reaches the threshold (section 2.2), and it is entered in the log of the group with what every client said. Whether it sets the clock or only verifies it is what every round of the charging station does (section 2.2).
- A CSMS that wants to know *why* rounds fail sends `TestTimeServer`, which counts for nothing. Sending `SyncNetworkTime` again and again brings a failing group to `MaxErrors` sooner.
- The next scheduled round is due as after any other round: at a random time between `MinInterval` and `MaxInterval` after this one.
- `Rejected` with the `reasonCode`
  - `UnknownGroup`: the group is no instance of `NTPClientGroupController`. The `additionalInfo` names the groups there are.
  - `Disabled`: the group is disabled.
  - `Busy`: a charging station MAY reject a request while a round or a test that was requested before is still running.

*TestTimeServerRequest*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|integer|Number *(Integer)*|Chosen by the CSMS. The *NotifyNetworkTimeResultRequest* carries it.|
|client|M|string[50]|String|The client to test: an instance of `NTPClientController`.|

- The charging station asks the client what a round would ask it, with the settings of the client (`Mode`, `Versions`, ports, `NTSKEServerURL`, `RootCAs`, pins, `AEADAlgorithm`) and the `Timeout` of its group, and reports every step as it happened: name resolution, connection, server authentication, key exchange and time request. A server that fails does so at one of these, and which one is the whole of what somebody needs to know.
- Only clients of the charging station can be tested: a mistyped name would otherwise be a key exchange with whoever answers to it. A server that is to be added is added as a disabled client first (section 3.2.5), and tested before it is enabled: disabled clients are tested as well. A client of a disabled group is not. A group that is switched off asks nobody, not even for a test, so that switching it off is a promise that nothing goes out on its behalf.
- A test is no round. `LastCheck`, `LastOffset`, `ErrorsInARow`, `Limited` and `LegalTime` stay as they are, no `SettingSystemTime` is reported, and the clock is neither set nor verified by it.
- Its key exchange is one of the client, though: the certificate is judged and pins are learned on first use as at any other key exchange, and a refusal is reported as there (sections 3.2.4 and 3.2.6). The charging station MAY keep the cookies it obtains for the client; `LastKeyExchange`, `CertificateFingerprint` and `Cookies` then show them.
- Who asked, and how the test ended, are entered in the security log. The steps are only in the notification.
- `Rejected` with the `reasonCode`
  - `UnknownClient`: the client is no instance of `NTPClientController`. The `additionalInfo` names the clients there are.
  - `Disabled`: the group of the client is disabled.
  - `Busy`: as above.

*SyncNetworkTimeResponse* and *TestTimeServerResponse*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|status|M|GenericStatusEnumType|String|`Accepted`: the round or the test has begun, and a notification will follow. `Rejected`: nothing is asked, and no notification follows.|
|statusInfo|O|StatusInfoType|Object|Why the request was rejected, with the `reasonCode`s above.|

*NotifyNetworkTimeResultRequest*

It is sent once, when the round or the test is over. It is not queued while the CSMS is out of reach: what a round found is kept in the variables of section 3.2.3 and in the log of the group, and a test is cheap to repeat.

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|integer|Number *(Integer)*|The `requestId` of the request.|
|generatedAt|M|dateTime|String *(ISO 8601)*|When the round or the test ended.|
|round|O|NetworkTimeRoundType|Object|The outcome of a `SyncNetworkTime`.|
|test|O|TimeServerTestType|Object|The outcome of a `TestTimeServer`.|

Exactly one of `round` and `test` is present. The *NotifyNetworkTimeResultResponse* has no properties.

Durations and offsets are decimal seconds, as the variables of section 3.2.3. An offset is the time of the servers minus the clock of the charging station, θ of [RFC 5905](https://datatracker.ietf.org/doc/html/rfc5905) section 8: positive when the clock is behind.

*NetworkTimeRoundType*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|group|M|string[50]|String|The group asked.|
|ok|M|boolean|Boolean|Whether the round produced a time.|
|duration|M|decimal|Number|How long the round took.|
|answered|M|integer|Number *(Integer)*|How many clients gave an answer that counts: of the deciding priority, or of the last one asked when none decided.|
|required|M|integer|Number *(Integer)*|The quorum `MinServers`.|
|agreeing|O|integer|Number *(Integer)*|How many of these answers agree: the largest set of them within `MaxDeviation` of one another (section 3.2.3). Absent when it equals `answered`.|
|offset|O|decimal|Number|The offset of the clock against the time of the round, as `LastOffset`: the median of the answers that agree. Absent when the round produced no time.|
|spread|O|decimal|Number|How far apart the answers of the deciding priority were (section 2.2).|
|deviationExceeded|O|boolean|Boolean|Whether the spread reached `MaxDeviation`. With `ok` false and `answered` not less than `required`, the servers disagree.|
|legalTime|O|boolean|Boolean|Legal group only: `NTPController.LegalTime` after the round.|
|legalTimeReason|O|string|String|Legal group only: `NTPController.LegalTimeReason` after the round, while the time is not legal time.|
|error|O|string[512]|String|Why the round produced no time.|
|clients|M|Array&lt;NetworkTimeClientType&gt;|Array&lt;Object&gt;|Every client asked, in the order of the priorities. Clients of priorities the round did not need are left out.|

*NetworkTimeClientType*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|client|M|string[50]|String|The client id.|
|host|M|string[253]|String|The server asked: the `ServerURL` of the client.|
|ok|M|boolean|Boolean|Whether its answer counts: it answered, and the answer was authenticated and plausible.|
|offset|O|decimal|Number|The offset its answer gave.|
|roundTrip|O|decimal|Number|The round-trip delay of its exchange.|
|keyExchange|O|`New`, `Reused`|String|Whether the round made a new NTS-KE handshake with it, or used cookies it held.|
|preflight|O|boolean|Boolean|Whether a preflight packet was sent first (`Preflight`).|
|signedResponse|O|boolean|Boolean|Where a signed response was asked for (`SignedResponses`): whether its signature was verified.|
|error|O|string[512]|String|Why its answer does not count.|

*TimeServerTestType*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|client|M|string[50]|String|The client tested.|
|host|M|string[253]|String|The server asked.|
|ok|M|boolean|Boolean|Whether the server answered with an authenticated time.|
|failedAt|O|TimeServerTestStageEnumType|String|The stage at which the test ended without a time. Absent when `ok` is `true`.|
|duration|M|decimal|Number|How long the test took.|
|offset|O|decimal|Number|The offset the answer of the server gave.|
|roundTrip|O|decimal|Number|The round-trip delay of the time request.|
|steps|M|Array&lt;TimeServerTestStepType&gt;|Array&lt;Object&gt;|What happened, step by step.|

*TimeServerTestStepType*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|elapsed|M|decimal|Number|When the step happened, in seconds since the test began.|
|stage|M|TimeServerTestStageEnumType|String|The stage the step belongs to.|
|level|M|`Info`, `Notice`, `Warning`, `Error`|String|`Notice`: a stage was passed, e.g. the certificate was validated. `Warning`: something that does not stop the test but deserves attention, e.g. a certificate that runs out within a week. `Error`: the step that ended the test.|
|text|M|string[512]|String|What happened, in English, for people and diagnostic agents to read. It is not meant to be parsed: what a machine is to evaluate is in the other properties.|

*TimeServerTestStageEnumType*

| Value | The step concerns |
|-------|-------------------|
| `Configuration` | the settings of the client: what is asked, where, on which ports |
| `NameResolution` | the name of the server and the addresses it resolves to |
| `Connection` | the TCP connection to the NTS-KE or NTP-over-TLS server, or the SSH connection in mode `NTSSSH` ([NTS-KE over SSH](NTS-over-SSH.md)) |
| `ServerAuthentication` | the TLS handshake, the certificate chain, `RootCAs` and pins, or the SSH host key |
| `KeyExchange` | the NTS-KE records: AEAD algorithm, cookies, and the NTP server and port they name |
| `TimeRequest` | the (NTS-protected) NTP request and its answer |

A client in mode `NTP` has no steps of the stages `Connection` to `KeyExchange`.

**Example.** A CSMS asks the legal group, and one of its three servers does not answer:

```
CSMS → CS:  [2, "7d1f", "SyncNetworkTime", { "requestId": 4711, "group": "legal" }]
CS → CSMS:  [3, "7d1f", { "status": "Accepted" }]
CS → CSMS:  [2, "a3c9", "NotifyNetworkTimeResult", {
                "requestId":    4711,
                "generatedAt":  "2026-11-10T14:03:12Z",
                "round": {
                    "group":              "legal",
                    "ok":                 true,
                    "duration":           3.021,
                    "answered":           2,
                    "required":           2,
                    "offset":             -0.00175,
                    "spread":             0.0007,
                    "deviationExceeded":  false,
                    "legalTime":          true,
                    "clients": [
                        { "client": "ptb1", "host": "ptbtime1.ptb.de", "ok": true,  "offset": -0.0021, "roundTrip": 0.0183, "keyExchange": "Reused" },
                        { "client": "ptb2", "host": "ptbtime2.ptb.de", "ok": false, "error": "No answer within 3 s." },
                        { "client": "ptb3", "host": "ptbtime3.ptb.de", "ok": true,  "offset": -0.0014, "roundTrip": 0.0171, "keyExchange": "New" }
                    ]
                }
            }]
CSMS → CS:  [3, "a3c9", {}]
```

The time is legal time, and the round says no more about `ptb2` than that it did not answer. A test of it says where:

```
CSMS → CS:  [2, "7d20", "TestTimeServer", { "requestId": 4712, "client": "ptb2" }]
CS → CSMS:  [3, "7d20", { "status": "Accepted" }]
CS → CSMS:  [2, "a3ca", "NotifyNetworkTimeResult", {
                "requestId":    4712,
                "generatedAt":  "2026-11-10T14:04:01Z",
                "test": {
                    "client":    "ptb2",
                    "host":      "ptbtime2.ptb.de",
                    "ok":        false,
                    "failedAt":  "TimeRequest",
                    "duration":  3.096,
                    "steps": [
                        { "elapsed": 0.000, "stage": "Configuration",        "level": "Info",   "text": "Asking ptbtime2.ptb.de: key exchange on port 4460, time on port 123, 3 second(s) allowed." },
                        { "elapsed": 0.011, "stage": "NameResolution",       "level": "Info",   "text": "'ptbtime2.ptb.de' resolves to 192.0.2.104, 2001:db8::104." },
                        { "elapsed": 0.094, "stage": "Connection",           "level": "Info",   "text": "Connected to 192.0.2.104, of 2 address(es) that were offered." },
                        { "elapsed": 0.094, "stage": "Connection",           "level": "Info",   "text": "Where the time went: name 11 ms, TCP 17 ms, TLS 38 ms, key exchange 27 ms." },
                        { "elapsed": 0.094, "stage": "ServerAuthentication", "level": "Info",   "text": "TLSv1.3, TLS_AES_256_GCM_SHA384, ALPN ntske/1." },
                        { "elapsed": 0.094, "stage": "ServerAuthentication", "level": "Notice", "text": "Validated: the chain ends at a root of the group 'ptb', and 'ptbtime2.ptb.de' is one of the server certificate's names." },
                        { "elapsed": 0.094, "stage": "KeyExchange",          "level": "Notice", "text": "The key exchange succeeded: AEAD_AES_SIV_CMAC_256, 8 cookie(s)." },
                        { "elapsed": 0.094, "stage": "KeyExchange",          "level": "Info",   "text": "It named no NTP server of its own, so the time is asked of this host." },
                        { "elapsed": 3.096, "stage": "TimeRequest",          "level": "Error",  "text": "The NTP request to 192.0.2.104:123 failed (Timeout): no answer within 3 s." }
                    ]
                }
            }]
CSMS → CS:  [3, "a3ca", {}]
```

The key exchange over TCP port 4460 went through, the time request over UDP port 123 got no answer: a firewall or a NAT on the way lets the one through and not the other (section 7).

*Reference implementation*: Every node of Open Charging Cloud has the command `syncNTS [<group>] [<time server>]` on its command line, at the console and over SSH. Without a time server it is `SyncNetworkTime`, with one `TestTimeServer`. The NTS page of the node has the same as the button *Sync now* and a *Test* button for every server, and its HTTP API has it again. All of them end in the same two functions of [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/WWCPNode.Diagnostics.cs), `SyncTimeAsync` and `TestTimeServerAsync`, check the same permission `nts:run`, and write the same log lines, apart from the one that says who asked. The round is a round as described above; the clock is verified, not set (section 2.2). Every step of a test carries its stage, and a test that ends without a time says where in `failedAt`. The command line tests only servers of the node, as specified here; the HTTP API tests a server by any name. The three messages are those of [WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP), for OCPP 2.1 and for OCPP 1.6 (section 3.3.5), and its Device Model bridge answers them for a node; who asked is written into the node's log, as the command line and the page write it. One requested round or test runs at a time, whichever version asked, and another is `Busy`; the rounds the node runs on its own are not counted, so a requested round may overlap a scheduled one, and the node checks at a fixed period, which a round on demand does not move. The command line of the CSMS of Open Charging Cloud ([CSMSCLI](https://github.com/OpenChargingCloud/CSMSCLI)) sends them to a connected charging station as `stationSyncNTS <station> [<group> | @<client>]`, waits for its `NotifyNetworkTimeResult` and writes it in the lines of `syncNTS`, so that what the station says lies beside what the CSMS says of its own time servers.


### 3.3 OCPP v1.6+SE Client Configuration

The following tables map the configuration of section 3.2 onto OCPP v1.6+SE configuration keys. A key `ntp.<group>.<name>` or `ntske.<group>.<name>` belongs to the group of that id. The groups of OCPP v1.6 are the well-known ones, `legal` and `local`. Further groups use the same keys with their own id, where a charging station has them, but they cannot be created via OCPP v1.6.

If a CSL (comma separated list) configuration setting is shorter than expected, e.g. the `ntp.legal.ports` list is shorter than the `ntp.legal.servers` list, the last value in the list is applied to all remaining items (here: servers). Empty entries are filled with the previous value, starting from the default value. Lists that are longer than expected will result in an error.

Servers and ports mean what they mean in section 3.2.4. In mode *NTS* the NTS-KE servers are those of `ntske.<group>.servers`, or those of `ntp.<group>.servers` when it is empty. The NTP server finally used is the one the NTS-KE response names.

A *ChangeConfiguration.req* changes one key at a time, so changes cannot be bundled as with `ACID` (section 3.2.5). A charging station SHALL therefore validate each key against the configuration as it would be after the change, and SHALL answer `Rejected` when the result would be inconsistent, e.g. fewer servers than `ntp.legal.minServers`. A CSMS has to change keys in an admissible order: add servers before it raises `minServers`, and lower `minServers` before it removes servers. In OCPP v1.6 `Rejected` carries no reason. The logging rules of section 3 apply unchanged: every change of a key of the legal group is an entry in the secure metrological log.

*Reference implementation*:
- The keys of this section are answered from the node's groups, and a change of one is made as the OCPP v2.x variables it stands for are changed, with the same checks and the same log entry. A list is per server, in the order of the configuration.
- New servers in `ntp.<group>.servers` take the settings of the last server, but none of its pins.
- As the node checks at one interval, `minInterval` and `maxInterval` each set it.
- `mode` is a list per server, as section 7.1 of [NTS Key Establishment over SSH](NTS-over-SSH.md) makes it, and takes the five values of `Mode`. One value is every server's. A list is written only for the servers it applies to in their mode, and `ntp.<group>.signedResponses` only for the servers with NTS. A new server in `ntp.<group>.servers` goes in the mode of the last.
- `ntp.<group>.versions` is a list per server, with the versions of one server separated by spaces (`"v5 v4, v4"`). `ntp.<group>.negotiatedVersion` is read-only, and reads `NegotiatedVersion` of each server. A list of `ntske.<group>.sshUserNames` that begins with an empty entry gives those servers the user of their mode: `ntske` in `NTSSSH`, `ntp` in `NTPSSH`.
- `ntp.timeAdjustmentReportingThreshold` is `ClockCtrlr.TimeAdjustmentReportingThreshold`, the threshold of the legal group; an empty value reports no offset.
- `ntske.<group>.aead` is a list like the others, except that an empty entry is a server that offers both algorithms, not the one before it.
- Not implemented are `ntp.reboot.*`. `ntp.<group>.signedResponses` is the group's: `true` where every client of the group asks, and set on every one.

#### 3.3.1 Common Configuration Keys

| Key Name      | req/opt  | Accessibility | Type       | Default Value | Example        | Description |
|---------------|----------|---------------|------------|---------------|----------------|-------------|
| ntp.reboot.allowJumps | optional | rw | Boolean | true          | -              | Allows immediate correction of large time discrepancies during the first synchronization steps after a reboot. |
| ntp.reboot.noCertTimeCheck | optional | rw | Boolean | false     | -              | Whether the *notBefore* and *notAfter* checks of NTS-KE and NTP-over-TLS server certificates can be skipped for the first time sync request per server immediately after a reboot, as the device might have started with a wrong internal time, e.g. due to not having an RTC or backup battery. |
| ntp.timeAdjustmentReportingThreshold | optional | rw | Integer | 5 | -           | Corrections of the clock, or measured offsets of it, of at least this many seconds are logged in the metrological log and reported as the security event `SettingSystemTime`. See `ClockCtrlr.TimeAdjustmentReportingThreshold` (section 3.2.1). |

The global key `ntp.enabled` of earlier versions of this paper is replaced by `ntp.<group>.enabled`.


#### 3.3.2 *Legal Group* Configuration Keys

| Key Name      | req/opt  | Accessibility | Type       | Default Value | Example        | Description |
|---------------|----------|---------------|------------|---------------|----------------|-------------|
| ntp.legal.enabled | required | rw          | Boolean    | true          | -              | Whether the legal group is asked. See `NTPClientGroupController.Enabled`. |
| ntp.legal.servers | optional | rw          | CSL String | ""            | "ptbtime1.ptb.de, ptbtime2.ptb.de, ptbtime3.ptb.de" | The legally recognized time servers, which may vary depending on the device’s country or location. See `NTPClientController.ServerURL`. |
| ntp.legal.ports   | optional | rw          | CSL String | "123"         | "123, 125"     | The NTP ports, per server. |
| ntp.legal.mode    | required | rw          | CSL String | "NTS"         | "NTS, NTPSSH"  | Per server: `NTS`, `NTSSSH`, `NTPTLS` or `NTPSSH`; `NTSSSH` and `NTPSSH` with the keys of NTS Key Establishment over SSH, section 7.1, and of NTP over SSH, section 7. `NTP` MUST NOT be used for the legal group. See `NTPClientController.Mode`. |
| ntp.legal.versions | optional | rw         | CSL String | "v4"          | "v5 v4, v4"    | The versions of NTP, per server; within the entry of a server separated by spaces, the preferred one first: `v5`, `v4`. In the example the first server is offered NTPv5 and NTPv4, the others NTPv4 only. See `NTPClientController.Versions`. |
| ntp.legal.negotiatedVersion | optional | r | CSL String | ""            | "v5, v4, v4"   | The version of NTP each server was spoken with at its last exchange that got an answer, per server; empty for a server not answered yet. See `NTPClientController.NegotiatedVersion`. |
| ntp.legal.priority | optional | rw         | CSL String | "0"           | "0, 0, 10"     | The priority, per server: servers with lower values are asked first, servers with the same value in parallel (section 3.2.3). |
| ntp.legal.delayAsym | optional | rw        | CSL String | "0"           | "0, -0.05"     | The delay asymmetry correction, per server, in milliseconds. See `NTPClientController.DelayAsymmetry`. |
| ntp.legal.delayVarAsym | optional | rw     | CSL String | "0"           | "+0.5, 0, -0.5" | See `NTPClientController.DelayVarAsymmetry`, per server. |
| ntp.legal.minInterval | optional | rw      | Integer    | 30            | 600            | The shortest time between two rounds, in seconds. See `NTPClientGroupController.MinInterval`. |
| ntp.legal.maxInterval | optional | rw      | Integer    | 1800          | 1800           | The longest time between two rounds, in seconds; shorter than `ntp.legal.maxAge`. See `NTPClientGroupController.MaxInterval`. |
| ntp.legal.preflight | optional | rw        | Integer    | -             | 60             | After this many seconds without a round, preflight packets are sent first. See `NTPClientGroupController.Preflight`. |
| ntp.legal.timeout | optional | rw          | Decimal    | -             | 3              | How long one exchange may take, in seconds. See `NTPClientGroupController.Timeout`. |
| ntp.legal.minServers | optional | rw       | Integer    | 2             | 3              | The quorum: how many servers of one priority must answer. See `NTPClientGroupController.MinServers`. |
| ntp.legal.maxDeviation | optional | rw     | Decimal    | 60            | 0.5            | The spread between the answers of one round, in seconds, that is accepted silently; a spread equal to or greater than it is recorded in the secure metrological log, and the round then has a time only when a majority of the answers agree within it. See `NTPClientGroupController.MaxDeviation`. |
| ntp.legal.errorLogging | optional | rw     | Integer    | 5             | 10             | The number of consecutive failed rounds that leads to an entry in the secure metrological log. When a round produces a time again, another entry is added. |
| ntp.legal.maxErrors | optional | rw        | Integer    | 10            | 20             | The number of consecutive failed rounds that leads to limited charging session features, e.g. dynamic tariff changes are no longer available, and an entry in the secure metrological log. When a round produces a time again, another entry is added. |
| ntp.legal.authority | optional | rw        | String     | ""            | "PTB"          | Who stands behind the time of the legal group. Without it the time is not legal time. See `NTPClientGroupController.LegalTimeAuthority`. |
| ntp.legal.tolerance | optional | rw        | Decimal    | 1             | 0.5            | How far the station's own clock may be from the time of the legal group and still be legal time, in seconds. See `NTPClientGroupController.LegalTimeTolerance`. |
| ntp.legal.maxAge  | optional | rw          | Integer    | 3600          | 3600           | How old the last round that produced a time may be and still be legal time, in seconds. See `NTPClientGroupController.LegalTimeMaxAge`. |
| ntske.legal.servers | optional | rw        | CSL String | ""            | "ntske1.example.org, ntske2.example.org" | The NTS-KE servers, per server. When empty and the mode is NTS, the servers of `ntp.legal.servers` are used. See `NTPClientController.NTSKEServerURL`. |
| ntske.legal.ports | optional | rw          | CSL String | "4460"        | "4460, 4461"   | The NTS-KE ports, per server. |
| ntp.legal.rootCAs | optional | rw          | CSL String | ""            | "legalTimeCA1, legalTimeCA1, legalTimeCA2" | The `certificateGroup` of `NetworkTimeRootCertificate` root CAs, per server. In the example the first two servers must chain to `legalTimeCA1`, the third to `legalTimeCA2`. When not set, every `NetworkTimeRootCertificate` root CA may vouch for the server, and when there are none, the root CAs of the system *(not recommended)*! |
| ntske.legal.certificatePins.*n* | optional | rw | CSL String | "" | "41C7…3F61"  | The certificate pins of the *n*-th server, numbered from 1 in the order of `ntp.legal.servers`. See `NTPClientController.CertificatePins`. |
| ntske.legal.rootPins.*n* | optional | rw  | CSL String | ""            | "9D2E…D8E"     | The root pins of the *n*-th server. See `NTPClientController.RootPins`. |
| ntske.legal.onPinMismatch | optional | rw | CSL String | "Refuse"     | "Refuse, Record" | Per server. See `NTPClientController.OnPinMismatch`. |
| ntske.legal.trustOnFirstUse | optional | rw | CSL String | "None"     | "Root, None"   | Per server. See `NTPClientController.TrustOnFirstUse`. |
| ntske.legal.minRefresh | optional | rw     | CSL String | "43200"       | "43200, 21600" | Per server, in seconds. See `NTPClientController.MinRefresh`. |
| ntske.legal.maxRefresh | optional | rw     | CSL String | "86400"       | "86400, 43200" | Per server, in seconds. See `NTPClientController.MaxRefresh`. |
| ntske.legal.aead  | optional | rw          | CSL String | "AES-SIV-CMAC-256" | "AES-SIV-CMAC-256, AES-128-GCM-SIV" | The AEAD algorithm, per server: `AES-SIV-CMAC-256` or `AES-128-GCM-SIV`. See `NTPClientController.AEADAlgorithm`. |
| ntp.legal.signedResponses | optional | rw  | Boolean    | false         | -              | Whether digitally signed responses are requested. See `NTPClientController.SignedResponses`. |

OCPP v1.6 limits a configuration value to 500 characters, so at most 7 fingerprints without colons fit into one pin key.


#### 3.3.3 *Local Group* Configuration Keys

The local group uses the keys of section 3.3.2 with `local` in place of `legal`, e.g. `ntske.local.ports`, except for `authority`, `tolerance` and `maxAge`, which exist for the legal group only. Its entries go to the security log, not to the secure metrological log (section 3). These keys differ from those of the legal group:

| Key Name      | req/opt  | Accessibility | Type       | Default Value | Example        | Description |
|---------------|----------|---------------|------------|---------------|----------------|-------------|
| ntp.local.enabled | required | rw          | Boolean    | false         | -              | Whether the local group is asked. |
| ntp.local.servers | optional | rw          | CSL String | ""            | "lc1.local, lc2.local" | Local time servers, e.g. running on OCPP Local Controllers, that shall be used as a shared local time source for use cases like *local load management*, for which having a consistent local time across devices is more important than having legal time accuracy. |
| ntp.local.mode    | required | rw          | CSL String | "NTS"         | "NTS, NTPTLS"  | Per server: `NTS`, `NTSSSH`, `NTPTLS`, `NTPSSH` or `NTP`. `NTP` should not be used unless further security measures protect it. |
| ntp.local.maxInterval | optional | rw      | Integer    | 3600          | 60             | The longest time between two rounds, in seconds. |
| ntp.local.errorLogging | optional | rw     | Integer    | 5             | 10             | The number of consecutive failed rounds that leads to an entry in the security log. When a round produces a time again, another entry is added. |
| ntp.local.maxErrors | optional | rw        | Integer    | 50            | 100            | The number of consecutive failed rounds that leads to a stop of the load management feature and an entry in the security log. When a round produces a time again, another entry is added. |


#### 3.3.4 OCPP v1.6+SE Minimal Example

```
ntp.legal.enabled     =  true
ntp.legal.servers     = "ptbtime1.ptb.de, ptbtime2.ptb.de, ptbtime3.ptb.de"
ntp.legal.mode        = "NTS"
ntp.legal.rootCAs     = "legalTimeCA"
ntp.legal.minServers  =  2
ntp.legal.authority   = "PTB"
```


#### 3.3.5 OCPP v1.6+SE Command Extensions

*InstallCertificateRequest*

The following defines a small extension for the *InstallCertificateRequest* defined within the OCPP v1.6 Security Extensions. The *CertificateUseEnumType* had been extended by *"NetworkTimeRootCertificate"*. The new *certificateGroup* property allows to group rootCAs of the same *CertificateUseEnumType*. Such a rootCA group can later specify which root CAs should be used to validate the TLS certificate presented by a TLS server configured in the network settings.

Different certificates of the same type and group will be combined into a single set. Duplicate certificates will be silently ignored.

The same certificate can belong to multiple groups, but must be uploaded separately for each group.

```
{
  "$schema": "http://json-schema.org/draft-06/schema#",
  "$id": "urn:OCPP:Cp:1.6:2020:3:InstallCertificate.req",
  "definitions": {
    "CertificateUseEnumType": {
      "description": "Indicates the certificate type that is sent.",
      "type": "string",
      "additionalProperties": false,
      "enum": [
        "CentralSystemRootCertificate",
        "ManufacturerRootCertificate",
        "NetworkTimeRootCertificate"
      ]
    }
  },
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "certificateType": {
      "$ref": "#/definitions/CertificateUseEnumType"
    },
    "certificateGroup": {
      "description": "A X.509 certificate group.",
      "type": "string",
      "maxLength": 50
    },
    "certificate": {
      "description": "A PEM encoded X.509 certificate.",
      "type": "string",
      "maxLength": 5500
    }
  },
  "required": [
    "certificateType",
    "certificate"
  ]
}
```

See also: [C# Reference Implementation](https://github.com/OpenChargingCloud/WWCP_OCPP/blob/master/WWCP_OCPPv1.6/Messages/Certificates/InstallCertificateRequest.cs)

*SyncNetworkTime.req*, *TestTimeServer.req* and *NotifyNetworkTimeResult.req*

These are the messages of section 3.2.7, with the same payloads and the same rules. They differ in three points, the first two because OCPP v1.6 has no client ids:
- *TestTimeServer.req* names the server by `group` and `server` (below). A name that `ntp.<group>.servers` does not list is `Rejected` with the `reasonCode` `UnknownServer`.
- In `round.clients` and in `test`, `client` is left out, and `host` names the server.
- The responses carry `statusInfo`, which responses of OCPP v1.6 otherwise lack, so that a rejection says why.

*TestTimeServer.req*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|Integer|Number *(Integer)*|Chosen by the CSMS. The *NotifyNetworkTimeResult.req* carries it.|
|group|O|String|String|The group of the server: `legal`, `local`, or the id of a further group the charging station has. Default: `legal`.|
|server|M|String|String|The server to test, by its name as `ntp.<group>.servers` lists it.|


### 3.4 Example Configuration Using Chrony

Chrony is an Open Source NTP client compatible with NTS, suitable for e.g. Linux based charging stations and licensed under the GNU General Public License version 2. It can be used as an underlying software for rapid prototyping.

Below is an example configuration for a charging station supporting multiple NTS servers with prioritized parallel querying:

```
# /etc/chrony/chrony.conf
# Primary servers
server ptbtime1.ptb.de iburst nts minpoll 6 maxpoll 10 prefer certset 1
server ptbtime2.ptb.de iburst nts minpoll 6 maxpoll 10 prefer certset 1
server ptbtime3.ptb.de iburst nts minpoll 6 maxpoll 10 prefer certset 1
minsources 2

# Secondary servers
server time.cloudflare.com iburst nts minpoll 6 maxpoll 10 certset 2
server nts.netnod.se       iburst nts minpoll 6 maxpoll 10 certset 3

# Configuration options
authselectmode require
driftfile /var/run/chrony/drift
ntsdumpdir /var/run/chrony
makestep 1.0 3
rtcsync

# Limit NTS certificate verification
nosystemcert
ntstrustedcerts 1 /etc/chrony/certs/ptb_ca.pem
ntstrustedcerts 2 /etc/chrony/certs/cloudflare_ca.pem
ntstrustedcerts 3 /etc/chrony/certs/netnod_ca.pem
```

This configuration:
- Queries ptbtime1.ptb.de and ptbtime2.ptb.de in parallel, selecting the best based on performance metrics.
- `minsources 2` tells chronyd to refuse to update the clock until two sources are simultaneously selectable.
- Enables real-time clock synchronization and step corrections for large time offsets.

More about PTB time servers:
- https://www.ptb.de/cms/ptb/fachabteilungen/abt9/gruppe-95/ref-952/zeitsynchronisation-von-rechnern-mit-hilfe-des-network-time-protocol-ntp.html
- https://www.ptb.de/cms/ptb/fachabteilungen/abt4/fb-44/ag-442.html
- https://www.ptb.de/cms/ptb/fachabteilungen/abt4/fb-44/fragenzurzeit/fragenzurzeit07.html
- https://www.ptb.de/cms/ptb/fachabteilungen/abt9/gruppe-95/ref-952.html
- https://www.ptb.de/cms/ptb/fachabteilungen/abt9/gruppe-95/ref-952/zeitsynchronisation-technische-hinweise.html
- https://uhr.ptb.de/analog



## 4. Secure Metrological Log Book

Secure metrological log books, also known as audit trails or tamper-evident event logs, are an established requirement for energy meters subject to legal metrology in the European Union and other regulated markets. These log books are used to record all relevant events affecting measurement results or the operational integrity of the device. This includes configuration changes, firmware updates, clock adjustments, error conditions, and all interactions that could impact the accuracy, traceability, or legal validity of measured values. Log entries must be immutable, cryptographically secured, and accessible for inspection by market surveillance authorities, verification bodies, and—in some jurisdictions—end users.

With the anticipated extension of metrological requirements to electric vehicle charging stations, these principles will also apply to the entire charging system, not just the integrated energy meter. For charging station manufacturers, this means implementing secure logging mechanisms at the system level. All critical events—such as configuration or tariff changes, firmware updates, time synchronization actions, communication faults, and security-relevant incidents—must be logged in a manner that is resistant to tampering and unauthorized modification. This typically requires the use of cryptographic signatures (e.g., digital signatures or HMACs), hardware-backed secure storage, and controlled access rights.

Furthermore, the log book must provide a clear, chronological record of all relevant activities, with timestamps that are synchronized via a secure mechanism such as NTS. The log data must be protected against deletion or alteration, and, in case of device failure, there must be provisions for data export and recovery. Regulatory frameworks often require that these logs are retained for a defined period (e.g., at least the legally mandated retention time for metrological data) and that the log format is standardized and machine-readable to facilitate audits.

For manufacturers, this introduces additional design and certification challenges. Secure storage, cryptographic modules, and mechanisms for log export and inspection must be integrated into the charging station architecture. Existing field devices may require hardware or firmware upgrades to meet these requirements. Moreover, the process for software updates and configuration changes must be tightly controlled and traceable, ensuring that every relevant action is securely logged and verifiable.

The Open Charge Point Protocol (OCPP) already specifies the concept of a ***security log***. OCPP defines which types of events—such as security incidents, configuration changes, firmware updates, and communication errors—should be recorded in this log. Furthermore, OCPP outlines standardized methods (such as the GetLog and LogStatusNotification messages) for remote access to these logs by authorized backend systems or operators.

However, the existing requirements in OCPP are intentionally kept abstract and primarily oriented toward classical IT log file management rather than strict legal metrology or advanced cybersecurity standards. The protocol’s specifications describe what must be logged and how logs can be retrieved, but they do not prescribe how the integrity, authenticity, or immutability of these logs should be technically enforced. For example, there are no explicit requirements for cryptographic protection, hardware-based secure storage, or mechanisms to detect and prevent tampering.

This gap is critical in the context of future metrological and cybersecurity regulations. As secure metrological log books become mandatory for charging stations, simply maintaining OCPP-compliant log files will no longer suffice. Manufacturers will be required to extend or harden their logging implementations to meet the demands of both legal metrology (e.g., audit-trail capability, standardized export, non-repudiation) and cybersecurity regulations (e.g., cryptographic signatures, tamper detection, access control).

The specifics of secure metrological log books are beyond the scope of this whitepaper and will be addressed in a forthcoming whitepaper.


## 5. Communication with Energy Meters

Within the European Union, almost all metrological regulations, specifically the [Measuring instruments (MID) Directive 2014/32/EU](https://single-market-economy.ec.europa.eu/single-market/european-standards/harmonised-standards/measuring-instruments-mid_en), apply primarily to energy meters, not to charging stations themselves. As a result, the requirements for legal metrology, conformity assessment, and data integrity have so far been limited to the meters integrated within or attached to charging infrastructure, but not to the charging stations as complete systems.

This situation may change with the upcoming revision of the EU MID, which is expected to be adopted by the end of 2025. The revised MID is planned to introduce a new instrument category specifically for electric vehicle charging stations. This will likely extend metrological requirements, such as type approval, conformity assessment, and data security, to the entire charging station, not just to the integrated/attached meter.

Such a regulatory change will have direct consequences for the hardware and system architecture of charging stations. Manufacturers will need to ensure that their devices, including all components relevant for measurement, data processing, and data storage, comply with the new legal metrology requirements. This may necessitate redesigning system boundaries, implementing secure and auditable data paths, and introducing tamper-evident hardware elements to meet both measurement accuracy and regulatory audit-trail standards.

This implies that, in the near future, while the regulatory framework will permit a more flexible interface between charging stations and energy meters, there will still be a strict requirement to extend secure time synchronization (originally implemented between the charging station controller and NTS servers) to the energy meter as well. As a consequence, unencrypted protocols such as Modbus/RTU, Modbus/TCP, or plain HTTP for communication between the controller and the meter will no longer be compliant, especially in light of the additional cybersecurity requirements imposed by regulations such as the [EU Radio Equipment Directive (RED)](https://single-market-economy.ec.europa.eu/sectors/electrical-and-electronic-engineering-industries-eei/radio-equipment-directive-red_en) and the [EU Cyber Resilience Act (CRA)](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act).

Nevertheless, detailed technical recommendations for securing this communication channel are beyond the scope of this white paper. One possible approach is to require that energy meters natively support NTS, allowing them to synchronize directly with external NTS servers or, alternatively to support at least a subset of NTS to be able to sync with the charging station controller acting as a embedded NTS server. This would ensure cryptographically secure time synchronization and data integrity throughout the measurement chain, thereby fulfilling both metrological and cybersecurity requirements.


## 6. NTP-over-TLS

Chapter 7 of the [Technical Guideline (BSI TR-03109-5)](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03109/TR-03109-5_Detailspezifikationen.pdf?__blob=publicationFile&v=11) of the German [Federal Office for Information Security](https://www.bsi.bund.de) describes how NTPv4 can be used in a proprietary ***NTP-over-TLS*** mode. Hereby the NTP client sends a normal NTPv4 request, but instead of using UDP transport it is sent within a TLS connection. The guideline specifies this for NTPv4 only. NTPv5 is carried on the same connections, each message behind a two-octet length, since its messages have no fixed size (section 6.1). A client in mode `NTPTLS` with `Versions` `v5, v4` offers NTPv5 inside the TLS connection and keeps to NTPv4 with a gateway that does not take up the offer (section 3.2.4). Mode `NTPSSH` carries the same messages in a channel of an SSH connection instead of TLS, each behind a two-octet length, for servers that are reached over SSH rather than with an X.509 certificate ([NTP over SSH](NTP-over-SSH.md)).

- TLS-Port: 443 or other
- The SMGW uses a TLS certificate using the X.509 v3 Extended Key Usage: [Time Stamping (OID 1.3.6.1.5.5.7.3.8)](https://oidref.com/1.3.6.1.5.5.7.3.8)
- Certificate Requirements of the Smart Metering PKI: [TLS nach TR-03116-4 Checkliste für Diensteanbieter](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03116/TLS-Checkliste.pdf?__blob=publicationFile&v=5)
- [Certificate Policy](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03109/PKI_Certificate_Policy.pdf?__blob=publicationFile&v=8) of the Smart Metering PKI
- List of all registered [SmartMeter-SubCAs](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Smart-metering/Smart-Meterin-PKI/Registrierte_Sub-CAs/registrierte_sub_cas_node.html)

- The client exposes the following information towards the charging station application:
  - Current Time (UTC)
  - Timestamp of last successful time synchronization
  - Maximum error (difference of system time from root time): `rootdelay/2 + rootdisp`
  - Estimated precision: `dispersion / jitter`


- [Network Time Protocol Best Current Practices](
https://datatracker.ietf.org/doc/rfc8633/)
  - Clients should respect rate-limit responses.
  - Vendors of embedded devices SHOULD include the ability to update the list of NTP servers.

### 6.1 NTPv5 over TLS

The guideline frames nothing: every message of NTP-over-TLS is the bare NTPv4 header of 48 octets, in both directions, and a receiver knows where one ends because all of them are that long. NTPv5 messages have no fixed size. As long as NTPv5 is an Internet-Draft, every request carries at least the Draft Identification extension field (§ 7.1 of the draft), and a response is as long as its request. So an NTPv5 message on a connection of NTP-over-TLS is preceded by its length, as it is in NTP over SSH ([NTP over SSH](NTP-over-SSH.md), section 3):

```
uint16  length    big-endian: the length of the NTPv5 message, without these two octets
byte[]  message   one NTPv5 message, exactly as it would be the payload of a UDP datagram
```

- **NTPv4 stays as the guideline has it**: 48 octets, without a length, without extension fields and without a MAC. A smart meter gateway that follows TR-03109-5 sees nothing new.
- **The first octet tells the framing**, message by message. That of an NTPv4 message carries its version, 1 to 4, in the bits VN (octet 0, bits 3 to 5). That of a length below 2,048 is below 8, so its bits VN are 0, which no NTP message has. A receiver reads one octet: VN 0 makes it the first octet of a length, anything else the first octet of a 48-octet NTPv4 message.
- **Lengths**: at least 48 octets, the size of the NTPv5 header, and at most 2,047, so that the first octet stays below 8. A server reads every length in that range. Nobody sends a longer message; a length outside the range is a protocol error.
- **Only NTPv5 behind a length**: a framed message of another version, and a bare one of version 5, are protocol errors. A protocol error ends the connection without an answer, as does a message that is no client request.
- **Answers in the framing of the request**: an NTPv5 response behind its length, an NTPv4 response bare. One connection may carry both, and that is what the negotiation of section 3.2.4 does: the offer of § 12 of the draft goes out in an NTPv4 request, and once the server echoes it the next request is NTPv5, on the same connection or on a new one.
- **One write per message**: the length and the message go to the connection in one write, so that they travel in one TLS record.
- **The offer and data minimization**: the reference timestamp is zero in a minimized request (Table 7.1 of the guideline). A client that offers NTPv5 sets it to the magic of § 12 of the draft instead. The magic is the same for every client and tells nothing about the one that sends it.
- **Checking a response**: the rules REQ.TA.NTP.ProcessResponse of the guideline apply to NTPv5 in its own terms. The client cookie takes the place of the origin timestamp (.30), the flag *Unsynchronized* that of leap indicator 3 (.50) - the client does not set it in its request, so an unsynchronized server does not answer at all (§ 10 of the draft), and a response that carries it is ignored - and version 5 is accepted where NTPv5 was asked for (.51). An NTPv5 response must also pass the checks of § 9.4 of the draft, which include naming the client's draft. The 9 seconds of .10 and the 1,000 seconds of .110 are the same, and so is the maximum error, `rootdelay/2 + rootdisp`.
- **Gateways of NTPv4 only**: what such a gateway makes of a framed message, the guideline does not say, and most will read 48 octets and fail. So `Versions` `v5` alone is not for smart meter gateways, and with `v5, v4` NTPv5 goes out only after the echo (section 3.2.4).

*(Reference implementation: Norn's `NTSServer` answers NTPv5 on its `NTPOverTLSPort` where `NTPv5` is enabled and echoes the offer, and `NTPOverTLSClient` asks with `QueryNTPv5` and `QueryNegotiated`. The [NTS Conformance Tests](https://github.com/Vanaheimr/NTSConformanceTests) check both ends. A charging station of Open Charging Cloud asks a server in mode `NTPTLS` in the rounds of its group with `NTPOverTLSClient`, on port 443 unless `ServerPort` names another. It speaks the versions of `Versions` and keeps the negotiation of `v5, v4` per server (section 3.2.4).)*





## 7. Operational Guide

CPOs must not only configure their charging stations, but also configure their network infrastructure including private APNs, Virtual Private Networks (VPNs) and#
private IPv4/v6 subnets and their CSMS to support NTS. Further they have to ensure compliance with local regulations like e.g., using Germany's PTB servers.

Two implementation options are presented: Direct access to custom or legal NTS servers and integration with a local Smart Meter Gateways (SMGWs) as a special
national solution for Germany.

### 7.1 Direct Access to Custom or Legal NTS Servers

### 7.2 Integration with Local Smart Meter Gateways (Germany-Specific)

### 7.3 Migration from NTPv4 to NTPv5

NTPv5 changes the packets of the NTS-protected NTP phase, not their protection: the NTS-KE handshake, the checks of the server's certificate, the keys derived from it (section 2.1) and the NTS extension fields stay as they are. What a migration has to take care of is the order in which servers and charging stations learn the new version, and the cookies a charging station holds.

**Who decides the version.** In modes `NTS` and `NTSSSH` the version is agreed on in the NTS-KE handshake (section 3.2.4). The charging station offers the versions of `Versions` in their order, `0x8001` for `v5` and `0` for `v4`, and the server answers with those it issues cookies for, of which the charging station speaks the first of `Versions`. A charging station set to `v5, v4` therefore needs no further change when its server learns NTPv5: it speaks NTPv5 from its next handshake on, at the latest `MaxRefresh` later, and until then NTPv4 with the cookies it holds. With a server that does not agree to NTPv5 it goes on with NTPv4. The answer of the server is authenticated, so nobody on the way can hold a charging station to NTPv4; in mode `NTP` anybody can (section 3.2.4).

**Cookies belong to one version.** The cookies of an NTS-KE response are for the version the handshake agreed on, and for no other. The keys of NTPv5 are those of NTPv4 (section 2.1), so it is not the keys that keep a cookie to its version. It is the server, which may write the version into the cookie and refuse it in requests of the other: an NTPv5 request with a cookie of NTPv4 then gets no time, and an NTPv4 request with a cookie of NTPv5 gets an NTS NAK (RFC 8915 §5.7). The draft does not require this of a server, and a charging station cannot know whether its server does it. Therefore:
- A charging station SHALL use a cookie only for the version agreed on in the handshake that issued it.
- When `Versions` of a client changes, the charging station SHALL discard the cookies it holds for that server and make a new NTS-KE handshake before it asks the server again, whatever `MinRefresh` says. `Cookies` then drops to 0, `LastKeyExchange` is the time of the new handshake, and `NegotiatedVersion` shows the version agreed on after its first exchange that got an answer.
- The same holds back from NTPv5 to NTPv4: a charging station whose `Versions` goes from `v5, v4` to `v4` makes a handshake of its own for NTPv4, and sends no cookie of NTPv5 in an NTPv4 request.

Signed responses (section 2.3) are asked for in either version, so `SignedResponses` does not hold a client to NTPv4.

A change of `Versions` is a change of the configuration like any other: for the legal group it is an entry in the secure metrological log (section 3), with `ntp.legal.versions` in OCPP v1.6 as with `Versions` in OCPP v2.x (section 3.3). The new handshake shows in the next round as `keyExchange` `New` (section 3.2.7).

**Order of the migration.**
1. The servers first. A server that learns NTPv5 goes on serving NTPv4 to every client that does not offer NTPv5, so nothing changes for the charging stations that have not been migrated yet. Its NTPv5 must be the draft of the charging stations' firmware (section 3.2.4).
2. Then the charging stations, with `v5, v4` and not with `v5` alone: a server that does not agree to NTPv5 still gives the time in NTPv4. The clients of one group may speak different versions, because the quorum of the group compares times, not versions (section 3.2.3), so a group keeps its quorum while its servers are migrated one after the other.
3. Then a monitor on `NegotiatedVersion` shows which servers have been taken up in NTPv5.
4. `v5` alone only where every server of the client has been seen speaking NTPv5, and not as long as NTPv5 is an Internet-Draft (section 3.2.4).

In modes `NTP`, `NTPTLS` and `NTPSSH` there are no cookies. The version changes with the echo of section 12 of the draft, at the next request, and so does a change of `Versions`.

*(Reference implementation: Norn's server writes the version into every cookie and refuses the cookie in the other version, as above. Norn's client sends no NTPv5 request under a handshake that agreed on NTPv4, and no NTPv4 request under one that agreed on NTPv5 alone. The [NTS Conformance Tests](https://github.com/Vanaheimr/NTSConformanceTests) check both directions on both sides.)*



## 8. Relation to Other White Papers

- [Critical Legal Time Services](../CriticalLegalTimeServices/README.md): the rationale of this paper. It explains why legal time must fail closed, why several servers must agree, and what a provider of legal time should publish for its clients: a signed policy, DNS records and a status API. Its `quorum.clients` corresponds to `MinServers` and `MaxDeviation` of the NTP Client Group Controller, and its managed networks (section 4.2) are the environment in which the configuration of this paper is communicated via OCPP.
- [Secure Name Resolution for OCPP](../SecureDNS/README.md): NTS-KE servers are found by name, so time synchronization is only as trustworthy as name resolution. Its components are named alike, and pins, `OnPinMismatch` and trust on first use mean the same there.
- [Safe & Secure Device Model Updates](../SafeAndSecureDeviceModelUpdates/README.md): the `ACID` and `BASE` *DataConsistencyModel* and the conditional updates used in section 3.2.5.
- [NTS Key Establishment over SSH](NTS-over-SSH.md) (draft): NTS-KE as an SSH subsystem for managed networks without an X.509 PKI of their own. It keeps the NTS-protected NTP of section 2.2 unchanged and specifies the variables of SSH that the mode `NTSSSH` of the NTP Client Controller (section 3.2.4) needs.
- [NTP over SSH](NTP-over-SSH.md) (draft): NTP itself in a channel of an SSH connection, the mode `NTPSSH` of section 3.2.4, for stations that cannot reach UDP port 123. It is to SSH what NTP-over-TLS (section 6) is to TLS.
- [NTS Client Configuration for OCPP](NTSClientConfiguration.md): the configuration reference of the reference implementation's time client - every setting of this paper, of NTS Key Establishment over SSH and of NTP over SSH in the configuration file, the Device Model and the OCPP 1.6 keys side by side, how a time server is authenticated over TLS, over SSH and not at all, and where the implementation differs from this paper.
- [Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md): its diagnostic tool *TestNetworkTimeSecure* is the pair of requests of section 3.2.7, and its diagnostic agents are among those who send them.
- [Signed OCPP Messages](../SignedMessages/README.md): who may send the requests of section 3.2.7, under the permission `nts:run`.



## References

- [PTB Leaflet: Time server / Time server infrastructure for intelligent measuring systems](https://www.ptb.de/cms/fileadmin/internet/fachabteilungen/abteilung_8/8.5_metrologische_informationstechnik/8.51/PTB-8.51-MB09-ZS-EN-V07.pdf)


## Acknowledgements

The initiative to enhance the security and accuracy of time synchronization in EV infrastructure was launched at the "Bonner Eichrechtstage."    
Special thanks also go to the technical departments of the German PTB for their detailed specification and implementation support.



## ToDo's

- In Deutschland wird die gesetzliche Zeit entsprechend § 6 Einheiten- und Zeitgesetz (EinhZeitG) [6] von der PTB dargestellt und verbreitet („Gesetz über die Einheiten im Messwesen und die Zeitbestimmung (Einheiten- und Zeitgesetz - EinhZeitG)“, Bundesgesetzblatt, Jahrgang 2016 Teil 1 Nr. 35, Februar 1985, zuletzt geändert am 18. Juli 2016.)
- Für die Prüfung muss die Dokumentation eine detaillierte Beschreibung der Anbindung and die PTB-Zeitserver enthalten. 
- Wie viele und welche Zeitservern der PTB, NTP-Standard, verwendetes Authentifizierungsverfahren
- Die Verbindung zwischen Messgerät und PTB-Zeitserver darf nicht an einem Proxy o. Ä. unterbro-chen werden, sondern muss bis zum Endgerät getunnelt werden.
- Empfohlen wird eine stündlicher Verbindungsaufbau zum PTB-Zeitserver (siehe auch: PTB-A 50.7 [1], Abschnitt 3.1.7.)
- RootCA Änderungen müssen dann durch Logbucheinträge in einem rechtlich relevanten Logbuch nach PTB-A 50.7 [1], Abschnitt 3.1.6 protokolliert werden.
- WELMEC-Leitfadens 7.2 [10] erfüllen müssen. Bei Verwendung eines Universalbetriebssystems befinden sich Anforderungen im Merkblatt „Konfiguration von Universal-Betriebssystemen für Messgeräte“ [11], welche aufzeigen, wie die Software gegen unzulässige Eingriffe und Veränderun-gen abgesichert werden kann. 
- Das Betriebssystem der Komponenten GW-Admin-Server, ist zusätzlich nach PTB-A 50.8 [2] Ab-schnitt 9 gegen unzulässige Eingriffe und Veränderungen zu sichern. (PTB-A 50.8 [2], Abschnitt 8.1 (g))
- 
