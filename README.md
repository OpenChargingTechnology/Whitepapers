# EV Charging Infrastructure ICT Whitepapers

<!-- description: Open technical whitepapers on EV charging cybersecurity, OCPP, OCPI, metrology, CRA compliance and secure protocols. -->

All white papers presented here are published under the [Creative Commons Attribution Share Alike 4.0 International (CC-BY-SA 4.0)](https://creativecommons.org/licenses/by-sa/4.0/). This means you are free to share, adapt, and build upon the content, even for commercial purposes, as long as you give appropriate credit and distribute your work and contributions under the same license.

We actively encourage your collaboration and contributions. Whether you found a mistake, have suggestions for improvement, or want to extend a topic with new insights: *Pull Requests* are welcome and highly appreciated. Help us make these resources better, more accurate, and more useful for the entire e-mobility community.

Let’s advance the future of interoperable, secure, and open electric vehicle infrastructure... together.

## 1. Hop-by-Hop Communication Security

### 1.1 Authenticated Time Synchronization (NTP/NTS)

- [Secure Time Synchronization for OCPP v1.6 and v2.x](SecureTimeSync/README.md) (EU RED/CRA, EU MID)
- [Critical Legal Time Services](SecureTimeSync/CriticalLegalTimeServices.md): time as legal evidence, and why legal time fails closed (EU MID)
- [Synchronization and Time Server Tests on Demand for OCPP](SecureTimeSync/SyncNetworkTime.md): `SyncNetworkTime` and `TestTimeServer`, `syncNTS` on the command line (EU RED/CRA, EU MID)
- [NTS Key Establishment over SSH](SecureTimeSync/NTS-over-SSH.md) (EU RED/CRA)
- [NTP over SSH](SecureTimeSync/NTP-over-SSH.md) (EU RED/CRA)
- [NTS Client Configuration for OCPP](SecureTimeSync/NTSClientConfiguration.md): every setting of the time client and how time servers are authenticated over TLS and SSH, or not at all (EU RED/CRA, EU MID)
- [Time-Stamp Protocol over OCPP](SecureTimeSync/TSP-over-OCPP.md): RFC 3161 trusted time stamps carried inside OCPP (`RequestTimeStamp`), relayed by a Local Controller or CSMS to an internal Urdr TSA or an external eIDAS QTSP without trusting the relay (EU MID, EU RED/CRA, eIDAS) *(Concept paper)*
- [NTS-over-OCPP](SecureTimeSync/NTS-over-OCPP.md) *(Upcoming)*


### 1.2 Secure Domain Name Service (DNS)

- [Secure Name Resolution for OCPP v1.6 and v2.x](SecureDNS/README.md) (EU RED/CRA)
- [DNS over SSH](SecureDNS/DNS-over-SSH.md) (EU RED/CRA), and as an Internet-Draft: [draft-friedland-dns-over-ssh](SecureDNS/draft-friedland-dns-over-ssh.md) *(not yet submitted)*
- [DNS Client Configuration for OCPP](SecureDNS/DNSClientConfiguration.md): every setting of the DNS client and how name servers are authenticated over TLS, SSH and Multicast DNS (EU RED/CRA)
- [DNS over OCPP](SecureDNS/DNS-over-OCPP.md): DNS messages inside OCPP, to the Local Controller or CSMS a station is connected to anyway (EU RED/CRA)
- [DNS Push Notifications for OCPP](SecureDNS/DNS-Push.md): changed records pushed to the stations at once, over TLS, SSH or OCPP (EU RED/CRA)
- [QueryDNS](SecureDNS/QueryDNS.md): a CSMS has a charging station resolve a name with its own name servers, pins and root CAs, and learns what it got (EU RED/CRA)
- [SSH Host Key Fingerprints in the DNS (SSHFP)](SecureDNS/SSHFP.md): SSH clients adopt host key pins from SSHFP records, at a DNSSEC level per entry (EU RED/CRA)

- DNS Service Records for High-Availability *(Upcoming)*


### 1.3 Secure Connections (WebSocket/SSH)

- [Secure Connections between Charging Stations, Local Controllers, Gateways and Backends](SecureConnections/README.md)  (EU RED/CRA)


### 1.4 Secure Energy Meter Communication (Modbus)

- [Secure Modbus for Charging Stations and Local Controllers](SecureModbus/README.md): Modbus/TCP, Modbus/TLS, Modbus over WebSocket and Modbus over SSH side by side, the meters of a station, the OCPP 2.x Device Model `ModbusTLSClientController`, profiles, and what has been decided to come (EU RED/CRA, EU MID)
- [Modbus/TLS](SecureModbus/ModbusTLS.md): SunSpec roles in TLS client certificates, which identity reads and which writes, and how a meter is authenticated by root CAs, root groups, pins and trust on first use (EU RED/CRA, EU MID)
- [Modbus over SSH](SecureModbus/ModbusSSH.md): the subsystem `modbus@open.charging.cloud`, host key pins and trust on first use with probation, and SunSpec roles by login group (EU RED/CRA)


## 1.5 EV Communication (ISO 15118)

- [Chargy in the Vehicle: Meter Readings, Vehicle-Side Measurement and a Signed Charging Report over ISO 15118](ChargyInTheVehicle/README.md) (EU MID) *(Concept paper)*
  - [Vehicle Measurements, Signed Confirmations, and Clock Comparison in Charge Transparency Records (CTR)](ChargyInTheVehicle/CTR-EV-Extensions.md) (EU MID) *(Concept paper)*
- [ISO 15118 over SSH: an SSH server in place of the SECC's TLS server](ISO15118-over-SSH/README.md) (EU RED/CRA) *(Concept paper)*

*Upcoming:*

- [ISO 15118-Computer Science Edition](ISO15118-CSE/README.md)




## End-to-End Communication Security

### 2.1 Metrological Data Transport (mCBOR)

JSON has become the de facto standard for data representation within the EV charging ecosystem. However, its loosely defined semantics and implementation-dependent behavior introduce ambiguities that complicate the precise and interoperable exchange of metrological data, often requiring many additional conventions and workarounds.

A more expressive alternative is *Concise Binary Object Representation (CBOR)*, a compact, binary data format that extends the JSON data model with additional data types and more precise representations and extension points, addressing many of JSON's limitations. EVQI therefore builds upon CBOR, extending it with domain-specific data structures and semantics for the precise, interoperable, and verifiable exchange of metrological measurements and related information.

- [Metrological CBOR (CBOR Tag 44252)](MetrologicalCBOR/README.md) (EU MID)
  - Implementations in C# ([MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET)), TypeScript ([MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS)), Python ([MetrologicalCBOR.PY](https://github.com/Vanaheimr/MetrologicalCBOR.PY)) and Rust ([MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS)) share a [conformance suite](https://github.com/Vanaheimr/MCBORConformanceTests).
- [OCPP over CBOR and Metrological CBOR (mCBOR)](MetrologicalCBOR/OCPP-over-CBOR.md): why CBOR and Tag 44252 are a better fit for OCPP than JSON, JSON and CBOR mixed on one connection over WebSocket and SSH, namespaces and versions of actions, COSE signatures across mixed JSON/CBOR hops, and the `MessageEncodingController` device model component (EU RED/CRA, EU MID)


### 2.2 EVQI End-to-End Security

EV charging infrastructure inherently relies on multi-hop communication, where data passes through multiple intermediaries across different administrative and security domains. In such environments, transport-layer security mechanisms such as TLS or SSH are insufficient to guarantee the end-to-end authenticity, integrity, and, where required, confidentiality of transmitted data. While they secure individual communication channels, intermediaries and internal attackers may still access, modify, or forge data.

Therefore, an additional layer of end-to-end digital signatures, encryption, and enforceable security policies is required to preserve data authenticity and confidentiality across communication boundaries, reduce the attack surface, and protect against compromised or malicious intermediaries, including internal attackers.

- [Signed OCPP Messages](SignedMessages/README.md) (EU RED/CRA)
- [Role-Based Access Control (RBAC) in EV Charging Infrastructure](RBAC/README.md) (EU RED/CRA, EU NIS2, EU MID):
  - [Role-Based Access Control from Signed OCPP Requests and Responses](RBAC/OCPPRoleBasedAccess.md) (EU RED/CRA, EU NIS2, EU MID) *(Draft)*
- [Roles and Rights of Connections: Signatures, Logins and Peers](SecureConnections/ConnectionRolesAndRights.md) (EU RED/CRA)
- [Advanced OCPP v2.x Device Model](AdvancedDeviceModel/README.md):
  - [Safe & Secure OCPP v2.x Device Model Updates](AdvancedDeviceModel/SafeAndSecureDeviceModelUpdates.md)
  - [Structured & Typed Values for the OCPP v2.x Device Model](AdvancedDeviceModel/StructuredDeviceModelValues.md) *(Draft)*
  - [Role-Based Access Control (RBAC) for the OCPP v2.x Device Model](AdvancedDeviceModel/RoleBasedDeviceModelAccess.md) *(Draft)*
- [Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy](ChargyVerificationReports/README.md): the checked files, the rules, the result, the software identity, the signed replay of a verification service, an independent time stamp and the signature of a calibration officer in one package that a third party can replay (EU MID) *(Concept paper)*





## 3. EVQI Roaming Security

Beyond secure, authenticated machine-to-machine communication, the EV charging ecosystem still lacks comprehensive mechanisms to ensure the authenticity, integrity, and verifiability of charging station location data, real-time availability and status information, metrological energy measurements, and pricing information throughout the entire charging process.

At the same time, the past 15 years have exposed the practical limitations of traditional, centralized Public Key Infrastructure (PKI) approaches, such as those adopted by ISO 15118. The EV charging ecosystem spans numerous independent stakeholders and administrative domains, making it poorly suited to centralized trust models that concentrate authority in the hands of a few dominant actors.

Rather than relying on hierarchical, top-down trust structures with multiple Root CAs consolidated into centrally or politically governed certificate trust lists, **EVQI adopts a decentralized, graph-based PKI and trust model** that distributes authority among independent participants in the EV roaming ecosystem.

The goal is not merely to secure communication channels and implicitly trust whatever data arrives through them, but to establish **end-to-end verifiable authenticity and integrity of the EV charging data itself**, independently of the communication channels and intermediaries involved.

- [WWCP/POI Data Model](https://github.com/OpenChargingCloud/WWCP_POI)
- [Charging Tickets: Charging on an EMSP's Word, Without Saying Who](ChargingTickets/README.md) (EU GDPR, OCPI)



## 4. Protocol Specific Extensions

## 4.1. Open Charge Point Protocol (OCPP)

- [Advanced Diagnostics with Self and Integration Tests for OCPP](AdvancedDiagnostics/README.md) (EU RED/CRA, EU NIS2)
- [Ad hoc Payments via Secure Dynamic QR-Codes for OCPP and OCPI](SecureDynamicQRCodes/README.md) (EU AFIR, EU RED/CRA)
- [OCPP 2.x Firmware Updates with Software Separation](FirmwareUpdateSeparation/README.md) (EU RED/CRA, EU MID)
- [ISO 15118 via OCPP 2.1](ISO15118ViaOCPP/README.md) (EU RED/CRA)
- [The ISO 15118 Tunnel](ISO15118ViaOCPP/ISO15118Tunnel.md) (EU RED/CRA, EU NIS2, GDPR)
- [Certificate Enrollment over OCPP](CertificateEnrollment/README.md): `EnrollCertificate`, one request for every key a station or Local Controller holds - its client and server certificates, Modbus/TLS identities, the credentials of log and firmware servers, key-agreement certificates and SSH keys - with JSON-LD extensions per use case (EU RED/CRA)


*Upcoming:*

- [TCP/IP Networking Configuration](TCPIPNetworkingConfiguration/README.md)
- [Open Charge Context Protocol (OCCP)](OCCP/README.md)
- [Ad hoc payments via Bluetooth LE (BLE)](AdHocPaymentsBLE/README.md)
- [Ad hoc payments via Near Field Communication (NFC)](AdHocPaymentsNFC/README.md)


## 4.2 Open Charge Point Interface (OCPI)

*Upcoming:*

- [OCPI over WebSocket and SSH](OCPI/OCPI-over-WebSocket-and-SSH.md)
- [Time-Based One-Time Passwords as 2nd Factor Authentication](OCPI/OCPIwithTOTPAuth.md) (EU RED/CRA)


## 4.3 Open InterCharge Protocol (OICP)

*Upcoming:*

- [OICP v2.3 Peer-to-Peer Mode](OICP/OICPv2.3_P2PMode.md)


## 4.4 Open Automated Demand Response (OpenADR)

*Upcoming:*

- [OpenADR and OCPP v2.1 Interoperability](OpenADR-OCPPv2.1/README.md)





## 5. Cybersecurity Regulations and Standards

- Measuring Instruments Directive (EU MID)
- Radio Equipment Directive (EU RED)
  - [EN 18031](RegulationsAndStandards/EN18031.md)
- [EU Cyber Resilience Act (EU CRA)](RegulationsAndStandards/EUCyberResilienceAct.md)
  - [EN 40000](RegulationsAndStandards/EN40000.md)
- Network and Information Security 2 (EU NIS2)
- General Data Protection Regulation (EU GDPR)
- Payment Services Directive 2 (EU PSD2)



## Acknowledgements

This work is partially funded by the [CyberStand.eu](https://cyberstand.eu) project under the [European Commission’s](https://commission.europa.eu) [Horizon Europe](https://research-and-innovation.ec.europa.eu/funding/funding-opportunities/funding-programmes-and-open-calls/horizon-europe_en) programme. The support of [CyberStand.eu](https://cyberstand.eu) in advancing cybersecurity standardization across critical digital infrastructures, including the e-mobility sector, is gratefully acknowledged.

This repository is part of an ***Open Access*** effort to document and structure ongoing work related to the *Information and Communication Technology (ICT)* and *Cybersecurity* aspects of *Electric Vehicle (EV) Charging Infrastructure*. Its contents may change at any time as new knowledge, regulatory requirements, or technical insights emerge. It reflects the author's and contributors' technical and editorial input and do not necessarily represent the official position of the [CyberStand.eu](https://cyberstand.eu) consortium or the [European Commission](https://commission.europa.eu).

Open Source implementations are partially funded by the [NGI Zero Commons Fund](https://nlnet.nl/commonsfund/) and is published within the [Open Charging Cloud](https://github.com/OpenChargingCloud) and [Open Charging Community](https://github.com/OpenChargingCommunity) GitHub repositories.


<p align="center">
    <img src="images/EN_FundedbytheEU_RGB_POS.png" alt="Funded by the European Union" height="40">
    <img src="images/NGI0_tag.svg" alt="Funded by NLnet NGI Zero Commons" height="40">
</p>
