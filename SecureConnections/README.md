
## 1. EVQI Secure Transport

To reduce attack surfaces and meet cybersecurity requirements arising from regulations such as the *EU Cyber Resilience Act (EU CRA)* and *NIS2 Directive (EU NIS2)*, the EVQI project defines a wide range of modern transport protocols and protocol extensions to secure communication between all devices within the EV charging infrastructure eco system. Unlike many existing EV charging communication standards, EVQI emphasizes ***cryptographic agility***, giving charging infrastructure operators explicit control over the cryptographic algorithms and security policies deployed within their networks. This enables cryptographic mechanisms to evolve as security requirements change, without requiring fundamental protocol redesigns. ***Post-Quantum Cryptography (PQC)*** is therefore an integral part of the EVQI security architecture, with support designed into all relevant protocol layers rather than treated as a future add-on.

Today's EV charging infrastructure is often connected to the public Internet and public Cloud providers. However, growing cybersecurity threats and increasingly stringent security requirements are driving the adoption of restricted or isolated private networks. In such environments, relying on public infrastructure services such as the ***Web Public Key Infrastructure (Web PKI)***, *Domain Name Services (DNS)* and *Time Synchronization (NTP/NTS)* can be impractical, particularly when external services for certificate issuance, renewal, revocation checking, name resolution, or time synchronization are inaccessible or deliberately restricted.

There are three approaches for establishing authenticated and encrypted communication with a server or remote application _without_ depending on *Web Public Key Infrastructure (Web PKI)* services:
1. **Private PKI**: Deploying and maintaining a dedicated private X.509 Public Key Infrastructure, including certificate authorities, certificate lifecycle management, and trust distribution. This typically follows a hierarchical, top-down trust model, which becomes more complex when devices belonging to different administrative domains need to communicate securely, but do not share a common set of *Root CAs*.
2. **TLS v1.3 RAW Public Keys**: Using TLS with raw public keys instead of (self-signed) X.509 certificates, as specified in [RFC 7250](https://www.rfc-editor.org/info/rfc7250/), establishes trust through external key provisioning, public-key pinning, or another suitable trust mechanism. This preserves the TLS v1.3 security protocol while eliminating the need for X.509 certificate management.
3. **SSH-based trust**: Leveraging the Secure Shell (SSH) ecosystem, which traditionally follows a decentralized, bottom-up trust model based on explicitly trusted public keys. Host and application identities can be established through preconfigured public keys, secure provisioning/pairing, or *Trust on First Use (TOFU)* followed by an independent verification process. Once trusted, these keys are pinned to their respective hosts or applications, allowing subsequent connections to detect unexpected changes in host or application identity. For larger deployments SSH also supports a more centralized, CA-based trust model through OpenSSH certificates without introducing the complexity of a X.509 PKI.

The fundamental distinction for these three approaches is therefore not encryption strength, but how trust is established, distributed, and maintained. Hierarchical PKIs delegate trust through certificate authorities, whereas decentralized approaches establish trust directly between communicating peers. Both SSH and TLS can support different server trust models, depending on their configuration.

For ***Client Authentication***, HTTPS supports application-layer mechanisms such as **HTTP Basic Authentication**, as well as transport-layer authentication through **mutual TLS (mTLS)** via client certificates. SSH also provides built-in support for traditional username/password authentication and public-key authentication, with the latter being the preferred approach in almost all modern deployments.

Since reliable and authenticated time synchronization is already an important requirement in EV charging infrastructure, we propose a third option: ***Time-based One-Time Passwords (TOTP) Authentication***. It follows a similar approach to password based authentication, but replaces the static password with an automatically generated, short-lived authentication code that typically changes every 30 seconds. Consequently, a compromised one-time password can only be exploited within a limited time window, while the underlying shared secret will never be transmitted over the wire and thus remains secure.

An additional TOTP security feature is ***TOTP Authentication with Channel Binding***. By incorporating cryptographic keying material obtained through the ***TLS v1.3 or [SSH Key Exporter](../SSHKeyExporter/README.md)*** into the TOTP generation process, authentication codes become bound not only to a specific time window but also to the individual TLS or SSH connection. This prevents an intercepted authentication code from being replayed over a different TLS or SSH connection. The result is a lightweight, time-dependent, and cryptographically channel-bound client authentication mechanism that avoids the complexity of client-side X.509 certificate management while providing stronger replay protection than conventional password-based authentication.


### 1.1 EVQI over HTTP/1.1, HTTP/2 and HTTP/3 WebSockets

***HTTP WebSockets over HTTP/1.1*** is the standard protocol for OCPP communication between *Charging Stations*, *Local Controllers*, *OCPP Gateways* and *Charging Station Management Systems (CSMS)*. It provides a low-latency, low-overhead communication channel, but is limited to a single transport pipeline and therefore suffers from head-of-the-line blocking, e.g. when large domain model transmissions delay the token real-time authorization. By allowing HTTP/2 and HTTP/3 as underlying WebSockets transport protocols opens up the possibility to use multiple independend communication channels which helps to reduce head-of-the-line blocking and opens up the possibility of priority queues for improved *Quality-of-Service (QoS)* in EV charging.

The transport security of HTTP WebSocket-based communication relies on the *Web Public Key Infrastructure (Web PKI)*. Its trust model is based on trusted third parties: *Certification Authorities (CAs)* issue certificates binding public keys to domain names, the *Domain Name System (DNS)* provides a globally coordinated namespace, and sufficiently accurate system clocks, typically synchronized via *Network Time Protocol/Network Time Security (NTP/NTS)*, enable trustworthy certificate validity checks.

Together with proper certificate chain validation and hostname verification, these mechanisms establish whether a remote endpoint is authorized to represent the expected service. Thus, when connecting to "example.org", a client can authenticate the server and detect attempts to impersonate it, even when the client has never seen the server before and even when an attacker controls parts of the network path.

- [Resilient, high-available and pooled parallel Connections](AdvancedConnections.md)
- [EVQI Transport: Multi-Channel Communication between Charging Stations and CSMS](Multi-Channel%20Communication.md) (EU RED/CRA, EU MID)
- [CSMS Migration with EVQI Transport Extensions](CSMSMigration.md) *(Concept paper)*
- [TLS Client/Server Configuration for OCPP v2.x](../TLSConfiguration/README.md) (EU RED/CRA)

- [Time-Based One-Time Passwords (TOTP) for M2M Authentication](../TimeBasedOneTimePasswords/README.md) (EU RED/CRA)
- [Alternative HTTP Authentication Methods for OCPP](HTTPAuthExtensions.md) (EU RED/CRA)
- [HTTP Basic Authentication with Time-Based One-Time Passwords](OCPPwithHTTPBasicAuthPlusTOTP.md) (EU RED/CRA, OCPP)

- TLS Channel Binding


### 1.2 EVQI over SSH

SSH is widely known for *Secure Shell (SSH)*, *Secure File Transfer Protocol (SFTP)*, and encrypted *TCP Tunneling*. However, its extensible connection protocol also supports additional application-layer protocols through dedicated SSH channels and named subsystems. This makes SSH an interesting alternative transport and authentication framework for private EV charging infrastructure networks, particularly when decentralized trust relationships between known devices are desirable and operating a dedicated X.509 PKI would introduce unnecessary complexity.

- [DNS over SSH](../SecureDNS/DNS-over-SSH.md) (EU RED/CRA), and as an Internet-Draft: [draft-friedland-dns-over-ssh](../SecureDNS/draft-friedland-dns-over-ssh.md) *(not yet submitted)*
- [NTS Key Establishment over SSH](../SecureTimeSync/NTS-over-SSH.md) (EU RED/CRA)
- [NTP over SSH](../SecureTimeSync/NTP-over-SSH.md) (EU RED/CRA)
- [OCPP over SSH](SSH-Transport.md) (EU RED/CRA)
- [ISO 15118 over SSH](../ISO15118-over-SSH/README.md) (EU RED/CRA) *(Concept paper)*

- [SFTP for Logfile Uploads and Firmware Downloads](../SFTP-FileTransfers/README.md) (EU RED/CRA)
- [SSH Authentication Extensions for OCPP](../SSHAuthExtensions/README.md) (EU RED/CRA)

- [Secure SSH Configuration](SecureSSHConfiguration/README.md)
- [SFTP for Logfile Uploads and Firmware Downloads](../SFTP-FileTransfers/README.md) (EU RED/CRA)

- [SSH Keying Material Exporter](../SSHKeyExporter/README.md), compared with the TLS v1.3 exporter
- SSH Channel Binding: [section 2.12 of the SSH Keying Material Exporter](../SSHKeyExporter/README.md#212-channel-binding), and as built for NTS Key Establishment over SSH: the NTS-KE record [SSH Key Binding](../SecureTimeSync/nts-ke-ssh-key-binding.md), which derives the NTS keys from the SSH exporter (EU RED/CRA)

