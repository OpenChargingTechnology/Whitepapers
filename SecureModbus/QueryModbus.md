# QueryModbus: How a Charging Station Asks Its Meter

**Version 0.2, Draft**, 2026-12-06

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [OpenChargingCloud/WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP) (OCPP 1.6 and 2.1), [OpenChargingCloud/ChargingStation](https://github.com/OpenChargingCloud/ChargingStation) (the meters of a charging station), [OpenChargingCloud/CSMS](https://github.com/OpenChargingCloud/CSMS)

*QueryModbus* is a request of a CSMS to a charging station, and its response: the charging station sends one Modbus request - a read or a write of registers - to the meter of one of its EVSEs, and reports what came back, down to the bytes. It is one of the *Diagnostic Tools* of [Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md#diagnostic-tools), and the sibling of [QueryDNS](../SecureDNS/QueryDNS.md); it is specified here, beside [Secure Modbus](README.md), whose transports, identities, roles, pins and host keys it tests.

This tool asks the charging station to talk to its meter **the way the charging station itself talks to it**: over the transport its configuration names (Modbus/TLS, a WebSocket or SSH), from its own place in the network, holding the meter to its own root CAs, pins and host keys, and signing in as it signs in - with the TLS client identity of the right SunSpec role over Modbus/TLS ([Modbus/TLS](ModbusTLS.md), section 3), with the credentials of the meter's connection over a WebSocket or SSH ([Modbus over SSH](ModbusSSH.md), section 2). It answers the questions a CSMS cannot answer from its own side: whether the station reaches its meter at all, whether it believes the meter's certificate or host key, which identity and role it showed, and what the meter answered - registers, or a Modbus exception.

Beyond that, it can **deliberately sign in differently**: with another identity of the station's certificate store, with a fresh key nobody knows, or with nothing at all. That is how a CSMS proves that a meter refuses what it has to refuse - a read identity that tries to write, a certificate of a CA the meter does not trust, an SSH key it was never given. The request and its response are small and fully described below, so that an AI agent can call the tool through the CSMS without any further tool specification.


## Contents

1. [The tool](#1-the-tool)
2. [How the station signs in](#2-how-the-station-signs-in)
3. [How the meter is believed](#3-how-the-meter-is-believed)
4. [OCPP v1.6](#4-ocpp-v16)
5. [OCPP v2.x](#5-ocpp-v2x)
6. [Examples](#6-examples)
7. [Reference implementation](#7-reference-implementation)
8. [Decisions](#8-decisions)
9. [Relation to other white papers](#9-relation-to-other-white-papers)


## 1. The tool

**Which device is asked.** The meter of one EVSE, as the station reads it: the `meters` entry of that EVSE, or `ModbusTLSClientController[evse]` in the Device Model ([Secure Modbus](README.md), section 5) - or a meter named by its id, `meter` instead of the EVSE: the instance of `ModbusTLSClientController` whose meter it is (decided by Achim on 2026-12-11, [Secure Modbus](README.md), section 9.7.3). A request names one of the two. A charging station takes either; the ids of its meters are the numbers of their EVSEs, so that `"meter": "2"` asks the meter of EVSE 2. A Local Controller, whose meters are of no EVSE, takes only `meter`. Only a configured meter can be asked. A charging station SHALL NOT send Modbus requests to an address it is not configured with: the firewall of a meter network admits only what is written down, and a charging station that connects to arbitrary addresses on request would be a probe inside the operator's network - as for QueryDNS, which asks configured name servers only. The **unit address** is the meter's own (`Unit`) unless the request names another: a meter standing in front of another meter ([Modbus/TLS](ModbusTLS.md), section 5.2) or a gateway passes requests on by it.

**Which Modbus functions.** The four the station itself uses, which are all a SunSpec device needs:

| Function | Name | What the request carries | Operation |
|---|---|---|---|
| 3 | Read Holding Registers | `address`, `count` (1 to 125) | read |
| 4 | Read Input Registers | `address`, `count` (1 to 125) | read |
| 6 | Write Single Register | `address`, `values` with one value | write |
| 16 | Write Multiple Registers | `address`, `values` (1 to 123 values) | write |

Addresses are as they go on the wire: SunSpec's are absolute, so the marker `SunS` of a SunSpec device is read at 40000, not at 39999. Every value is a register, a whole number from 0 to 65535. The station builds the Modbus PDU itself; a CSMS cannot send arbitrary bytes.

**Read or write decides who the station is.** Over Modbus/TLS a read is signed in with the read identity and a write with the write identity, exactly as the station chooses them for itself ([Modbus/TLS](ModbusTLS.md), section 3): a write is never signed in with the read identity, and where no write identity is configured, nothing is written unless the request names one (section 2).

**Which connection.** Over Modbus/TLS every QueryModbus has a **connection of its own**, closed after the response: a TLS connection shows one identity for as long as it lasts, and the connection the meter is read on shows the read identity. Over a WebSocket or SSH the request goes over the **station's existing connection** to the meter, between its own reads - the answer the station would get - unless the request signs in differently (section 2) or asks for `newConnection`, which opens a connection of its own with the configured credentials, to test the handshake as it goes now. The response says which (`connection`).

**One response.** Like QueryDNS, QueryModbus needs no intermediary responses: opening a connection and the exchange are each limited by `timeout` (default 5 seconds, at most 60), and the response carries the whole result. A CSMS SHALL wait at least twice `timeout`, plus the time a name takes to resolve, for it.

**Accepted and Rejected.** `Accepted` means that the station tried to put the request to the meter. What came of it - registers, a Modbus exception, a meter that was not believed, a meter that refused the station, a meter that could not be reached - is part of the response (`outcome`) and no reason for `Rejected`. In particular, a meter that refuses a deliberately wrong identity is an `Accepted` request with the outcome `Refused` or `Exception`: that is the answer the CSMS asked for. `Rejected` means that nothing was sent, for one of these reasons, given as `statusInfo.reasonCode` in OCPP v2.x and as `reasonCode` in OCPP v1.6, and in words in `error` in both versions:

| reasonCode | Meaning |
|-|-|
| `UnknownEVSE` | `evseId` (`evse`) names no EVSE of the station. |
| `NoMeter` | No meter is read at this EVSE, or the node has no meter of the id `meter` names. |
| `UnsupportedFunction` | `function` is not 3, 4, 6 or 16. |
| `InvalidRequest` | `address`, `count`, `values` or `unit` are missing, out of range, or do not fit the function: a read without `count` or with `values`, a write without `values`, function 6 with more than one value, registers running past 65535. |
| `UnknownIdentity` | `identity` is no TLS identity of the station's certificate store, or has no private key. |
| `IdentityDisabled` | `identity` is switched off in the certificate store. |
| `NoIdentity` | Nothing was named and the station has no identity of its own for this: a write to a meter without a write identity, or a read where the store holds no identity with a SunSpec role. |
| `NotApplicable` | `identity` names a TLS identity where the transport has no TLS client certificate (`ws://`, `ssh://`), or `credentials` asks for what the transport cannot do. |
| `NotConnected` | Over a WebSocket or SSH the existing connection was asked for, and it is down. |
| `WriteRoleRequired` | A write was asked while a transaction runs at the EVSE, signed in as someone the station does not know may write (section 1). |
| `Busy` | Another QueryModbus to the same meter has not been answered yet. |

**What QueryModbus does not change.** A QueryModbus changes nothing of the station's configuration and nothing of how it reads its meter: it judges the meter exactly as the station's own connections do, but learns nothing on trust on first use, writes no host key down to wait for an administrator, records no pin mismatch as evidence, and sends no security event of its own - its response is the report. The station's own reading of the meter goes on; a QueryModbus over the existing connection waits for the read in flight.

**What a write changes.** A write changes the meter. What it may change is the meter's decision, by the SunSpec role it gives the identity or login the station signed in with ([Modbus/TLS](ModbusTLS.md), section 1; [Secure Modbus](README.md), section 4.3): a QueryModbus can do no more than the identities and credentials the station holds, and the station does not filter registers, because it does not know every meter's register map. A station that holds no identity above `GridServiceSunSpec` cannot write a meter's network or protection settings through QueryModbus either.

**The certificate and the role decide, nothing else** (decided by Achim on 2026-12-06). There is no switch of the station that allows or forbids writes: whether a write is carried out is the meter's decision by the role of whoever signed in, as it is for every write of the station itself. A global switch would be too strict, and it would protect less than the role does: a station that may write at all may write what its role allows. For the same reason, **a write is allowed while a transaction runs** at the EVSE: a meter may need one then - to be asked for an intermediate signed meter value, for example - and with the right role it is carried out.

**During a transaction the station checks the role as well** (decided by Achim on 2026-12-06). While a transaction runs at the EVSE, a write is sent only signed in as someone the station knows may write; otherwise it is `Rejected` with `WriteRoleRequired`, and nothing reaches the meter:

| Transport | Sent during a transaction |
|---|---|
| Modbus/TLS | with a certificate whose SunSpec role may write: `GridServiceSunSpec` or higher - the write identity, or one named by `identity`. Not with a certificate with `ReadOnlySunSpec`, without a role, or with `credentials` `Ephemeral` or `None`. |
| WebSocket, SSH | with the configured credentials of the meter's connection only: the role is the login's group at the meter, which the station cannot see, and the connection is the one the operator set up for the station's own writes. Not with `identity`, `Ephemeral` or `None`. |

A transaction is the wrong time to test whether a meter refuses what it has to refuse: a test write that the meter does let through would change the meter of a running, signed session. Outside a transaction the station does not check the role, so that exactly such tests can be made (Q4).

**Who asked.** A charging station SHALL write every QueryModbus into its log, with the CSMS that asked, the identity or credentials it signed in with, and what came back - a write as a change of the meter. It MAY require the request to be signed by an entity with diagnostic rights, as for the *Diagnostic Control* requests of [Advanced Diagnostics](../AdvancedDiagnostics/README.md#diagnostic-control); a station that does SHOULD require it for writes at least.


## 2. How the station signs in

By default the station signs in **as it signs in for itself**. Two optional properties of the request change that, to test what a meter refuses:

- **`identity`** names one TLS identity of the station's certificate store, by its id, to be shown **instead of the configured one**: over Modbus/TLS as the client certificate of the Modbus/TLS handshake, over `wss://` as the client certificate of the WebSocket's TLS handshake (`ClientIdentity`, [Secure Modbus](README.md), section 9.8). It is taken as it is: its SunSpec role, whether it has one at all, and its validity are **not** checked, because showing a certificate with the wrong role, without a role, or out of its validity is exactly what such a test is for. It SHALL be in the store with its private key and SHALL NOT be switched off: switching an identity off is an administrator's decision that a diagnostic does not override.
- **`credentials`** says how the station signs in otherwise:

| `credentials` | Modbus/TLS (`mbaps://`) | WebSocket (`ws://`, `wss://`) | SSH (`ssh://`) |
|---|---|---|---|
| `Configured` *(default)* | the read or write identity, as the station chooses it, or `identity` | the login, password or one-time password and client identity of the connection, or `identity` as client certificate | the login of the URL and the connection's way of signing in: the station's SSH key, a password or a one-time password |
| `Ephemeral` | a **fresh key and a self-signed certificate**, made for this request and thrown away, carrying the least SunSpec role the operation needs (`ReadOnlySunSpec` to read, `GridServiceSunSpec` to write) | the configured way of signing in with a **secret nobody knows**: a random password or one-time password secret, or over `wss://` with a client certificate a fresh self-signed one | the configured way of signing in with a secret nobody knows: a **fresh Ed25519 key**, a random password or one-time password secret |
| `None` | **no client certificate** at all | no `Authorization` header and no client certificate | the SSH authentication method `none` |

`Ephemeral` answers "does the meter refuse a key it was never given?", `None` "does the meter refuse whoever does not sign in?", and `identity` "does the meter refuse this certificate - of a foreign CA, without a role, expired - or this role for this register?". `identity` together with `credentials` other than `Configured` is `InvalidRequest`. Every way but the configured one opens a connection of its own.

**Private keys never go over OCPP** ([Secure Modbus](README.md), section 5.2), not even for a test. An identity a CSMS wants the station to show has to be in the station's store first: by a signing request on the station, an import, or `EnrollCertificate` with the certificate type `ModbusTLSClientCertificate` once that is built ([Secure Modbus](README.md), section 9.4). A wrong certificate made for a test is therefore an ordinary identity of the store, which an administrator can see and remove; `Ephemeral` needs none.

**The response says whom the station showed** (`signedInAs`): the way it signed in, the id, SunSpec role, fingerprint and validity of the TLS identity, or the login and the fingerprint of the SSH key - never a password or secret.


## 3. How the meter is believed

The station holds the meter to exactly what its configuration holds it to, and nothing a request says relaxes that: a meter's certificate is judged by its root CAs, root group and pins ([Modbus/TLS](ModbusTLS.md), section 4; G1 and G5 of [Secure Modbus](README.md)), its host key by its host key pins ([Modbus over SSH](ModbusSSH.md), section 3). A meter that is not believed gets **no request** - a Modbus request, a password and a one-time password are sent to the meter the station believes, or to nobody - and the outcome is `Untrusted`. The response says what the station made of the meter all the same (`meter`):

| Transport | `meter.status` |
|---|---|
| Modbus/TLS, `wss://` | the values of `ModbusTLSClientController[evse].CertificateStatus` ([Secure Modbus](README.md), section 9.1): `Accepted`, `Recorded`, `Tolerated`, `PinMismatch`, `Untrusted`, `WrongName`, `NoCertificate` |
| SSH | `Accepted` (a pinned host key), `Learned` (learned on first use, on probation), `Recorded` or `Tolerated` (matching no pin, let through by `Record` or `Accept`), `PinMismatch` (matching no pin, refused), `Awaiting` (shown under `Ask` and not believed), `WeakAlgorithms` (no strict key exchange) |
| `ws://` | none: a meter over plain WebSocket is believed by nothing ([Secure Modbus](README.md), section 3) |

With `meter.status` `Learned` or `Awaiting` the station did not learn and did not write down anything (section 1): over a connection of its own, a host key it would learn on first use is believed for this one request - under `HostKey` - or not at all - under `Ask` -, and the station's own connection decides for itself when it next connects.


## 4. OCPP v1.6

*QueryModbusRequest:*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|evse|O|Integer|Number *(Integer ≥ 1)*|The EVSE whose meter is asked, as *n* of the configuration keys `meters.<n>.…`. Either this or `meter`.|
|meter|O|String|String *(1..50)*|The meter asked, by its id, as *id* of the configuration keys `meters.<id>.…`. Either this or `evse`; a request that names both or neither cannot be read.|
|unit|O|Integer|Number *(Integer 0..255)*|The Modbus unit address. Default: the meter's own (`meters.<n>.unit`).|
|function|M|Integer|Number *(Integer)*|The Modbus function: 3, 4, 6 or 16.|
|address|M|Integer|Number *(Integer 0..65535)*|The first register, as on the wire.|
|count|O|Integer|Number *(Integer 1..125)*|For a read: how many registers.|
|values|O|Array&lt;Integer&gt;|Array&lt;Number&gt;|For a write: the values, each 0..65535; one for function 6, 1 to 123 for function 16.|
|identity|O|String|String *(≤ 64)*|The id of the TLS identity of the certificate store to show instead of the configured one (section 2).|
|credentials|O|String|String|`Configured` *(default)*, `Ephemeral` or `None` (section 2).|
|newConnection|O|Boolean|Boolean|Over a WebSocket or SSH: open a connection of its own with the configured credentials instead of using the existing one. Default: false.|
|timeout|O|Integer|Number *(Integer 1..60)*|Seconds for opening the connection and for the exchange, each. Default: 5.|
|signatures|M/O|Array&lt;Signature&gt;|Array&lt;Object&gt;|An (optional) enumeration of cryptographic signatures.|

*QueryModbusResponse:*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|status|M|GenericStatus|String|`Accepted` when the station tried to put the request to the meter, `Rejected` when nothing was sent.|
|reasonCode|O|String|String|With `Rejected`: the reason code of section 1.|
|evse|O|Integer|Number|The EVSE whose meter was asked.|
|unit|O|Integer|Number|The unit address the request was sent to.|
|function|O|Integer|Number|The Modbus function.|
|address|O|Integer|Number|The first register.|
|count|O|Integer|Number|How many registers were read or written.|
|transport|O|String|String|`mbaps`, `ws`, `wss` or `ssh`.|
|url|O|String|String|Where the meter was asked, without a password.|
|connection|O|String|String|`Existing` (the station's own connection) or `New` (one of its own, closed again).|
|outcome|O|String|String|With `Accepted`: `Answered` (the meter answered the request), `Exception` (the meter answered with a Modbus exception), `Untrusted` (the station did not believe the meter and sent nothing), `Refused` (the meter refused the station's handshake or sign-in), `Unreachable` (no connection could be opened), `TimedOut` (no answer within `timeout`) or `Failed` (anything else, said in `error`).|
|registers|O|Array&lt;Integer&gt;|Array&lt;Number&gt;|With a read answered: the registers, the first at `address`.|
|exceptionCode|O|Integer|Number *(Integer 1..255)*|With `Exception`: the Modbus exception code, e.g. 1 for a function the meter does not allow this role.|
|exception|O|String|String|With `Exception`: its name: `IllegalFunction`, `IllegalDataAddress`, `IllegalDataValue`, `ServerDeviceFailure`, `Acknowledge`, `ServerDeviceBusy`, `MemoryParityError`, `GatewayPathUnavailable`, `GatewayTargetDeviceFailedToRespond`, or the number.|
|requestPDU|O|String|String|The Modbus PDU sent, in hexadecimal: function code and data, without the MBAP header.|
|responsePDU|O|String|String|The Modbus PDU received, in hexadecimal.|
|signedInAs|O|ModbusClient|Object|Whom the station showed the meter (below).|
|meter|O|ModbusMeterAuthentication|Object|What the station made of the meter (below).|
|runtime|O|Integer|Number *(Integer ≥ 0)*|How long the whole request took, in milliseconds.|
|error|O|String|String|Why nothing was sent (`Rejected`), or what went wrong (`Accepted`), in words.|
|signatures|M/O|Array&lt;Signature&gt;|Array&lt;Object&gt;|An (optional) enumeration of cryptographic signatures.|

*ModbusClient:*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|credentials|M|String|String|`Configured`, `Named` (the request's `identity`), `Ephemeral` or `None`.|
|method|M|String|String|`Certificate`, `Password`, `TOTP`, `SSHKey` or `None`; over `wss://` with both a password and a client certificate, `Password`.|
|login|O|String|String|The login, over a WebSocket or SSH.|
|identity|O|String|String|The id of the TLS identity shown; absent for an ephemeral one.|
|role|O|String|String|The SunSpec role in the certificate shown; absent where it carries none.|
|fingerprint|O|String|String|The SHA-256 fingerprint of the certificate or of the SSH public key shown.|
|notAfter|O|DateTime|String|The end of the validity of the certificate shown.|

*ModbusMeterAuthentication:*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|accepted|M|Boolean|Boolean|Whether the station went ahead with the meter.|
|status|M|String|String|The verdict, with the values of section 3.|
|certificateFingerprint|O|String|String|The SHA-256 fingerprint of the certificate the meter showed.|
|rootFingerprint|O|String|String|The SHA-256 fingerprint of the root CA its chain ended at.|
|hostKeyFingerprint|O|String|String|The SHA-256 fingerprint of the SSH host key the meter showed.|
|tlsVersion|O|String|String|The TLS version of the connection, e.g. `TLSv1.3`.|
|cipherSuite|O|String|String|The cipher suite of the connection.|


## 5. OCPP v2.x

*QueryModbusRequest:*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|evseId|O|Integer|Number *(Integer ≥ 1)*|The EVSE whose meter is asked, the instance of `ModbusTLSClientController` ([Secure Modbus](README.md), section 5.2). Either this or `meter`.|
|meter|O|String|String *(1..50)*|The meter asked, by its id: the instance of `ModbusTLSClientController` whose meter it is. Either this or `evseId`; a request that names both or neither cannot be read.|
|unit|O|Integer|Number *(Integer 0..255)*|The Modbus unit address. Default: `ModbusTLSClientController[evse].Unit`.|
|function, address, count, values, identity, credentials, newConnection, timeout|||| As in OCPP v1.6.|
|signatures|M/O|Array&lt;Signature&gt;|Array&lt;Object&gt;|An (optional) enumeration of cryptographic signatures.|
|customData|O|CustomData|Object|Optional custom data.|

*QueryModbusResponse:*

The properties of OCPP v1.6, with `statusInfo` instead of `reasonCode` and `evseId` instead of `evse`, and:

In neither version does the response repeat a meter id: its `meter` is what the node made of the meter, and `evse` (`evseId`) names the EVSE where the meter asked is one's.

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|statusInfo|O|StatusInfo|Object|With `Rejected`: the `reasonCode` of section 1, and `error` as `additionalInfo`.|
|evseId|O|Integer|Number|The EVSE whose meter was asked.|
|customData|O|CustomData|Object|Optional custom data.|


## 6. Examples

*The SunSpec marker,* read from the meter of EVSE 1 over Modbus/TLS, as the station reads it:

```json
[2, "40000001", "QueryModbus", {
    "evseId":   1,
    "function": 3,
    "address":  40000,
    "count":    2
}]
```

```json
[3, "40000001", {
    "status":      "Accepted",
    "evseId":      1,
    "unit":        1,
    "function":    3,
    "address":     40000,
    "count":       2,
    "transport":   "mbaps",
    "url":         "mbaps://10.0.0.5:802",
    "connection":  "New",
    "outcome":     "Answered",
    "registers":   [ 21365, 28243 ],
    "requestPDU":  "039C400002",
    "responsePDU": "030453756E53",
    "signedInAs":  { "credentials": "Configured", "method": "Certificate",
                     "identity": "3f2a9c1d0b7e6a55", "role": "ReadOnlySunSpec",
                     "fingerprint": "7A1C…E402", "notAfter": "2028-03-31T23:59:59Z" },
    "meter":       { "accepted": true, "status": "Accepted",
                     "certificateFingerprint": "41C7…3F61", "rootFingerprint": "9D2E…0D8E",
                     "tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256" },
    "runtime":     61
}]
```

*The wrong role,* a write signed in deliberately with the read identity - the meter has to refuse it with exception 1:

```json
[2, "40000002", "QueryModbus", {
    "evseId":   1,
    "function": 6,
    "address":  40094,
    "values":   [ 1 ],
    "identity": "3f2a9c1d0b7e6a55"
}]
```

```json
[3, "40000002", {
    "status":        "Accepted",
    "evseId":        1,
    "function":      6,
    "address":       40094,
    "count":         1,
    "transport":     "mbaps",
    "connection":    "New",
    "outcome":       "Exception",
    "exceptionCode": 1,
    "exception":     "IllegalFunction",
    "requestPDU":    "069C9E0001",
    "responsePDU":   "8601",
    "signedInAs":    { "credentials": "Named", "method": "Certificate",
                       "identity": "3f2a9c1d0b7e6a55", "role": "ReadOnlySunSpec" },
    "meter":         { "accepted": true, "status": "Accepted" },
    "runtime":       48
}]
```

*A key nobody gave the meter,* over SSH - the meter has to refuse the sign-in:

```json
[2, "40000003", "QueryModbus", {
    "evseId":      2,
    "function":    3,
    "address":     40000,
    "count":       2,
    "credentials": "Ephemeral"
}]
```

```json
[3, "40000003", {
    "status":     "Accepted",
    "evseId":     2,
    "transport":  "ssh",
    "url":        "ssh://cs001@10.0.0.6:2222",
    "connection": "New",
    "outcome":    "Refused",
    "signedInAs": { "credentials": "Ephemeral", "method": "SSHKey", "login": "cs001",
                    "fingerprint": "SHA256:q0p4…Zx8" },
    "meter":      { "accepted": true, "status": "Accepted",
                    "hostKeyFingerprint": "SHA256:Hc2b…9Lw" },
    "error":      "The meter at 10.0.0.6:2222 refused the sign-in of cs001: no method left (publickey).",
    "runtime":    212
}]
```


## 7. Reference implementation

*Built* (2026-12-06): WWCP_OCPP [908b23f6](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/908b23f6f2b2a7bd6230f4f8be04c3d0d9ef32ab), WWCP_Node [1293219](https://github.com/OpenChargingCloud/WWCP_Node/commit/129321901840b5b82602b74e56140f2a93fde5c1), ChargingStation [98bdd1c](https://github.com/OpenChargingCloud/ChargingStation/commit/98bdd1c01b01084bf8a5de8ad497a5e42d18570b).

- **The contract.** `IModbusQueryNode` in WWCP_OCPP_Node: `QueryModbusAsync(ModbusQuery)` answers a `ModbusQueryResult` - Rejected with one of the reason codes of section 1 (`ModbusQueryRefusals`) where nothing was sent, otherwise the outcome with `ModbusQueryClient` (whom the node showed the meter) and `ModbusQueryMeter` (what it made of the meter). WWCP_OCPP knows no meter: the node answers, and OCPP, the command line and the web interface all get that one answer.
- **OCPP 1.6 and 2.1.** `QueryModbusRequest` and `QueryModbusResponse` as vendor extensions beside QueryDNS, in JSON and CBOR; `DeviceModelBridge` answers both through `IModbusQueryNode`, naming the sender as who asked, and a node without meters answers Rejected `NoMeter`. Numbers out of the Modbus range reach the node, which rejects them with a reason code instead of a CALLERROR. A read needs `diagnostics:read`, a write `diagnostics:run`. The command `queryModbus (<evse> | meter:<id>) <function> <address> (<count> | <value> …) [unit <n>] [as <identity> | ephemeral | none] [new] [timeout <s>]` at the command lines of the CSMS and the central system. `meter` (2026-12-11, WWCP_OCPP [b863661a](https://github.com/OpenChargingCloud/WWCP_OCPP/commit/b863661a27ad1dfa3b3732e121a97ce70e787d1b), ChargingStation [2d9f5df0](https://github.com/OpenChargingCloud/ChargingStation/commit/2d9f5df065f5583288c981b48cbb201e5162ea09)): `ModbusQuery.Meter` beside `EVSE`; a station asks the meter of the EVSE of that number.
- **Over a WebSocket or SSH** (WWCP_Node `QueryMeterAsync`): over the connection that is up, or one of its own, signed in as configured, with the named TLS identity (`wss://` only), ephemerally - a fresh self-signed certificate with the SunSpec role the request needs, a random password or TOTP secret, a fresh Ed25519 key - or with nothing. The meter is held to its connection's pins, root CAs and host keys; nothing is learned, written down or told as a security event.
- **Over Modbus/TLS** (ChargingStation `QueryModbusAsync`): always a connection of its own, as the configured read or write identity, a named one whatever its role, an ephemeral certificate with `ReadOnlySunSpec` or `GridServiceSunSpec`, or no certificate; the meter's certificate is judged as the station judges it, without remembering. While a transaction runs at the EVSE, a write goes only as a role of `GridServiceSunSpec` or higher, or with the configured credentials over a WebSocket or SSH, else `WriteRoleRequired`. One query per meter at a time (`Busy`).
- **The station's own interfaces.** `POST /api/v1/meters/modbus` is a QueryModbus as soon as its body has `unit`, `identity`, `credentials`, `newConnection` or `timeout`, answered with the names of OCPP 1.6 (404 for `UnknownEVSE` and `NoMeter`, 409 for `Busy` and `NotConnected`, 403 for `WriteRoleRequired`, 400 for the rest); the Modbus client of the *Meters* page signs in as configured, as another identity of the store, ephemerally or with nothing, and on a connection of its own; `querymodbus` at the station's command line. Every query is logged with who asked, a write as a change.
- **Tests.** TestKit `QueryModbusTests` for every kind of node; WWCP_Node `MeterQueryTests` (host key under Ask not believed and not written down, a pin mismatch, an ephemeral key and none refused, nothing told); ChargingStation `MeterTests.QueryModbus` against a SunSpec meter on the bench (a read as configured, a named read-only identity refused by the meter, ephemeral and none refused, every reason code, a WebSocket nobody answers, the role check during a transaction, the HTTP API, the command line, OCPP through the bridge).

## 8. Decisions

Decided by Achim on 2026-12-06:

| # | Question | Decision |
|---|---|---|
| Q1 | Name of the request: `QueryModbus`, after `QueryDNS` and the *query* of the Modbus serial-line specification, or `SendModbusRequest`? | `QueryModbus`. |
| Q2 | A switch of the station that allows reads only, or reads and writes? | **No switch.** The certificate and the role decide (section 1): a global switch for writes would be too strict. |
| Q3 | Writes while a transaction runs at the EVSE? | **Allowed**, with the right role: a meter may have to be written during a transaction, e.g. to be asked for an intermediate signed meter value. The station checks the role as well: over Modbus/TLS a certificate with a role that may write, over a WebSocket or SSH the configured credentials only; anything else is `Rejected` with `WriteRoleRequired` (section 1). |
| Q4 | Must `identity` carry a SunSpec role, be valid now? | No: showing a certificate without a role or out of its validity is what such a test is for; only a switched-off identity is refused. |
| Q5 | Other functions: coils (1, 2, 5, 15), *Read Device Identification* (43/14)? | Not yet: SunSpec needs registers only; added when a device needs them. |
| Q6 | Another login over a WebSocket or SSH, with its secret in the request, to test another role? | No: secrets of other logins do not go over OCPP for a test; a CSMS that wants another role changes `Login` and `Password` of the meter's connection (G8) and asks again. |
| Q7 | Besides the meters of the EVSEs, other Modbus devices of a station or Local Controller ([Secure Modbus](README.md), section 9.7)? | Later, by a `device` instead of `evseId`, once such devices are configured in the Device Model; never by a free address. The meters of a Local Controller are named by `meter`, their id (decided on 2026-12-11, section 1). |
| Q8 | Security events for a QueryModbus that found a meter not believed? | No: the response is the report, and the station's own connection tells its own events (G3). |


## 9. Relation to other white papers

- [Secure Modbus](README.md): the transports, the meters of a station, `ModbusTLSClientController` whose instances `evseId` and `meter` name, the certificate status of G1 and the meter connections of G8 that QueryModbus signs in over.
- [Modbus/TLS](ModbusTLS.md): the SunSpec roles, the station's identities and how it chooses the read and the write identity, which `identity` overrides, and how a meter's certificate is believed.
- [Modbus over SSH](ModbusSSH.md): how the station signs in over SSH, which `credentials` varies, and the host key verdicts of section 3.
- [QueryDNS](../SecureDNS/QueryDNS.md): the sibling tool for name resolution, whose shape QueryModbus follows.
- [Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md): the other diagnostic tools; the *Diagnostic Control* requests whose signatures a station may require for QueryModbus as well; and *Diagnostic Monitoring*, which watches the communication with a meter, where QueryModbus takes part in it.
- [Key Pins and Raw Public Keys](../EVQITransport/RawPublicKeys.md): the pins and signed pin sets a meter is held to.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
