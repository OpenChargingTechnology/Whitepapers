White Paper

# Synchronization and Time Server Tests on Demand for OCPP

**Version 0.1 · 2026-12-06 · Draft**

Two OCPP requests let a CSMS ask a charging station for its time when it wants to, instead of
waiting for the next scheduled round: `SyncNetworkTime` runs a round of a group of time servers now,
`TestTimeServer` tests one time server step by step and says where it fails. Both are answered at
once, and the outcome follows in `NotifyNetworkTimeResult`. In the reference implementation they
are the command `syncNTS` of every node.

It uses the components, variables and rounds of [Secure Time Synchronization for OCPP](README.md):
"STS section *n*" below is section *n* of that paper.


## Contents

1. [Why on demand](#1-why-on-demand)
2. [Rules for both requests](#2-rules-for-both-requests)
3. [The messages for OCPP 2.x](#3-the-messages-for-ocpp-2x)
4. [The messages for OCPP 1.6](#4-the-messages-for-ocpp-16)
5. [Example](#5-example)
6. [Reference implementation](#6-reference-implementation)
7. [Relation to other white papers](#7-relation-to-other-white-papers)


## 1. Why on demand

Rounds come when they are due (STS section 3.2.3), and the read-only variables of STS sections 3.2.3 and 3.2.4 say how the last one went. Two questions they cannot answer: whether the time is legal time *now*, e.g. shortly before a dynamic tariff changes or right after a repair, and *where* a time server fails: in name resolution, at the connection, at its certificate, in the key exchange or at the time request. Two requests answer them. A CSMS sends them on behalf of an operator, or of a diagnostic agent ([Advanced Diagnostics](../AdvancedDiagnostics/README.md), *TestNetworkTimeSecure*):

| Request (CSMS → CS) | What the charging station does | Is it a round? |
|---------------------|--------------------------------|----------------|
| `SyncNetworkTime`   | It asks a group of time servers now, in a round as in STS section 3.2.3. | Yes, with every consequence of a round. |
| `TestTimeServer`    | It asks one client, step by step, and reports every step. | No. It changes nothing the legal time rests on. |


## 2. Rules for both requests

**Answered at once, reported later.** Both requests are answered at once, before anything is asked, and the outcome follows in a *NotifyNetworkTimeResultRequest* (CS → CSMS) with the `requestId` of the request, as a *GetReportRequest* is followed by *NotifyReportRequest*s. A round can take several times the `Timeout` of its group, once for every priority it needs, and OCPP-J asks each side to have only one request outstanding at a time: a response held back until the end of the round would hold up every other request of the CSMS to the charging station.

**Who may send them.** Neither request changes anything a scheduled round would not change anyway. They are therefore no *Diagnostic Control* requests, and may be used in production. Under [Signed OCPP Messages](../SignedMessages/README.md) they need the permission `nts:run` (its section 5.3). Before anything is asked, a `SyncNetworkTime` is entered in the log of the group (STS section 3) and a `TestTimeServer` in the security log, naming who asked: the CSMS, and the signer where the request was signed. The entries that follow record what was asked and what came of it, and nothing in them says who wanted it.

**Many charging stations.** A CSMS that asks many charging stations to synchronize, e.g. all of them before a tariff change, SHALL spread its requests over time, as the random intervals of STS section 3.2.3 spread the scheduled rounds: legal time servers are shared by everybody.

**New actions.** The three messages are new actions. Like every message, they may carry `customData` and `signatures`, which the tables below leave out.


## 3. The messages for OCPP 2.x

*SyncNetworkTimeRequest*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|integer|Number *(Integer)*|Chosen by the CSMS. The *NotifyNetworkTimeResultRequest* carries it.|
|group|O|string[50]|String|The group to ask: an instance of `NTPClientGroupController`. Default: `legal`.|

- The round is a round as in STS section 3.2.3, begun now: with the enabled clients of the group, their priorities, the quorum `MinServers`, `Preflight` and `Timeout`.
- It counts as a round in every respect. A round that produces a time sets `LastCheck` and `LastOffset`, may make the time legal time again, and ends a run of failed rounds. A round that fails counts towards `ErrorLogging` and `MaxErrors`. Its offset is reported as `SettingSystemTime` when it reaches the threshold (STS section 2.2), and it is entered in the log of the group with what every client said. Whether it sets the clock or only verifies it is what every round of the charging station does (STS section 2.2).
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
- Only clients of the charging station can be tested: a mistyped name would otherwise be a key exchange with whoever answers to it. A server that is to be added is added as a disabled client first (STS section 3.2.5), and tested before it is enabled: disabled clients are tested as well. A client of a disabled group is not. A group that is switched off asks nobody, not even for a test, so that switching it off is a promise that nothing goes out on its behalf.
- A test is no round. `LastCheck`, `LastOffset`, `ErrorsInARow`, `Limited` and `LegalTime` stay as they are, no `SettingSystemTime` is reported, and the clock is neither set nor verified by it.
- Its key exchange is one of the client, though: the certificate is judged and pins are learned on first use as at any other key exchange, and a refusal is reported as there (STS sections 3.2.4 and 3.2.6). The charging station MAY keep the cookies it obtains for the client; `LastKeyExchange`, `CertificateFingerprint` and `Cookies` then show them.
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

It is sent once, when the round or the test is over. It is not queued while the CSMS is out of reach: what a round found is kept in the variables of STS section 3.2.3 and in the log of the group, and a test is cheap to repeat.

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|integer|Number *(Integer)*|The `requestId` of the request.|
|generatedAt|M|dateTime|String *(ISO 8601)*|When the round or the test ended.|
|round|O|NetworkTimeRoundType|Object|The outcome of a `SyncNetworkTime`.|
|test|O|TimeServerTestType|Object|The outcome of a `TestTimeServer`.|

Exactly one of `round` and `test` is present. The *NotifyNetworkTimeResultResponse* has no properties.

Durations and offsets are decimal seconds, as the variables of STS section 3.2.3. An offset is the time of the servers minus the clock of the charging station, θ of [RFC 5905](https://datatracker.ietf.org/doc/html/rfc5905) section 8: positive when the clock is behind.

*NetworkTimeRoundType*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|group|M|string[50]|String|The group asked.|
|ok|M|boolean|Boolean|Whether the round produced a time.|
|duration|M|decimal|Number|How long the round took.|
|answered|M|integer|Number *(Integer)*|How many clients gave an answer that counts, that is one with a root distance of less than 1 second (STS section 3.2.3): of the deciding priority, or of the last one asked when none decided.|
|required|M|integer|Number *(Integer)*|The quorum `MinServers`.|
|agreeing|O|integer|Number *(Integer)*|How many of these answers agree: the largest set of them that can all be right at once (STS section 3.2.3). Absent when it equals `answered`.|
|offset|O|decimal|Number|The offset of the clock against the time of the round, as `LastOffset`: the median of the answers that agree, within the interval they have in common. Absent when the round produced no time.|
|spread|O|decimal|Number|How far apart the answers of the deciding priority were (STS section 2.2).|
|deviationExceeded|O|boolean|Boolean|Whether the spread reached `MaxDeviation`. It does not say whether the servers agree: they disagree where `ok` is false and `answered` is not less than `required`, also at a small spread.|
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


## 4. The messages for OCPP 1.6

These are the messages of section 3, with the same payloads and the same rules. They differ in three points, the first two because OCPP v1.6 has no client ids:
- *TestTimeServer.req* names the server by `group` and `server` (below). A name that `ntp.<group>.servers` does not list is `Rejected` with the `reasonCode` `UnknownServer`.
- In `round.clients` and in `test`, `client` is left out, and `host` names the server.
- The responses carry `statusInfo`, which responses of OCPP v1.6 otherwise lack, so that a rejection says why.

*TestTimeServer.req*

|Property|M/O|Type|JSON Type|Description|
|-|-|-|-|-|
|requestId|M|Integer|Number *(Integer)*|Chosen by the CSMS. The *NotifyNetworkTimeResult.req* carries it.|
|group|O|String|String|The group of the server: `legal`, `local`, or the id of a further group the charging station has. Default: `legal`.|
|server|M|String|String|The server to test, by its name as `ntp.<group>.servers` lists it.|


## 5. Example

A CSMS asks the legal group, and one of its three servers does not answer:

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

The key exchange over TCP port 4460 went through, the time request over UDP port 123 got no answer: a firewall or a NAT on the way lets the one through and not the other (STS section 7).


## 6. Reference implementation

Every node of Open Charging Cloud has the command `syncNTS [<group>] [<time server>]` on its command line, at the console and over SSH. Without a time server it is `SyncNetworkTime`, with one `TestTimeServer`. The NTS page of the node has the same as the button *Sync now* and a *Test* button for every server, and its HTTP API has it again. All of them end in the same two functions of [WWCP_Node](https://github.com/OpenChargingCloud/WWCP_Node/blob/master/WWCP_Node/WWCPNode.Diagnostics.cs), `SyncTimeAsync` and `TestTimeServerAsync`, check the same permission `nts:run`, and write the same log lines, apart from the one that says who asked. The round is a round as described above; the clock is verified, not set (STS section 2.2). Every step of a test carries its stage, and a test that ends without a time says where in `failedAt`. The command line tests only servers of the node, as specified here; the HTTP API tests a server by any name. The three messages are those of [WWCP_OCPP](https://github.com/OpenChargingCloud/WWCP_OCPP), for OCPP 2.1 and for OCPP 1.6 (section 4), and its Device Model bridge answers them for a node; who asked is written into the node's log, as the command line and the page write it. One requested round or test runs at a time, whichever version asked, and another is `Busy`; the rounds the node runs on its own are not counted, so a requested round may overlap a scheduled one, and the node checks at a fixed period, which a round on demand does not move. The command line of the CSMS of Open Charging Cloud ([CSMSCLI](https://github.com/OpenChargingCloud/CSMSCLI)) sends them to a connected charging station as `stationSyncNTS <station> [<group> | @<client>]`, waits for its `NotifyNetworkTimeResult` and writes it in the lines of `syncNTS`, so that what the station says lies beside what the CSMS says of its own time servers.


## 7. Relation to other white papers

- [Secure Time Synchronization for OCPP](README.md): the groups, clients, rounds, quorum and legal
  time these requests ask for, and the security events a key exchange of a test may lead to (STS
  section 3.2.6).
- [NTS Client Configuration for OCPP](NTSClientConfiguration.md): every setting a test uses, in the
  configuration file, the Device Model and the OCPP 1.6 keys.
- [Advanced Diagnostics for OCPP](../AdvancedDiagnostics/README.md): its diagnostic tool
  *TestNetworkTimeSecure* is the pair of requests of this paper, and its diagnostic agents are among
  those who send them.
- [Signed OCPP Messages](../SignedMessages/README.md): who may send them, under the permission
  `nts:run`.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
