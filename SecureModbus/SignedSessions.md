# Signed Charging Sessions at the Meter: Start, Stop and Readings Where the Tariff Changes

**Version 0.1, Draft**, 2026-12-11

[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementations: [OpenChargingCloud/ModbusTLSEnergyMeter](https://github.com/OpenChargingCloud/ModbusTLSEnergyMeter) (the meter end: the session model, its JSON API, the OCMF documents), [OpenChargingCloud/ChargyCore.NET](https://github.com/OpenChargingCloud/ChargyCore.NET) (reading and verifying the documents, tariff periods)

The German calibration law asks that the energy of a charging session be signed by the meter
that measured it, with who charged and on which terms inside what was signed. SunSpec has models
for what a meter measures and none for whom, and OCPP talks to the station, not to its meter. This
paper describes how a charging station - or anybody else allowed to - tells a meter that a session
begins, that it ends, and **that the tariff changes in between**, now or at a given moment; and
what the meter signs for it: **one OCMF document per session**, with a reading at the start, one
at every change of the tariff, and one at the end.

The commands are writes to the meter. They travel over the secure transports of this directory -
[Modbus/TLS](ModbusTLS.md) or [Modbus over SSH](ModbusSSH.md) - or over the meter's own JSON API,
and the role of whoever writes decides whether the meter obeys. The signature of the document is
evidence on its own; the transport decides who could have caused it, and what it says about who
charged and on which terms.


## Contents

1. [What the meter signs](#1-what-the-meter-signs)
2. [Who may command it](#2-who-may-command-it)
3. [The session model 64900](#3-the-session-model-64900)
4. [The commands](#4-the-commands)
5. [Readings at a change of the tariff](#5-readings-at-a-change-of-the-tariff)
6. [Readings for later](#6-readings-for-later)
7. [How many readings fit](#7-how-many-readings-fit)
8. [The same over the meter's JSON API](#8-the-same-over-the-meters-json-api)
9. [Examples](#9-examples)
10. [What the station and the CSMS do with it](#10-what-the-station-and-the-csms-do-with-it)
11. [Implementation status and decisions](#11-implementation-status-and-decisions)
12. [Relation to other white papers](#12-relation-to-other-white-papers)


## 1. What the meter signs

- **One document per session, not one per reading.** Two separately signed readings are two facts
  about a meter, and the energy between them is an inference somebody else has to be trusted to
  have drawn. The meter signs the session at its end as one OCMF document, so that the subtraction
  is inside what was signed.
- **The readings of the document** (`RD`), in order, by their OCMF transaction type `TX`:

  | `TX` | Taken | |
  |---|---|---|
  | `B` | at the start | the counter where the session began |
  | `T` | at each change of the tariff, 0 to 32 of them | where one tariff period ends and the next begins (section 5) |
  | `E` | at the stop | where the session ended |

  `TX` `"T"` is OCMF's reading at a change of the tariff. It is not the pagination `PG` `"T<n>"`,
  which counts the meter's documents.
- **Who and on which terms**, given at the start and signed: `IT` and `ID` (how and as whom the
  driver was identified), `CT` and `CI` (the EVSE or charge box and connector), and `TT` (the
  tariff). A document with a `TT` says `"FV": "1.1"`, the OCMF version that brought it.
- **`TT` lists the tariff of every period**, in order, separated by a vertical bar:
  `001;EUR;0;35;0;0|001;EUR;0;25;0;0` - the tariff from `B` to the first `T`, then from there to
  the next, and the last up to `E`. This is how ChargyCore reads `TT`, and a document with several
  periods remains one session to it.
- **One key per session.** The key the session began with signs it at the end; a document whose
  readings were signed by different keys would not be one document. The public key is handed out
  at the start, so that whoever gets it can check the document against a key given before the
  session began.
- **Each reading carries the meter's time and its quality**: `S` when a time server actually
  answered, `I` (informative) when the meter's clock is all there is ([Secure Time
  Synchronization](../SecureTimeSync/README.md)).
- **Nothing is handed out as evidence before the stop.** The start reading and every `T` reading
  are kept with the running session, on disk, and survive a restart of the meter; only the stop
  signs. A reading on its own is a number saying a meter stood somewhere at some moment, which is
  not evidence of anything.
- **The station's own session id** is not signed: OCMF has no field for it, and a field of the
  meter's own inside what is signed would be read by no verifier there is. It is kept beside the
  document, so that a station can tell its document from another's, and named in a stop or a
  change of the tariff to make sure the command hits the session meant.


## 2. Who may command it

- **Modbus/TLS.** The SunSpec role in the client certificate decides ([Modbus/TLS](ModbusTLS.md),
  section 1): a certificate with `GridServiceSunSpec` - a charging station's **write identity**
  ([Modbus/TLS](ModbusTLS.md), section 3) - may write the command and its parameters; one with
  `ReadOnlySunSpec` may read the state, the public key, the document and the read-back points, and
  nothing else.
- **Modbus over SSH.** The role given to the login decides, as for a certificate ([Modbus over
  SSH](ModbusSSH.md), section 4).
- **Modbus over a WebSocket.** The role of the login group decides ([Secure Modbus](README.md),
  section 4.3).
- **The meter's JSON API.** An account allowed to run the meter may command; any other account is
  refused (section 8).
- **Plain Modbus/TCP** authenticates nobody. A meter that took session commands over it would let
  anybody in the network stop a session, or cut it with a tariff of their choosing, and sign the
  result. The reference meter has no plaintext listener at all.
- **What a connection writes is that connection's.** The parameters of a command (session id,
  identification, tariff, moment) are not shared registers: one connection does not see what
  another wrote, and after each command they are empty again. An identification or a tariff left
  in a shared register would otherwise be signed into the next session of whoever forgot to write
  one.
- **Either door, one session.** A session begun over Modbus may be stopped or cut over the JSON API,
  and the other way round: the meter is one measuring point, with one session at a time.


## 3. The session model 64900

There is no standard for this, so the meter has a model of its own, in the range SunSpec leaves
to manufacturers. A station finds it as it finds every SunSpec model, by walking the list from
`SunS`; in the reference meter it is right behind the device's own models, and its id stands at
register 40096, its length at 40097, and point *p* at register 40098 + *p*.

| Point | Registers | | |
|---:|---:|---|---|
| 0 | 1 | command | **commanded** - `1` start, `2` stop, `3` a reading at a change of the tariff; reads 0 |
| 1 | 1 | state | `0` none, `1` running, `2` stopped and its document here |
| 2 | 1 | error | why this connection's last command was refused (section 4); `0` when it was not |
| 3 | 1 | pad | |
| 4 | 64 | error text | the same in words |
| 68 | 32 | session id | **commanded** - for a start, what the session is to be known by; for a stop or a `3`, the session meant |
| 100 | 8 | `IT` | **commanded** - for a start |
| 108 | 40 | `ID` | **commanded** - for a start |
| 148 | 8 | `CT` | **commanded** - for a start |
| 156 | 40 | `CI` | **commanded** - for a start |
| 196 | 128 | `TT` | **commanded** - for a start the session's tariff, for a `3` the tariff from that reading on |
| 324 | 32 | current session id | the id the running session, or the stopped one whose document is here, is known by |
| 356 | 1 | public key length | in bytes |
| 357 | 2600 | public key | hex, as an OCMF reader wants it: a SubjectPublicKeyInfo for ECDSA, the raw key for EdDSA and ML-DSA |
| 2957 | 1 | document length | in bytes |
| 2958 | 8192 | document | the OCMF document of the last session that was stopped |
| 11150 | 2 | at | **commanded** - when a `3` is to take its reading: UTC seconds since 1970, high word first; `0` for at once |
| 11152 | 2 | pending | when the reading commanded for later is due, UTC seconds; `0` when none is |
| 11154 | 1 | tariff changes | how many `T` readings the running session, or the stopped one whose document is here, has |
| 11155 | 1 | pad | |
| 11156 | 2 | last change time | when the last `T` reading was taken, UTC seconds; `0` when there is none |
| 11158 | 4 | last change value | where the counter stood then, in mWh (kWh × 10⁶), unsigned 64 bits, high word first |

- **Texts** are UTF-8, two bytes to a register with the first in the high byte, padded with NUL.
  `TT` is longer than one *Write Multiple Registers* request carries (123 registers), so it may
  take more than one request; so does reading the public key and the document (125 registers a
  request).
- **The length is 11162.** The points from 11150 on came with the readings at a change of the
  tariff and were appended after the document, so that no point before them moved. A meter whose
  model 64900 is **11150** registers long does not know command `3`; a station tells the two apart
  by the length it reads anyway, and a meter that does not know `3` refuses it as it refuses any
  number that is no command.
- **The document of a stopped session** stays readable, and on disk, until the next session
  begins: a station that reads it a moment after the meter was restarted still finds it.


## 4. The commands

A command is its parameters, then its number written into point 0 - in one request or several.
The meter answers a command it carried out with a normal write response, and one it refused with
a Modbus exception: `03` (*Illegal Data Value*), or `04` (*Server Device Failure*) when the
counter could not be read or the session could not be signed. The error points of the connection
then say why:

| Error | Name | |
|---:|---|---|
| 1 | `AlreadyRunning` | a start while a session runs |
| 2 | `NotRunning` | a stop or a `3` with no session running |
| 3 | `NotThisSession` | the session id named is not the running session's |
| 4 | `InvalidParameter` | a parameter is not what it may be: not UTF-8, a control character, a tariff for a `3` that may not have one (section 5) |
| 5 | `NoKey` | there is no key to sign the session with |
| 6 | `Unreadable` | the energy counter could not be read (exception `04`) |
| 7 | `CounterBackwards` | the counter stands below the start, or below the last `T` reading |
| 8 | `SigningFailed` | the document could not be signed (exception `04`) |
| 9 | `UnknownCommand` | the number written into point 0 is no command |
| 10 | `TooManyReadings` | one `T` reading more would not fit into the session's document (section 7) |

- **`1` - start.** Optional parameters: session id, `IT`, `ID`, `CT`, `CI`, `TT`. The meter reads
  its counter, keeps the `B` reading with the session and makes the public key readable.
- **`2` - stop.** Optional: the session id, to be sure the stop ends the station's own session.
  The meter reads its counter, signs `B`, every `T` and `E` into one document, and makes it
  readable.
- **`3` - a reading at a change of the tariff.** Optional: the session id, `TT` (the tariff from
  this reading on), and `at` (when). Sections 5 and 6.

A refused command leaves the session as it was. The state and the document are everybody's; the
error points are each connection's own.


## 5. Readings at a change of the tariff

When the price of energy changes during a charge - at 22:00 by the clock, or because the station
was given a new tariff for the running transaction - the energy has to be cut there by the meter,
or whoever bills it has to guess. A `3` does that.

- **With a tariff text**, it is the tariff from this reading on, and it is appended to the
  session's `TT` as the next period.
- **Without one** the tariff stays, and the reading only cuts the session - for a later change the
  station does not want to name, or a reading to compare with its own.
- **A session begun without a tariff takes none later.** `TT` lists the tariff of every period from
  the first; a list that begins in the middle would say nothing about the energy before it.
- **A tariff text with a `|` in it is refused**: it would read as two periods.
- **The reading is never below the last one.** A counter below the last `T` reading, or below the
  start, has gone backwards, and the reading is refused as a stop would be.
- **Read back.** After the reading, `tariff changes`, `last change time` and `last change value`
  say what was taken: the very values the document will carry, for the station to report as its
  meter value. They stay with the stopped session, beside its document.


## 6. Readings for later

A `3` with `at` set to a moment still to come is not taken at once: the meter keeps the moment
with the session and takes the reading **by its own clock** when the moment comes. The cut then
does not depend on how fast a command reaches the meter at 22:00, and the station can command the
next change as soon as it knows it.

- **`at` in the past, or `0`**: at once.
- **One reading for later waits at a time.** It stands in `pending` while it waits. A second `3`
  for later replaces it; a `3` at once leaves it waiting.
- **It is kept on disk** with the running session, and outlives a restart. When its moment passed
  while the meter was down, it is taken at once when the meter comes back: **late rather than not
  at all**, with the time it was actually taken, so the document does not claim a moment the meter
  did not measure.
- **A stop takes it first when its moment has come** - before the `E` reading, so the `T` value is
  never above the `E` value - and **drops it when it has not**, with a warning in the meter's log.
- **Its room is checked twice**: when it is commanded, so that a reading that could never fit is
  refused while the station can still be told, and again when it is taken.
- **Its time is when it was taken**: with a clock that runs, that is the moment commanded, give or
  take the time it takes to read the counter.


## 7. How many readings fit

A session has room for **32** `T` readings, and fewer when its document would not fit into the
8192 registers - 16384 bytes - it is read from over Modbus. The meter counts in bytes, before it
takes a reading: `B`, the `T` readings so far and the one to come, a stand-in for `E`, the `TT` of
all periods and the largest signature the session key's algorithm can make, in hex:

| Algorithm | Signature, at most | In the document |
|---|---:|---:|
| ECDSA P-256, secp256k1 | 72 bytes | 144 characters |
| ECDSA P-384 | 104 bytes | 208 characters |
| ECDSA P-521 | 139 bytes | 278 characters |
| Ed25519 | 64 bytes | 128 characters |
| Ed448 | 114 bytes | 228 characters |
| ML-DSA-44 | 2420 bytes | 4840 characters |
| ML-DSA-65 | 3309 bytes | 6618 characters |
| ML-DSA-87 | 4627 bytes | 9254 characters |

With an ECDSA or EdDSA key the 32 readings always fit; an ML-DSA-87 signature alone takes more
than half of the room, and long tariff texts take the rest sooner. The reading that would not fit
is refused with `TooManyReadings` - while it can still be refused, rather than a session that can
no longer be signed or read.


## 8. The same over the meter's JSON API

The reference meter offers the same session over HTTP, to accounts of its own web interface:

| Request | |
|---|---|
| `POST /api/v1/sessions/start` | begin a session; `identificationType`, `identification`, `chargePointIdType`, `chargePointId`, `tariffText`, `stationSessionId`, all optional; answers with the time and the public key |
| `POST /api/v1/sessions/stop` | end it; optional `stationSessionId`; answers with the OCMF document |
| `POST /api/v1/sessions/tariff-change` | a reading at a change of the tariff; optional `stationSessionId`, `tariffText`, `at` (ISO 8601, UTC) |
| `GET /api/v1/sessions` | the running session with its `T` readings and the reading for later, and the last stopped one |

A tariff change taken at once is answered with `200` and the reading - time, value, time-sync
letter, the tariff from there on and how many readings the session has; one for later with `202`
and its moment. A refusal is answered with `400` for a parameter that is not what it may be, `409`
with no session running or for another session, `422` for `TooManyReadings`, `500` when the counter
could not be read, and `403` for an account that may not run the meter.


## 9. Examples

**A day and a night tariff over Modbus/TLS**, with the write identity of the station, the model at
40096 as in the reference meter. Before 22:00 the station commands the change ahead:

| Request | Registers | Written |
|---|---|---|
| *Write Multiple Registers* | 40294 ff. (point 196, `TT`) | `001;EUR;0;25;0;0`, UTF-8, padded with NUL |
| *Write Multiple Registers* | 40166 ff. (point 68, session id) | the station's session id |
| *Write Multiple Registers* | 51248-51249 (point 11150, `at`) | 2026-12-11 22:00:00 UTC = `0x6B1C` `0x7260` - seconds since 1970, high word first |
| *Write Single Register* | 40098 (point 0, command) | `3` |

The meter answers with a normal response, and `pending` (51250-51251) reads the moment until it
comes. After 22:00 the station reads `tariff changes` (51252), `last change time` (51254-51255)
and `last change value` (51256-51259) and reports them. At the stop the document carries:

```json
"TT": "001;EUR;0;35;0;0|001;EUR;0;25;0;0",
"RD": [ { "TM": "2026-12-11T19:55:03,412+0000 S", "TX": "B", "RV": 12.5,  ... },
        { "TM": "2026-12-11T22:00:00,003+0000 S", "TX": "T", "RV": 13.25, ... },
        { "TM": "2026-12-11T23:10:41,870+0000 S", "TX": "E", "RV": 15.75, ... } ]
```

**The same change at once, over the JSON API:**

```bash
curl -b jar -X POST https://meter.example/api/v1/sessions/tariff-change \
     -H 'Content-Type: application/json' -d '{"tariffText":"001;EUR;0;25;0;0"}'
```

```json
{ "timestamp":      "2026-12-11T22:00:00.012Z",
  "sessionId":      "20261211-195503-8d1f2a",
  "value":          13.25,
  "unit":           "kWh",
  "timeSync":       "S",
  "tariffText":     "001;EUR;0;25;0;0",
  "tariffChanges":  1 }
```


## 10. What the station and the CSMS do with it

The meter's side is the whole of this paper. What follows is how the reference charging station
and CSMS are meant to use it; it is **not built yet** there.

- **The station knows the tariff** of a transaction under OCPP 2.1: the default tariff of the EVSE,
  or the one the CSMS gave the transaction. From the conditions of its energy prices - time of day,
  day of week, validity, duration - it works out the next moment the price of energy changes, and
  commands a `3` for that moment, with the tariff text of the period that begins. A change that
  depends on the energy charged so far needs no reading: the energy itself says where it lies.
- **A new tariff for a running transaction** is a `3` at once.
- **After the reading** the station reports it - read back from the meter, so that it is the value
  the document will carry - in a `TransactionEvent` with the trigger reason `TariffChanged`, and
  commands the next change.
- **A meter that does not know `3`** (a model 64900 of length 11150) cannot cut the session. The
  station reports the change all the same; the energy between the start and the stop is then one
  period, and the CSMS bills it as such.
- **The CSMS cuts the energy at the `T` readings** of the verified document, and never interpolates
  between two readings: where the meter signed no reading at a change, the energy in between is
  not split by a guess.


## 11. Implementation status and decisions

**Built** in the reference meter (ModbusTLSEnergyMeter 7cebd80, 2026-12-11): the session model with
commands 1, 2 and 3, readings for later, the read-back points, the byte count of section 7, the
JSON API of section 8, and tests for each of them, including documents ChargyCore verifies.
ChargyCore reads `TX` `"T"` and `TT` as periods. **Not built**: the station's side and the CSMS's
test across a change of the tariff (section 10).

Decisions of the reference meter:

| # | Question | Decision |
|---|---|---|
| D1 | A reading at a change of the tariff: a document of its own, or part of the session's? | **Part of the session's one document**, signed at the stop, as `TX` `"T"`: a document per period would be several sessions to a verifier, and the energy across them an inference again. |
| D2 | New points: where? | **After the document**, so that no point a station already reads moves; the length tells a station whether the meter knows `3`. |
| D3 | The tariffs of several periods in one document? | **`TT` as the periods in order, separated by `|`**, as ChargyCore reads it; a tariff text with a `|` is refused. |
| D4 | A tariff for a `3` when the session began without one? | **Refused**: the list of periods has to begin at `B`. |
| D5 | A `3` without a tariff? | **A cut**: the tariff stays. |
| D6 | A reading for later: kept by the station, or by the meter? | **By the meter**, by its own clock, so that the cut does not depend on the timing of a command; on disk, across a restart. |
| D7 | More than one reading for later? | **One at a time**: the next `3` for later replaces it, a `3` at once does not. |
| D8 | A reading for later whose moment passed while the meter was down? | **Taken at once, late rather than not at all**, with the time it was taken. |
| D9 | A reading for later at the stop? | **Taken first when due, dropped when not**, with a warning in the log. |
| D10 | How many readings? | **32 at most, and fewer when the document would not fit** into its registers with the session key's signature, counted in bytes before the reading is taken. |
| D11 | The station's report of the reading? | **Read back from the meter** (`last change time`, `last change value`), so that the station reports what will be signed. |


## 12. Relation to other white papers

- [Secure Modbus](README.md): the transports, the meters of a station and their write identity,
  which the commands of this paper need.
- [Modbus/TLS](ModbusTLS.md) and [Modbus over SSH](ModbusSSH.md): the SunSpec roles and logins that
  decide who may begin, end and cut a session.
- [QueryModbus](QueryModbus.md): a CSMS can have a station write a `3` to its meter for a test, with
  the write role (its decision Q3).
- [Secure Time Synchronization](../SecureTimeSync/README.md): why the time of each reading, and its
  quality, has to be what the meter actually knows.
- [Metrological CBOR](../MetrologicalCBOR/README.md): signed meter data in another encoding.


## License

This document is licensed under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/).
