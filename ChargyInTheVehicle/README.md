# Chargy in the Vehicle: Meter Readings, Vehicle-Side Measurement and a Signed Charging Report over ISO 15118

**Status:** Concept paper, draft for discussion.

**Version:** 0.16 (2026-12-01)

**Companion paper:** [Vehicle Measurements, Signed Confirmations, and Clock Comparison in Charge Transparency Records (CTR)](CTR-EV-Extensions.md)

**Point of contact:** Achim Friedland, GraphDefined GmbH

**Prototype:** in [EVCLI](https://github.com/OpenChargingCloud/EVCLI) and the [WWCP\_ISO15118](https://github.com/OpenChargingCloud/WWCP_ISO15118) stack. The first two steps are built, see Sections 11.5 and 11.6.

## 1. Summary

ISO 15118 carries the charging station's meter readings to the vehicle and lets the vehicle acknowledge them with a signature. Both parts of the standard even reserve a field for the meter's own signature. In practice the chain is complete in none of the five stacks examined: each implements a different half, and none had the ISO 15118-20 confirmation as a working flow. Our stack now has one as a prototype, recorded as a test session and answered by its Kotlin and Swift vehicles too, but so far checked only against itself.

The vehicle's receipt is also only an acknowledgement of receipt. The car signs the station's number, not its own measurement. And the driver sees none of it. A vehicle that finds the number cannot be right has one standard move: stop charging, and give the reason in a termination code for which no value has been defined yet (Section 8.6). Our prototype does exactly that, with a code of its own.

This paper therefore proposes **Chargy in the Vehicle**. Before energy flows, the vehicle compares its clock with the station's and the meter's. During charging it verifies the signed meter readings live and compares them with the measurements of its own battery system, using the meter's digital calibration certificate. At the end it issues its own signed charging report.

Three groups benefit:

- **Drivers**, most of all when charging bidirectionally. A vehicle that feeds energy back is the seller, and today it is paid according to the buyer's meter alone.
- **Metrology authorities.** A fleet of reporting vehicles acts as a travelling standard across all stations, and a vehicle with a calibrated reference meter is a test instrument that needs no test load.
- **Operators**, who get a second, independent record for every disputed session.

The core works without changing the standard, over ISO 15118-20. Four small extensions would turn it into a charging record signed by both sides, including timed signed meter readings for tariff changes and Smart Charging (Section 6.6) and an explicit signed accept/reject confirmation. The corresponding Charge Transparency Record (CTR) JSON data model is specified in the companion paper [CTR-EV-Extensions.md](CTR-EV-Extensions.md). The revision of the Measuring Instruments Directive points the same way: it lets the measurement result be made accessible through a device of the end user. Behind the station, OCPP keeps the vehicle's ISO 15118-2 receipt at the station by design and does not mention the ISO 15118-20 confirmation at all. The vehicle's view therefore needs a path of its own to the operator (Section 11.4).

The paper is based on the XSD schemas of the standard, on requirement identifiers, and on the source code of the stacks in our interoperability rig. Normative text is paraphrased, never quoted.

## 2. ISO 15118-2: MeterInfo out, MeteringReceipt back

In ISO 15118-2 the meter reading rides on the charge-loop response, and the station can demand a signed receipt for it. The sequence:

1. The station sends an optional `MeterInfo` in `ChargingStatusRes` (AC) or `CurrentDemandRes` (DC).
2. If it also sets `ReceiptRequired = true`, the vehicle must send a `MeteringReceiptReq` next.
3. The `MeteringReceiptReq` contains `SessionID`, `SAScheduleTupleID` and the station's `MeterInfo`, echoed unchanged.
4. The vehicle signs this body with the private key of the contract certificate: XMLDSig in the header, ECDSA P-256 with SHA-256 over the EXI-encoded fragment (`[V2G2-903]`).
5. The station answers with `MeteringReceiptRes` and continues the charge loop.

`MeterInfoType` has five elements, of which only the first is mandatory:

| Element | Type | Meaning |
| --- | --- | --- |
| `MeterID` | string | identifier of the meter |
| `MeterReading` | unsignedLong, Wh | meter register |
| `SigMeterReading` | base64Binary, at most 64 bytes | the meter's signature over its reading |
| `MeterStatus` | short | status word of the meter |
| `TMeter` | long, Unix seconds | the meter's timestamp |

Three things limit this:

- **Plug & Charge only.** Without a contract certificate there is no key, so an EIM session has no signed receipt.
- **Verification is optional.** `[V2G2-904]` is a *may*: the station may verify the signature, or pass receipt and certificate on to a secondary actor. `[V2G2-481]` (`FAILED_MeteringSignatureNotValid`) applies only if the station requires a valid signature.
- **The receipt confirms receipt, not correctness.** The clause says explicitly that the vehicle does not thereby confirm the amount of energy for billing. A note concedes that the vehicle may be unable to verify `SigMeterReading` at all.

The requirement with teeth is on the outbound side: under `[V2G2-902]` the `MeterInfo` must be the unaltered output of the meter. What exactly `SigMeterReading` signs, the standard does not say.

**A receipt request without a record.** Neither `[V2G2-790]` (DC) nor `[V2G2-408]` (AC) makes the receipt depend on the asking response carrying a `MeterInfo`. EVerest's `EvseV2G` in release 2026.10.0 sends one only after the meter has published again, so a vehicle can be asked for a receipt with nothing new to sign. Our vehicle then signs the last `MeterInfo` it received. Until 27 November 2026 it skipped the receipt instead, and EVerest answered the next `PowerDeliveryReq` with `FAILED_SequenceError` ([run notes](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/blob/master/docs/interop-runs/2026-11-27-everest-2026.10.0-findings-live/notes.md)). The C# vehicle has answered it since then, the Kotlin and Swift vehicles since 28 November, and two recorded sessions hold all three to it, one with a signing meter and one without.

The recording with a meter shows what this means behind the station. The station still books the withheld reading with its backend, so its OCPP record holds one signed reading the vehicle never saw and never signed a receipt over. In ISO 15118-2 the vehicle's receipts cover what the station chose to show it, not necessarily everything it bills. OCPP has a switch against exactly this, which our station does not model yet (Section 11.4).

## 3. ISO 15118-20: the vehicle may ask, the receipt gets richer

ISO 15118-20 keeps the principle, but partly reverses the initiative and separates the receipt from the charge loop.

- **The vehicle asks.** `MeterInfoRequested = true` in the `ChargeLoopReq` is the vehicle's only lever (`[V2G20-1081]`). The station then *shall* return `MeterInfo` (`[V2G20-1082]`). A station equipped with a meter shall also send an initial value in the very first response (`[V2G20-1833]`).
- **The station demands the receipt by notification.** It sets `EVSENotification = MeteringConfirmation` and includes `MeterInfo` (`[V2G20-1083]`).
- **The receipt is called `MeteringConfirmationReq`.** It carries a `SignedMeteringData` with `SessionID`, `MeterInfo`, an optional `Receipt` (time anchor, energy, occupancy, additional-service and tax costs) and one branch per control mode. The element has an `Id` and is thus the signed fragment.
- **Stronger cryptography.** The signature is ECDSA P-521 with SHA-512, or Ed448.
- **A message stream of its own.** The confirmation travels as its own V2GTP payload type beside the charge loop and does not hold it up.
- **Every message is timestamped.** The ISO 15118-20 header carries a `TimeStamp`, so the vehicle sees the station's clock from the first response on.

|  | ISO 15118-2 | ISO 15118-20 |
| --- | --- | --- |
| Carrier of the reading | `ChargingStatusRes`, `CurrentDemandRes` | `AC_`/`DC_ChargeLoopRes` |
| Who initiates | the station only | vehicle (`MeterInfoRequested`) or station |
| Energy fields | one register in Wh | charged, discharged (BPT), capacitive and inductive reactive energy |
| Meter's signature | `SigMeterReading`, at most 64 bytes | `MeterSignature`, at most 64 bytes |
| Vehicle's receipt | `MeteringReceiptReq` | `MeteringConfirmationReq` with `SignedMeteringData` |
| Receipt covers | session, tariff tuple, MeterInfo | session, MeterInfo, cost receipt, control mode |
| Signature algorithm | ECDSA P-256 / SHA-256 | ECDSA P-521 / SHA-512 or Ed448 |
| Trigger | `ReceiptRequired` | `EVSENotification = MeteringConfirmation` |

The chain is linked more tightly here than in ISO 15118-2: without `MeterInfo` there is neither a confirmation nor a kWh-based receipt (`[V2G20-1919]`). A station that never sets the element has made the whole path unreachable.

Two weaknesses remain. Nothing defines what the meter signs, in which encoding, or with which algorithm, so two correct implementations need not verify each other. And the 64 bytes hold one raw signature `r‖s` on a curve of at most 256 bits, as OCMF's default secp256r1 produces it after conversion from DER. A meter on a 384-bit curve does not fit, and neither does any signature left in DER. The curves ISO 15118-20 prescribes for its PKI (P-521, Ed448) are not the measure here, because the meter's key is not part of that PKI: the signature is generated by the EVSE meter and not verified by the vehicle (Table 101). One note contradicts this, `[V2G20-904]` NOTE 4, which names the SECC as its author.

The vehicle's own signature is not affected. It sits in the header's `SignatureValue`, which has no length limit, and in ISO 15118-20 it is made with the contract key on P-521 or Ed448 (`[V2G20-1808]`, `[V2G20-2674]`, `[V2G20-2319]`). Only the meter's field kept the size it had in ISO 15118-2, while ISO 15118-20 raised every other signature to P-521.

## 4. What the stacks actually implement

No third-party stack has the complete chain, and none has the ISO 15118-20 confirmation as a flow. Ours has had one since 27 November 2026, from the prototype (Section 11.6). State of the source trees in our rig on 26 November 2026, with our own row updated for the prototype:

| Stack (revision) | -2: station sends MeterInfo | -2: meter signature | -2: vehicle signs receipt | -2: station verifies receipt | -20: MeterInfo | -20: MeteringConfirmation |
| --- | --- | --- | --- | --- | --- | --- |
| Ours (WWCP\_ISO15118) | yes | yes, own convention | yes | yes, verdict logged per receipt | yes, AC and DC, with `MeterSignature`; vehicle can ask, EVCLI's does in every charge loop | yes, AC and DC: station asks, vehicle signs, station verifies; the Kotlin and Swift vehicles sign too; a prototype, checked only against itself |
| Josev (`d645255`) | no, commented out in the code | no | yes, if demanded and over TLS | yes, aborts on failure | yes, if the vehicle asks, unsigned; its own EVCC never asks | a TODO and the failure response only |
| EVerest `EvseV2G` (2026.02.1, deprecated) | yes, 2 of 5 elements | no | (station only) | no, and does not forward it | (-2 only) | (-2 only) |
| EVerest C++ stack (2026.10.0, `74845c57`) | yes | no | yes, new EV side | yes | no: the request is read, the response never set | omitted, per its own documentation |
| eVDriveFlow (`60249c3`, -20 only) | (-20 only) | (-20 only) | (-20 only) | (-20 only) | no, generated classes only | no, classes and a timeout entry only |
| tux-evse (`fc51088`, replayer) | replays what the scenario dictates | no | encoders for -2 and DIN exist | no logic of its own | no -20 part in the JSON interface | no |

Three observations:

- **Everyone has a different half.** Josev verifies a receipt for a record it never sends itself. EVerest's old module sends the record and drops the receipt into an empty function, which we measured on the wire.
- **Nobody but us sends the meter's signature.** And ours is a simulator convention (`"V2G-METER-1"`, protocol byte, SessionID, MeterID, reading, time), not a legal-metrology format. A bidirectional meter signs `"V2G-METER-2"`, which adds the discharged register.
- **ISO 15118-20 is almost empty.** Only Josev and we answer the vehicle's request, Josev with a fixed simulator value. EVerest reads `MeterInfoRequested` and answers byte-identically whether asked or not (control run of 10 August 2026). Release 2026.10.0 still sets the element in none of its -20 charge-loop states.

Our own stack already has two building blocks for what follows: `SigningMeter` on the station side, and `EvMeter`, a counter of the vehicle's own. It is fed from the vehicle's side of each exchange, with one exception: in ISO 15118-20 DC the vehicle has no field for a current it measured, so the simulated car multiplies its own voltage by the current the station reports (Section 11.6).

## 5. What today's signature proves, and what it does not

Even fully implemented, the standard's mechanism proves only that a certain contract received a certain record. For transparency in the sense of legal metrology, six things are missing:

1. **The meter's key.** 64 bytes hold a signature, but no public key, no serial number and no format identifier. A key supplied by the station itself only shows that nothing changed in transit.
2. **The signed content.** Real meters sign a record with start and end register, time, user identification and meter status, for instance as OCMF. `MeterInfo` contains fragments of that. Without the exact signed bytes the vehicle can verify nothing.
3. **A statement of the vehicle's own.** The car echoes the station's number. Its own measurement appears in no message.
4. **The right identity.** The signing key is the contract key. It identifies the energy contract, not the vehicle and not its measuring equipment.
5. **EIM sessions.** Without Plug & Charge, ISO 15118-2 has no receipt at all.
6. **The human.** None of this reaches a display. Transparency software checks an invoice days later, instead of the charging session while it runs.

Point 3 matters most. A signature protects a number from being altered after the measurement. Whether the measurement is right, only a second, independent measurement can show, and the only one that is present at every charging session anyway sits in the car.

## 6. Chargy in the Vehicle: the concept

Chargy in the Vehicle is the live view of the Chargy web app, except that it runs in the car, takes its data straight from the ISO 15118 session, and puts a second measurement beside the station's. A tool for checking invoices becomes a measuring partner during charging.

### 6.1 First, compare the clocks

The first thing the vehicle does, before any energy flows, is compare clocks. Every later check rests on it.

Three clocks meet in a session:

| Clock | Where the vehicle reads it | Reference quality |
| --- | --- | --- |
| Station controller | header `TimeStamp` of every ISO 15118-20 message, from `SessionSetupRes` on | whatever the station synchronises to |
| Meter | `MeterTimestamp` (-20) or `TMeter` (-2), and the timestamp inside the signed record, which in OCMF carries its own synchronisation status | the legally relevant one |
| Vehicle | satellite time, or authenticated network time | independent of the station |

Why this comes first:

- **A time-of-use tariff turns a clock error into a price error.** The quantity can be exactly right and the invoice still wrong.
- **The sample-by-sample comparison needs a common time axis.** On a 300 kW ramp, two seconds of offset look like an energy deviation.
- **Session binding uses time.** A signed record from the wrong hour belongs to somebody else.
- **It costs one subtraction.** The offset is known after the first exchange, to within half the round-trip time, and before the driver has authorised anything. A station whose clock is implausible can be flagged before charging starts.

The vehicle records the offsets of both station clocks at the start and at the end of the session. The difference is the drift, and the two station clocks disagreeing with each other is a finding of its own. All of it goes into the charging report.

ISO 15118-2 has no header timestamp. There the meter's `TMeter` is the only clock the vehicle sees, and only once a `MeterInfo` arrives.

How the station should obtain legally defensible time is the subject of two companion papers: [Secure Time Synchronization for OCPP](../SecureTimeSync/README.md) and [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md).

### 6.2 Building blocks

| Block | Task | Exists |
| --- | --- | --- |
| V2G tap | takes `MeterInfo`, meter signature, timestamps, tariff and receipt from the EVCC; sets `MeterInfoRequested` | in the stack: `Evcc20Base.RequestMeterInfo` |
| Clock comparison | offsets of station and meter clock against the vehicle's reference | in the stack: `ClockComparison`; shown on EVCLI's Charging page |
| Receipt signer | signs the station's reading when asked, as `MeteringConfirmationReq` | in the stack: `Evcc20Base`, ISO 15118-20 AC and DC, and in its Kotlin and Swift ports; shown on EVCLI's Charging page |
| Transparency record | key, serial number, signed raw data and calibration certificate of the meter | missing, see implementation |
| Verification core | verifies the meters' signature formats | `ChargyCore.TS` |
| Vehicle measurement | reads current, voltage, state of charge and auxiliary consumption from the battery system | in the simulator: `EvMeter`; in a real car through the vehicle interface |
| Comparator | loss model, uncertainty budget, deviation detection | new |
| Report signer | produces and signs the charging report | new |

### 6.3 Three runtime environments, one core

- **Infotainment.** An app on Android Automotive or in the manufacturer's web view. This is the goal. Android Automotive gives third-party apps with the energy permission at least the instantaneous charge rate in milliwatts and the battery level in watt-hours, but neither voltage, current nor an energy counter, and nothing from the ISO 15118 session. The full scope needs the manufacturer.
- **Phone at the car.** The app pairs with the vehicle or an OBD adapter. Less data, but feasible without the manufacturer. Our stack's Kotlin and Swift ports already run the vehicle's side of an ISO 15118 session on a phone, metering confirmation included (Section 11.6), and since 28 November 2026 a bidirectional one too, so in tests a phone can play the car.
- **EVCLI.** Our simulated vehicle with its web interface plays the car. The prototype is built there, because both ends of the session are ours.

### 6.4 What the driver sees

- The clock check, as the first line, before charging starts.
- Two running counters side by side: station and vehicle, with power and energy.
- Between them the difference as a band: expected loss, uncertainty, actual deviation.
- A chain of verification seals, each with one sentence on what it is worth.
- The running price, recomputed from the session's tariff.
- At the end, a report to take away.

### 6.5 The verification chain

Every step has a result of its own. A green tick on step 2 says nothing about step 6.

1. **Clocks agree?** Station, meter and vehicle time are within tolerance, and the offsets are recorded.
2. **Signature valid?** The record has not been altered since the meter.
3. **Key trustworthy?** The key comes from a source outside the station: a register, a certificate or a calibration certificate.
4. **Belongs to this session?** SessionID, EVSE ID, contract and time match.
5. **Gapless?** The register never falls, never jumps, and the start value precedes the first current.
6. **Plausible against the vehicle?** The difference lies within loss model and uncertainty.
7. **Price correct?** Quantity times tariff gives the station's receipt.

An unsigned value is a state of its own, and an honest one, not a fault. Almost every station in the field sends that, and the comparison in step 6 works regardless.

### 6.6 Scheduled signed meter readings (tariff changes and Smart Charging)

Under time-of-use tariffs, dynamic spot pricing (15-minute or hourly intervals), Smart Charging schedules, and grid-operator power curtailments (such as §14a EnWG), start and end readings alone are not enough. Legal metrology requires a signed meter reading at the exact instant a tariff or power regime changes, so that energy before and after the boundary can be separated cleanly (OCMF transaction code `T`). Today, neither ISO 15118-2 nor ISO 15118-20 has a command that lets one side tell the other to take a signed reading at a specific future timestamp. Without one, station and vehicle sample asynchronously on unrelated charge-loop iterations, and neither side can verify that energy was not shifted across a price or curtailment boundary.

Chargy in the Vehicle therefore introduces a bidirectional command, **`ScheduleSignedMeterReading`**, which either the charging station sends to the vehicle or the vehicle sends to the charging station:

- **Station → Vehicle:** before a scheduled tariff change, a grid-operator power constraint, a Smart Charging schedule inflection point, a planned charge/discharge reversal in V2G, or recurring 15-minute market-settlement boundaries (`PT15M`).
- **Vehicle → Station:** ahead of a vehicle-side contract tariff boundary, a driver-scheduled pause, a V2G energy-market block change, or a live deviation audit where both sides must snapshot their registers at the same instant.

| Field | Requirement | Purpose |
| --- | --- | --- |
| `requestId` | required | Unique identifier echoed in the acknowledgement and bound into the resulting signed reading |
| `targetTimestamp` | required | RFC 3339 instant at which the peer shall capture and sign a meter reading |
| `clockReference` | required | Clock domain (`utc`, `evse`, `ev`, or `meter`) plus optional reference to the session's initial clock comparison (Section 6.1), removing ambiguity when clocks differ |
| `maxTimeDeviation` | required | Permitted sampling window (e.g. `±1000 ms`) to accommodate discrete meter sampling intervals |
| `reason` / `triggerCode` | required | `TariffChange` (`T`), `SmartChargingBoundary` (`S`), `GridPowerConstraint` (`S`), `DirectionChange` (`D`), `MarketSettlementInterval` (`Q`), `DeviationAudit` (`A`), `SessionPause`, or `Custom` |
| `recurrence` | optional | Calendar-aligned repetition (`interval`, e.g. `PT15M`, `alignToClockBoundary`, `until`, `maxCount`) so overnight or V2G sessions need one schedule instead of dozens of requests |
| `triggerEventRef` | optional | Reference or hash of the signed tariff element or grid power constraint that motivated the capture |

The receiving side answers immediately with an acknowledgement (`Scheduled`, `Accepted`, `Rejected`, `UnsupportedTime`, or `QueueFull`) and, once `targetTimestamp` arrives, captures and signs its register within `maxTimeDeviation`, referencing `requestId` in the signed record. If a scheduled capture cannot be taken in time (for instance because the meter's signing module is busy or communication dropped), the receiver records an explicit `SCHEDULED_READING_MISSED` log event rather than leaving an unexplained gap.

Two safeguards belong with the command:

- **Clock alignment first.** Because "22:00:00" means different physical instants if station and vehicle clocks disagree, `targetTimestamp` is interpreted against the clock offset already established in Section 6.1.
- **Rate and queue limits.** Both sides enforce a minimum interval between scheduled captures and a cap on pending requests per session, preventing a misbehaving or hostile peer from exhausting a meter's HSM or non-volatile storage with signature requests.

How scheduled reading requests and their fulfilled readings are represented in Chargy's CTR JSON format is detailed in [CTR-EV-Extensions.md, Section 9](CTR-EV-Extensions.md#9-scheduled--triggered-signed-meter-readings-scheduledreadingrequests).

## 7. Bidirectional charging: the driver becomes the seller

With bidirectional charging the driver has a direct financial interest in a second measurement, because the roles reverse. When the vehicle feeds energy back, the driver is the seller, and is paid according to a meter that belongs to the buyer.

In no other market does the seller accept that without a measurement of their own. Here the stakes are higher than usual, for four reasons:

- **Every discharged kilowatt-hour costs the driver twice.** It was paid for when it was charged, and it ages the battery when it leaves. An under-count on discharge is not a rounding matter; it is unpaid wear.
- **The losses change sides.** When charging, cable and conversion losses lie behind the meter and the driver pays for energy that never reaches the battery. When discharging, the battery gives up more than the meter counts. Who bears which loss is a contract question that can only be settled with numbers from both ends.
- **Errors no longer cancel.** A meter that reads 2 % high on charging and 2 % low on discharging is within a class A error limit both times, and costs the driver 4 % on every cycle.
- **The volume is large.** A vehicle that cycles daily for grid services can move more energy through the meter than it uses for driving.

ISO 15118-20 already separates the directions: `MeterInfo` has `ChargedEnergyReadingWh` and `BPT_DischargedEnergyReadingWh`, plus reactive energy in both directions. The vehicle's battery system counts both directions as well, because it needs to for state-of-charge estimation.

So Chargy in the Vehicle treats a bidirectional session as two measurements with opposite roles. The charging report states both directions separately, each with its own comparison, and for the discharge direction it is the seller's delivery note. A vehicle owner who sells energy without one is trusting the customer's scale.

**Where our prototype stands.** Since 28 November 2026 energy flows back in our stack. All three of its vehicles, C#, Kotlin and Swift, negotiate the bidirectional services, AC and DC. In Dynamic mode our station now discharges them:
- **DC:** the station serves the current, and sends it negative (−100 A in the recording).
- **AC:** the station asks with a negative target power (−11 kW). The vehicle follows from the next charge loop on, as `[V2G20-1825]` requires, and reports the power it gives back.

The station's meter keeps the two directions in two registers. In a bidirectional session it signs both together, so the discharged figure is as signed as the charged one, and a reading with it stripped no longer verifies. Two recorded sessions hold this, one DC and one AC. In both, every vehicle's own count equals charged minus discharged, so the comparison this section asks for runs in both directions.

The vehicle's Transparency view compares net as well since the same day: its count against charged minus discharged, with both registers and the net figure shown on EVCLI's Charging page.

**The discharge limits are negative as well** since the same day. `[V2G20-1213]` asks for every discharge parameter to be negative, limits included, and EVerest's stack sends them that way. Our cars and stations now do too, in C#, Kotlin and Swift, and every recorded bidirectional session holds them to it. Incoming limits are read by magnitude, because Josev and eVDriveFlow send them positive.

**And a second stack has discharged against ours**, EVerest 2026.10.0, in Dynamic mode ([run notes](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/blob/master/docs/interop-runs/2026-11-28-everest-2026.10.0-discharge/notes.md)). Every response was `OK`, and every session ran to its end.
- **Their car, our station, DC:** their car took our −100 A for 692 charge loops.
- **Our car, their station:** their station was told to export 5 kW. In DC it settled at −25 A at 200 V for 278 loops. In AC our car followed the −5 000 W from the next loop on.
- **Their car, our station, AC:** their simulated car ignored our negative target and kept drawing +11 kW. That is their vehicle simulator, not their protocol stack.

Each side read the other's negative limits correctly. Their stations send no meter signature, so the signed discharge register is still checked only between our own programs.

Three things are still open:
- **Scheduled mode,** where the vehicle names the setpoint and the station would offer a discharging schedule.
- **Josev and eVDriveFlow.** How their stations take a negative limit from our car has not been run.
- **Our DC car's own count when discharging.** In the long runs against EVerest it discharged past empty, still offering −125 A at 0 %. Its count also went on below empty. It counted at its fixed 400 V where their station stated 200 V, so its figure was twice the station's. A vehicle counter that is wrong in this way would raise false alarms in exactly the comparison this section asks for. It is ours to fix.

## 8. Comparing against the battery system

Station and vehicle measure the same energy at different places. The difference is therefore never zero, but it can be explained: losses, auxiliary consumption and measurement uncertainty. Whatever goes beyond that is the finding.

```
 Station's measuring point                Vehicle's measuring points
            |                              |                               |
            v                              v                               v
   +----------------+   +--------+   +-----------+   +--------------+   +----------------+
   | Station meter  |-->| Cable  |-->|   Inlet   |-->|   Charger    |-->| Battery sensor |
   | with signature |   | plus   |   |    own    |   | on board, AC |   |    measured    |
   |                |   | conn.  |   |  measure- |   |              |   |     by BMS     |
   +----------------+   +--------+   |   ment    |   +------+-------+   +----------------+
                                     +-----------+          |
                                                            v
                                                   +-----------------+
                                                   | Auxiliary loads |
                                                   | cooling, 12 V   |
                                                   +-----------------+
```

*Measurement chain: three measuring points, two parties.*

Between the station's meter and the sensor at the battery lie the cable, for AC the on-board charger, and the branch to the auxiliary loads. The closer the vehicle's measuring point is to the inlet, the less the loss model has to explain.

### 8.1 The balance

```math
E_{\mathrm{station}} = E_{\mathrm{battery}} + E_{\mathrm{aux}} + E_{\mathrm{loss}} + \varepsilon
```

| Quantity | How the vehicle knows it | Documented magnitude |
| --- | --- | --- |
| Energy into the battery | pack voltage times pack current, integrated by the BMS | shunt sensor: ±0.4 % of reading plus offset over the full temperature range ([Isabellenhütte IVT-S](https://www.isabellenhuette.com/hubfs/Files/Data-sheets/IVT-S.pdf)) |
| Auxiliary consumption | power of compressor, heater and 12 V converter from the vehicle network | no citable measurement found; has to be measured per vehicle |
| On-board charger (AC only) | the charger's input measurement, or an efficiency map | 90.8 % at 240 V, 88.8 % at 120 V, charging station included ([INL, Chevrolet Volt](https://inldigitallibrary.inl.gov/sites/sti/sti/5436981.pdf)) |
| Cable and connector | voltage drop between station and inlet, times current | at most 0.5 % between meter and transfer point, otherwise compensation is required ([Bender](https://www.bender.de/docs/charge-controller/Eichrecht/)) |
| Station meter | accuracy class or calibration certificate | maximum permissible errors for class A / B / C: 3.5 / 2 / 1 % at 5 to 30 °C ([MID, Annex V](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32014L0032)); Germany requires at least class A ([REA 6-A](https://oar.ptb.de/files/download/681c517e53218de84f08e6bd)) |

Two conclusions follow. The station's meter may be less accurate than the vehicle's current sensor: a class A station has an error limit of up to 3.5 %, a good shunt 0.4 %. And the largest unknown is the auxiliary consumption, for which no reliable figures exist.

The revision of the Measuring Instruments Directive introduces dedicated classes for charging equipment with ±2 / ±1 / ±0.5 %, determined at the transfer point, for AC and DC ([Council document 6233/2026](https://data.consilium.europa.eu/doc/document/ST-6233-2026-INIT/de/pdf)). From version 1.2 on, OCMF can sign the cable resistance used for compensation. The vehicle can check it against its own voltage drop.

Per charging mode, the vehicle uses the measuring point that is closest to the station and belongs to itself. For DC that is voltage and current at the inlet, with only the cable in between. For AC it is the input measurement of the on-board charger. If neither exists, it calculates backwards from the battery. No value may come from an answer of the station, or one compares a number with itself.

### 8.2 The digital calibration certificate

The Digital Calibration Certificate (DCC) is PTB's machine-readable XML format for calibration results. For Chargy in the Vehicle it does four things:

- **Trust anchor.** A certificate signed by the laboratory that names the meter's serial number and key fingerprint binds the key to a device, without having to believe the operator. That solves step 3 of the verification chain.
- **Correction.** The certificate states the measured deviation at the test points. The vehicle can correct the station's value at the current operating point.
- **Real uncertainty.** Instead of the class's error limit, 3.5 % for class A, the comparison uses the stated uncertainty. The band narrows and detection becomes more sensitive.
- **Validity.** An expired verification period or a revoked certificate becomes visible before charging.

Two caveats belong here. The [DCC schema 3.3.0](https://www.ptb.de/dcc/v3.3.0/dcc.xsd) has no dedicated field for a device key. The fingerprint would have to go into the generic `identifications` of the item, and the certificate's signature is the issuer's. And for billing meters the governing document is not the calibration certificate but the conformity assessment. Its digital counterpart is [PTB's D-CoC](https://www.dmet.ptb.de/d-coc), which is still under development and so far mainly covers type-examination certificates. We found no work specific to electricity or charging meters.

Conversely, the vehicle's current sensor can receive a calibration certificate at the end of the production line. Then two traceable measurements face each other.

### 8.3 Decision rule

```math
\left| E_{\mathrm{station}} - \hat{E}_{\mathrm{station}} \right| \le k \sqrt{u_{\mathrm{meter}}^2 + u_{\mathrm{vehicle}}^2 + u_{\mathrm{model}}^2}
```

Here Ê is the vehicle's estimate of the station's value, and k = 2 the usual coverage factor. Inside the band the session is unremarkable, between k = 2 and k = 3 conspicuous, beyond that a deviation. The rule is evaluated continuously per sample and cumulatively, so that a slow drift shows as clearly as a jump.

### 8.4 Error patterns

| Pattern of the deviation | Probable cause |
| --- | --- |
| Fixed factor at every power | scaling: transformer ratio or wrong cable-loss compensation |
| Fixed amount in watts | unmodelled auxiliary load, or the station's own consumption behind the meter |
| Factor near one third or two thirds (AC) | one phase is missing from the measurement |
| Grows with the square of the current | contact resistance at the connector, which is also a safety finding |
| Jump in the register | foreign session, register change or manipulation |
| Energy before the first or after the last current | start or end value wrongly assigned |
| Same curve, shifted in time | clock or averaging window, already caught in step 1 |

### 8.5 The honest limit

The vehicle's sensor is not a legally verified measuring instrument. A deviation is therefore a well-founded indication that justifies an official inspection, not proof. A single session says little; many sessions at the same station say a lot. Section 10 builds on that.

### 8.6 When the numbers cannot be right

Detecting a deviation is half the work. The other half is what the vehicle does with it. ISO 15118 offers little here, and two of the obvious reactions are not open to the vehicle at all.

**What the vehicle cannot do.**

| Reaction | Why it is not an option |
| --- | --- |
| Withhold the receipt | When the station asks, the vehicle has to answer: `[V2G2-408]` (AC) and `[V2G2-789]`, `[V2G2-790]` (DC) in ISO 15118-2, `[V2G20-1084]` in ISO 15118-20. A missing receipt is a protocol error, not a statement. In ISO 15118-2 the station refuses the next request with `FAILED_SequenceError` (measured against EVerest, Section 2). In ISO 15118-20 it waits for the end of `NotificationMaxDelay` and may ask again (`[V2G20-2105]`). Either way, the station learns nothing about the reason. |
| Sign a number of its own | The receipt repeats what the station sent. By the note to `[V2G20-1808]` the signature confirms that the vehicle received those elements, nothing more. A vehicle that puts its own reading into the `MeterInfo` it signs produces a record that does not match the one it was shown. Our station compares the reading field by field with what it sent and records the mismatch. Set to require a valid confirmation, it ends the session. |
| Borrow a fault code | ISO 15118-2 DC lets the vehicle report `FAILED_ChargingCurrentdifferential`, but that code says the station cannot hold the requested current. A backend reads it as a hardware fault. `Reserved_A` to `Reserved_C` are reserved for future use. ISO 15118-20 DC has no error code of the vehicle at all. |

The first row is less of a loss than it looks. Because the receipt says only "received", the vehicle can sign a reading it considers wrong without accepting it. It should go on confirming and keep every signed record as evidence.

**What the standard allows.**

1. **Ask more often.** With `MeterInfoRequested` set in every ISO 15118-20 charge loop (`[V2G20-1081]`, `[V2G20-1082]`), the comparison gets a reading per iteration. That sharpens the finding, but it tells the station nothing.
2. **Stop, and say why.** The 2022 draft revision of ISO 15118-2 foresees exactly this case, in a note to its metering receipt clause (8.6.3.2). It suggests that the vehicle check the energy it actually received against the station's figure. On a mismatch, the vehicle may end the charge and keep an error entry of its own for later analysis. The purpose it names is finding a tap between station and car, a "T-branch". The `SessionStopReq` of ISO 15118-2 carries no reason, so there the code stays in the vehicle. The ISO 15118-20 one does carry a reason:

| Element | Type | Use |
| --- | --- | --- |
| `EVTerminationCode` | URN, at most 80 characters | a code that uniquely identifies the reason |
| `EVTerminationExplanation` | text, at most 160 characters | the reason in words |

The document defines no codes yet. A note announces them for later revisions, and allows other documents to define codes of their own as URNs in their own namespace. This is the one place where a standard message lets the vehicle tell the station that the meter is the reason. An example that fits both limits:

```
EVTerminationCode         urn:<namespace>:EVTerminationCode:MeteringDeviation
EVTerminationExplanation  meter 12400 Wh, vehicle 11850 Wh, band +-310 Wh at k=2, off by k=3.5
```

Three limits come with it:

- **It is said once, by ending.** The code rides on the last request of the session. A vehicle cannot use it and keep charging.
- **Nobody has to keep it.** Nothing obliges the station to log or forward the code. OCPP 2.1 does have a place for it, though not in the transaction: its device model gives the `ConnectedEV` component a variable `ChargingState`, described as the `EVTerminationCode` to signal an error condition. A station could report the vehicle's reason to its backend there. We know of none that does, and nothing ties the variable to the transaction it ended.
- **Stopping costs the driver.** A car that needs the energy may prefer a doubtful kilowatt-hour to none. When discharging, the arithmetic reverses. The vehicle is then the seller, and stopping delivery to a buyer whose meter under-counts is the natural reaction.

**When to do what.** The bands are those of Section 8.3, the patterns those of Section 8.4.

| Finding | During the session | Afterwards |
| --- | --- | --- |
| Within k = 2 | nothing | recorded in the report |
| Between k = 2 and k = 3, or a slow drift | keep charging and confirming; request `MeterInfo` in every loop | in the report, and to the fleet estimate (Section 10) |
| Beyond k = 3: a fixed factor, a fixed amount, a missing phase | show it to the driver with the offer to stop; when discharging, stop by default | the report with its verdict, to the eMSP and, where wanted, to the authority |
| Register jump, a foreign session, energy before the first current | stop: the record no longer belongs to this session | the same, with the station's signed records attached |
| A deviation growing with the square of the current | stop: contact resistance is a safety finding (Section 12) | to the operator as a fault |

In every case where it stops, the vehicle sends the termination code with the figures.

**Outside the session.** The paths that reach someone who can act:

| Path | Reaches | State |
| --- | --- | --- |
| Display, then the charging report (Section 9) | the driver | the prototype shows both counters and their difference, without a verdict yet |
| `POST …/report` over the Internet service (Section 11.2) | the station, which counter-signs | a proposal of this paper |
| Vehicle, OEM backend, eMSP | the party that bills the contract the vehicle signed with | no standard path. The OCPI CDR carries the station's signed data, but we found no OCPI message for disputing a CDR. |
| A request to the verification authority | legal metrology | in Germany a *Befundprüfung* (§ 39 MessEG), which anyone with a justified interest in the measurement can request; the fleet route is Section 10 |
| The report in the Chargy format | existing transparency software | Section 9.2 |

**What would close the gap.** Extension 3 of Section 11.3 lets the vehicle disagree without stopping. With its own measurement inside the signed receipt, "received X" becomes "received X, measured Y", and the station holds both from the moment of the charge loop on. Until then, a defined `MeteringDeviation` code for `EVTerminationCode` would at least give the one existing carrier a meaning every station can read. Section 11.3 lists it.

**In the prototype.** Built on 28 November 2026, with a fixed limit standing in for the band, see Section 11.6.

## 9. The vehicle's charging report

At the end the vehicle issues a report of its own and signs it. It is the counterpart of the station's receipt: the same session, seen by the recipient, or for discharged energy by the supplier.

### 9.1 Content

| Part | Content | Why |
| --- | --- | --- |
| Session | SessionID, EVSE ID, protocol, start, end, charging mode | identifies what the report is about |
| Clocks | offsets of station and meter clock at start and end, and the vehicle's time reference | the basis of every timestamp below |
| Station's evidence | every signed meter record in the original, byte for byte, plus tariff and cost receipt | third parties can verify for themselves |
| Trust sources | the meter's key, where it came from, hash of the calibration certificate | makes step 3 traceable |
| Vehicle measurement | energy per measuring point and per direction, the sample series or its hash root, the sensor and its uncertainty | the vehicle's own statement |
| Comparison | loss model, uncertainty budget, deviation, result per verification step | the verdict and how it was reached |
| Provenance | version and hash of the verification software, identifier of the vehicle or a pseudonym | who is judging here |

### 9.2 Format

The report is a JSON-LD document. Our stack already generates JSON-LD from the schemas, and Chargy reads JSON. The signature covers a canonical form (RFC 8785 JCS), so that it survives reformatting. The report should also be exportable directly as an extended Chargy Charge Transparency Record (CTR), so that existing transparency software (`ChargyCore.TS`, `ChargyWebApp`) can open, verify and plot station and vehicle measurements side by side. The concrete CTR extension — covering EV measurement series (`evMeasurements`), signed accept/reject confirmations with optional `errorCode` and `I18NString` descriptions (`evConfirmations`), optional clock-offset time series (`clockComparisons`), and scheduled reading requests (`scheduledReadingRequests`) — is specified in [CTR-EV-Extensions.md](CTR-EV-Extensions.md).

The sample series is attached as a hash tree. The driver can then disclose individual minutes to the operator without handing over the whole charging profile.

### 9.3 What the vehicle signs with

| Key | For | Against |
| --- | --- | --- |
| ISO 15118-2 contract certificate | present in every ISO 15118-2 Plug & Charge session; the station knows the chain | identifies the contract, not the vehicle; absent with EIM; changes with the provider |
| ISO 15118-20 vehicle certificate (OEM provisioning / mTLS) | present in **both** Plug & Charge and EIM sessions over mTLS 1.3; identifies the vehicle under the OEM PKI; stronger curves (P-521 / Ed448) | key usage targets TLS client authentication / provisioning; long-lived certificate makes reports linkable across operators |
| A dedicated measurement certificate under the OEM CA | says exactly the right thing: this vehicle, this measuring equipment, optionally with a calibration certificate; rotating pseudonyms | does not exist yet |

Recommendation by protocol generation (detailed in [CTR-EV-Extensions.md, Section 7](CTR-EV-Extensions.md#7-signing-identities-iso-15118-2-vs-iso-15118-20-vs-dedicated-measurement-certificates)): in **ISO 15118-2**, sign with the contract certificate (the only vehicle-side signing identity available); in **ISO 15118-20**, prefer the **vehicle certificate** (optionally dual-signing with the contract certificate in Plug & Charge sessions, or delegating to a per-session ephemeral key for privacy). Long term, OEMs should issue dedicated, rotating measurement certificates held in the vehicle's security module.

### 9.4 Signed by both sides

The strongest report carries two signatures. The vehicle signs its report, and the station acknowledges its hash, just as the vehicle today acknowledges the station's meter reading. Afterwards neither side can claim not to have known the other's view. This is the standard's `MeteringConfirmation`, mirrored in the opposite direction. The forward direction runs in the prototype (Section 11.6). The mirrored one does not exist yet.

## 10. For metrology authorities: market surveillance by vehicle

Vehicles that report can tell a metrology authority which stations to inspect, and a vehicle with a calibrated reference meter can do the inspection without a test load. The two ideas need each other: the fleet finds where to look, the verification-office car goes there and measures.

### 10.1 The gap today

A charging station is assessed when it is placed on the market and re-verified at fixed intervals or after a complaint. In between, nobody measures. Complaints are rare, because customers have no measurement of their own to complain with. And testing a DC station on site means bringing a reference meter and a load that can absorb the station's power.

### 10.2 The fleet as a travelling standard

In an interlaboratory comparison, one artefact travels from laboratory to laboratory and reveals how they differ. A vehicle does the same between charging stations, every day, as a by-product of charging.

For session *i* of vehicle *v* at station *s*, the vehicle's report gives the ratio of the station's reading to the vehicle's own estimate:

```math
\ln \frac{E_{\mathrm{station},i}}{\hat{E}_{\mathrm{vehicle},i}} = b_s - b_v + \varepsilon_i
```

Here *b\_s* is the systematic relative error of the station, *b\_v* that of the vehicle including its loss model, and ε the noise of one session. One session cannot separate the three. Many sessions form a network of stations and vehicles, and a least-squares fit over the network yields every *b\_s* and every *b\_v* with an uncertainty.

Two properties decide what this is worth:

- **Resolution grows with the number of sessions.** With a noise of σ per session, *n* sessions resolve σ/√n. At σ = 1 %, a hundred sessions resolve 0.1 %. That is arithmetic, not a measured figure, and it holds only if the network is well connected: vehicles that visit several stations, stations that see several vehicles.
- **One constant stays free.** If every station and every vehicle were off by the same amount, the fleet could not tell. The network measures differences. It needs anchors to become absolute: vehicles with a calibrated sensor, or stations that have just been verified.

What an authority gets from it:

| Output | What it shows |
| --- | --- |
| Bias per station, with uncertainty | where to send an inspector first: risk-based instead of calendar-based surveillance |
| Error curve over power, temperature and charging mode | a station that is within limits at 20 °C and outside them in winter |
| Drift over months | ageing between two verifications |
| Common bias of one model or firmware version | a type defect, such as a wrong cable-loss compensation, visible after weeks instead of after a complaint |
| Step change at one station on one day | a repair, a meter swap or a manipulation |
| Clock offsets per station | surveillance of the time base behind time-of-use tariffs |

Three design points:

- **Robustness.** A vehicle can be wrong, or lie. Because each vehicle has its own *b\_v*, a bad vehicle mostly harms its own estimate. A station is flagged only when many independent vehicles agree, and robust estimators keep single outliers from moving the result.
- **No test mode to detect.** Every customer is a probe. A station cannot behave differently for an inspection it cannot recognise.
- **Privacy.** The fit needs only station, vehicle pseudonym, ratio, power band, temperature and date. Rotating pseudonyms protect drivers but thin out the network, since a new pseudonym is a new vehicle to the estimator. That trade-off has to be designed, not ignored.

The legal weight is that of an indication. A flagged station is a reason for an official inspection, not a substitute for one. Reports are signed by the vehicles, so whoever aggregates them, an authority or a neutral body, does not have to be trusted for their authenticity.

### 10.3 The verification-office car as test equipment

A vehicle that carries a calibrated reference meter directly behind its inlet, traceable and with a digital calibration certificate, is a test instrument for charging stations. It has properties no test bench has:

- **Its battery is the test load.** No load bank has to be brought to the site.
- **It measures at the transfer point.** That is exactly where the revised directive defines the permissible error. The loss model drops out; only the contact of one connector remains between the two meters.
- **It is a programmable load.** In DC charging the vehicle requests the current. It can step through the load points of a test plan, from minimum to maximum current, and with bidirectional charging in both directions.
- **The station cannot tell.** The car appears as an ordinary customer over ISO 15118. What is tested is what customers get: meter, signature, clock, tariff, receipt, display and, later, the billing record against the report.
- **The result is machine-readable.** The signed charging report, with the reference meter's calibration certificate attached, is the as-found test record.

The reference meter has to be clearly better than the limit under test, by a factor that verification rules prescribe. Against error limits of 1 to 3.5 % that is available technology.

The limits are practical ones:

- **Energy has to go somewhere.** Battery capacity and state of charge bound each test, and high-power points are reachable only at a low state of charge. Bidirectional stations can take the energy back; elsewhere the car has to discharge between tests.
- **The battery sets the curve.** Deliverable power depends on battery temperature, so the test plan has to follow what the battery accepts.
- **AC is limited by the on-board charger.** The car cannot test an AC station beyond its own charger's rating.
- **There is no recognised procedure yet.** Test plan, sealing of the reference installation and the treatment of the connector contact have to be defined together with PTB and the verification authorities.

A path in three stages:

1. **Software only.** EVCLI against ChargingStationCLI, with simulated meters and switchable faults. This shows the protocol, the report and the evaluation.
2. **Test bench.** EVCLI drives real charging hardware as a vehicle emulator, with a real station meter and a reference meter. This shows the measurement.
3. **A real vehicle.** A car with a sealed reference meter, as a pilot with a verification authority.

### 10.4 How the two fit together

The verification-office cars are the anchors that fix the fleet's free constant, and the fleet tells the cars where to drive. A handful of calibrated vehicles makes thousands of ordinary ones metrologically useful. Other vehicles with calibrated sensors, in a car-sharing or taxi fleet for instance, can serve as additional anchors without ever being sent anywhere on purpose.

## 11. Implementation in ISO 15118

The path has three stages. The first works today, the second is schema-valid without changing the standard, the third consists of four small extensions to the standard.

### 11.1 Stage 0: with what the standard already has

- The vehicle reads the header `TimeStamp` of the first ISO 15118-20 response and compares clocks.
- It sets `MeterInfoRequested` in every ISO 15118-20 charge loop, and in ISO 15118-2 reads every `MeterInfo` that arrives.
- The comparison with its own measurement (step 6 of the verification chain) needs no signature and works immediately, also with EIM.
- The meter's key comes from outside the session: a QR code on the station, or a register looked up by `MeterID`.
- The vehicle's receipt runs as standardised.

The limit is the 64 bytes. [OCMF](https://raw.githubusercontent.com/SAFE-eV/OCMF-Open-Charge-Metering-Format/master/OCMF-en.md) signs with ECDSA on secp256r1 by default and defines DER as the only encoding. Such a signature has 70 to 72 bytes and does not fit. It converts losslessly into the raw form `r‖s` and then fits exactly. But the bytes that were signed are still missing.

### 11.2 Stage 1: schema-valid carriers in ISO 15118-20

**A private value-added service (VAS) for the master data.** The station offers a service of its own in `ServiceDiscoveryRes`. `ServiceDetailRes` returns up to 32 parameters per set, strings up to 80 characters. That is enough for:

| Parameter | Size | Fits |
| --- | --- | --- |
| Format identifier, such as OCMF | a few characters | yes |
| Serial number of the meter | under 32 characters | yes |
| Public key P-256, compressed | 33 bytes, 44 characters base64 | yes |
| SHA-256 of the calibration certificate | 64 hex characters | yes |
| Short URL for the rest | up to 80 characters | yes |
| Signed meter record, calibration certificate | kilobytes | no |

**The Internet service for everything large.** ISO 15118-20 knows an Internet value-added service through which the vehicle speaks HTTP over the charging link. Over it the station serves the Chargy paths:

| Call | Purpose |
| --- | --- |
| `GET /.well-known/chargy/meter` | returns key, serial number, calibration certificate |
| `GET /.well-known/chargy/sessions/{SessionID}/records` | returns the signed meter records of the running session |
| `POST /.well-known/chargy/sessions/{SessionID}/clock-comparison` | performs a 4-timestamp clock comparison (`t1..t4`) and returns the station's counter-signature |
| `POST /.well-known/chargy/sessions/{SessionID}/confirmations` | submits a digitally signed EV confirmation (`accepted` or `rejected`, with optional `errorCode` and `I18NString` description) and returns the station's counter-signature |
| `POST /.well-known/chargy/sessions/{SessionID}/meter-reading-requests` | schedules a timed signed meter reading (`ScheduleSignedMeterReading`, EV → EVSE); `GET` or SSE on the same path delivers EVSE → EV requests (tariff changes, Smart Charging, 15-minute settlement) |
| `POST /.well-known/chargy/sessions/{SessionID}/report` | accepts the charging report / CTR export, answers with the station's counter-signature |

The paths are a proposal of this paper. The charge loop delivers the running number with its 64-byte signature, the HTTP channel the bytes that belong to it. They are matched by `MeterID` and register value.

**The live problem is smaller than expected.** Besides begin (`B`) and end (`E`), OCMF knows signed intermediate readings during charging (`C`) and at a tariff change (`T`), numbered without gaps. According to the specification, begin, end and tariff change are as a rule the legally relevant ones. So the format permits a signed live view. Whether a given meter signs intermediate readings remains to be checked. Where it does not, the view is honestly two-tiered: unsigned intermediate values, bracketed by a signed start and end value.

ISO 15118-2 has the same seams in a smaller size: `ServiceDetail` with tighter parameters, and an Internet service. The recommendation remains to start with ISO 15118-20.

### 11.3 Stage 2: four extensions to the standard

1. **`MeterInfo` gets the whole record.** An optional element for signed meter data as bytes, with signing method, encoding and key. Its shape should match OCPP's `SignedMeterValue`, so that the station hands the same record unchanged to car and backend.
2. **The vehicle reports its measurement.** An optional `EVMeterInfo` in the `ChargeLoopReq`: energy at the inlet and into the battery, per direction. Today only ISO 15118-20 AC states any power of the vehicle's own at all (`EVPresentActivePower`); DC states only the voltage.
3. **The receipt covers both views and carries a verdict.** `SignedMeteringData` takes `EVMeterInfo`, the hash of the charging report, and a structured confirmation verdict (`accepted` or `rejected`, with optional `errorCode` and localized `I18NString` description), and `MeteringConfirmationRes` carries the station's counter-signature. "Received" becomes "received X, measured Y myself, accepted/rejected for reason Z, and both know it".
4. **Bidirectional scheduled signed meter readings (`ScheduleSignedMeterReading`).** A lightweight request/response pair (usable EVSE → EV and EV → EVSE) instructing the peer to capture and sign a meter reading at a specified `targetTimestamp` (with `clockReference`, `maxTimeDeviation`, `reason`/`triggerCode`, and optional `recurrence`) for tariff changes, Smart Charging / grid power constraints, V2G direction reversals, and market-settlement intervals (Section 6.6).

Three clarifications belong with them:

- what `MeterSignature` signs, in which encoding, and with which algorithm, named in the message;
- a length limit that fits meters on 384- and 521-bit curves;
- a defined `EVTerminationCode` for a metering deviation, so that a vehicle that stops over the meter can say so in a form every station reads (Section 8.6).

The way there leads through the standard's working group, or first through an open VAS convention. A running implementation with interoperability evidence is the best argument for it.

### 11.4 Behind the station

The report is only useful if it reaches the operator. For the station's meter values the path exists: OCPP has `SignedMeterValue` (in [2.1](https://raw.githubusercontent.com/mobilityhouse/ocpp/master/ocpp/v21/schemas/MeterValuesRequest.json) up to 32,768 characters, signing method and key optional), and the [OCPI CDR](https://raw.githubusercontent.com/ocpi/ocpi/release-2.2.1-bugfixes/mod_cdrs.asciidoc) carries `signed_data` with values of nature Start, End and Intermediate.

For the vehicle's receipt or report there is nothing. The JSON schemas of OCPP 1.6, 2.0.1 and 2.1 contain no field for `MeteringReceipt`, `MeteringConfirmation` or a signature of the vehicle. What remains is `DataTransfer` and `customData`.

For ISO 15118-2 the prose part of the specification shows that this is a decision, not a gap. OCPP 2.1 Edition 2 (2025-12-03, the current one), 2.1 Edition 1 and 2.0.1 Edition 3 say the same:

| Where | What it says |
| --- | --- |
| Use case `J03`, *Charging Loop with metering information exchange* | The receipt comes in from the vehicle, and an ordinary `TransactionEventRequest` with the signed meter values goes out to the CSMS. For the rest it refers to ISO 15118-1, use case F1. |
| `J03.FR.04` | The station *should not* pass the reading from the `MeteringReceiptReq` to the CSMS. It reports its transaction meter values by use case `J02`, as always. A note keeps the receipt as a gate: a station may make every fiscal meter value it sends wait for the vehicle's acknowledgement. |
| `ISO15118Ctrlr.RequestMeteringReceipt` | An optional, writable boolean that turns that gate on: the station requests a receipt before it sends a fiscal meter value. |
| Chapter M, introduction | The station verifies the receipt's signature itself, offline, with the contract chain from `PaymentDetailsReq` and an MO root installed by the operator. It keeps the chain only while the transaction runs, and deletes it afterwards. |
| ISO 15118-20 | Nothing. `MeteringConfirmationReq`, `SignedMeteringData` and `MeterSignature` appear nowhere in Part 2 of either 2.1 edition. `J03` is drawn with ISO 15118-2 messages only. Chapter M takes the chain from `PaymentDetailsReq`, a message ISO 15118-20 does not have, because there the contract certificate comes with `AuthorizationReq`. |
| Test cases (2.1 Edition 2, Part 6) | No test case covers a metering receipt, in either part of ISO 15118. |

`J03.FR.04` is a *should not*, not a *shall not*. Its object is the reading in the receipt, which is not to be reported as the transaction's meter value. It does not forbid forwarding the receipt. It simply gives the receipt nowhere to go.

Four consequences:

- **ISO 15118-20 expects more than OCPP delivers.** It goes further than ISO 15118-2. The notes to `[V2G20-1808]` say that any eMSP might use the `SignedMeteringData` for billing. Those to `[V2G20-904]` again have the station pass it on, with the contract certificate, to a secondary actor. OCPP neither forbids nor allows this for ISO 15118-20. It does not mention the confirmation at all, so it gives it no path, no gate and no verification guidance.
- **The car's signature ends at the station.** It ends there at the latest even if the station verifies it, and for ISO 15118-2 by design. Once the chain is deleted, the station cannot verify it again either. `[V2G2-904]` allows the station to skip verification because a secondary actor can verify later (Section 2), but OCPP gives that actor no path. A station that does not forward the receipt, like EVerest's `EvseV2G` (Section 4), follows OCPP.
- **The receipt is a gate, not a record.** With `RequestMeteringReceipt` set, the CSMS knows that the vehicle acknowledged a value, but it cannot prove it.
- **The gate closes the gap from Section 2.** In ISO 15118-2 a station can bill a reading it never showed the vehicle. With the gate on, that reading is never acknowledged and must not reach the CSMS. Our station's OCPP record does not model the switch yet. Nor does it carry the vehicle's receipt, only the meter's signatures.

`J03.FR.04` concerns the reading in the receipt, not the receipt itself. A proprietary carrier therefore breaks no rule: `customData`, or `SignedMeterValue` with an `encodingMethod` of its own. It is only useful if the CSMS also receives the original EXI bytes of the signed fragment and the contract certificate, because a fragment re-encoded from JSON will not match the signature byte for byte. And no standard CSMS reads it. The vehicle's charging report (Section 9) therefore needs a path of its own, past the station or as an extension that the OCA would have to define.

### 11.5 The prototype: EVCLI

The prototype is built in [EVCLI](https://github.com/OpenChargingCloud/EVCLI), our simulated electric vehicle with a web interface and a prompt. Its counterpart, [ChargingStationCLI](https://github.com/OpenChargingCloud/ChargingStation), plays the station. Both use the same ISO 15118 stack, WWCP\_ISO15118, as a library.

| Where | What |
| --- | --- |
| WWCP\_ISO15118 (stack) | `MeteringConfirmation` as a real flow on both sides (built); the clock comparison and the pairing of every reading with the vehicle's own count (built); the transparency VAS; `SigningMeter` emitting real OCMF records beside the simulator convention |
| ChargingStationCLI (station) | the signing meter with switchable faults: scaling error, missing phase, register jump, wrong clock; the Chargy HTTP paths over the Internet service |
| EVCLI (vehicle) | clock comparison at session start (built); `EvMeter` as the vehicle's own measurement (built); comparator with loss model and uncertainty band; report signer; a *Transparency* view that shows the two counters, the band and the verification chain live (built as a section of the *Charging* page, with clocks, counters and the metering confirmations; band and chain still missing) |

EVCLI already logs every request and every answer while it happens. The transparency page is a second view on the same event stream, not a second data path.

Order of work:

1. Clock comparison and the two counters in EVCLI, against ChargingStationCLI with an unsigned meter. No signature is needed yet, and step 6 already works. **Built**, but against the stack's own station program, not ChargingStationCLI.
2. `MeteringConfirmation` in the stack, with a loopback test and a recorded session. **Built**, with loopback tests, a live run and a recorded session, which the Kotlin and Swift vehicles replay as well.
3. OCMF from the signing meter, the VAS and the HTTP paths; `ChargyCore.TS` verifies in the EVCLI web interface.
4. Fault switches in the station and the comparator's verdicts against them.
5. The signed charging report, and its export in the Chargy format.
6. Interoperability against EVerest, once its ISO 15118-20 module sets `MeterInfo`.

### 11.6 What the prototype shows

Steps 1 and 2 are built. They went into the stack with [WWCP\_ISO15118#55](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/55) and into EVCLI's vehicle with [EV#2](https://github.com/OpenChargingCloud/EV/pull/2). EVCLI has pinned both since 27 November 2026.

**Clock comparison.**

- **Sources.** The vehicle reads the station's clock from the header `TimeStamp` of every ISO 15118-20 response, starting with `SessionSetupRes`, so before anything is authorised. It reads the meter's `MeterTimestamp` as a second clock.
- **Precision.** The offset is resolved as far as whole-second timestamps and the round trip allow.
- **Drift.** A clock counts as drifted only when it moved by more than two samples can hide, so a second ticking over is not reported.
- **Live result.** The station program was started with its clock 90 seconds ahead. The Charging page showed the station clock 89.9 s ahead with a warning, the meter clock in step, and 935 Wh on both sides. This is the case Section 6.1 anticipates: the station's two clocks disagreeing with each other.

**Readings side by side.** Every `MeterInfo`, in ISO 15118-2 and -20, is paired with what the vehicle's own `EvMeter` counted in the same iteration. Each reading is marked either "signed, not verified" or "unsigned". Verifying the meter's signature (step 2 of the chain) needs the record and the key from Stage 1, which do not exist yet.

The simulated car's count is only partly its own:

| Protocol, mode | What `EvMeter` counts | Independent of the station |
| --- | --- | --- |
| ISO 15118-20 AC | the active power the vehicle states | yes |
| ISO 15118-2 DC | the vehicle's target voltage times its target current | yes, but a request rather than a measurement |
| ISO 15118-20 DC | the vehicle's own voltage times the current the station reports | the voltage only. ISO 15118-20 DC gives the vehicle no field for a current it measured |

So in ISO 15118-20 DC the simulated car cannot yet catch an error in the current. A real car can, because its battery system measures the current itself (Section 8.1). The simulator has to model that current from the battery rather than borrow it.

**MeteringConfirmation, AC and DC.**

| Side | Behaviour | Requirement |
| --- | --- | --- |
| Station asks | sets `EVSENotification = MeteringConfirmation` with the reading, every n-th charge-loop response | `[V2G20-1083]` |
|  | never in the first charge-loop response | `[V2G20-1622]` |
|  | never under EIM, and never without a meter | `[V2G20-2704]` |
|  | no second request while one is open and its `NotificationMaxDelay` has not run out | `[V2G20-2105]` |
| Vehicle signs | `SessionID`, reading, receipt and the selected schedule tuple, with the contract key | `[V2G20-776]`, `[V2G20-2236]`, `[V2G20-1808]` |
|  | sends on V2GTP payload type `0x8102`, between two charge-loop iterations | `[V2G20-1084]`, `[V2G20-1085]` |
| Station checks | session; reading field by field against what it sent; receipt; control mode; digest; the signature against the contract certificate from `AuthorizationReq`. Each result is recorded separately | `[V2G20-904]` |
| Station answers | `OK`, or `FAILED_MeteringSignatureNotValid` (which ends the session) when set to require a valid confirmation | `[V2G20-1990]` |

Command-line switches:

- Station: `--metering-confirmation <n>` and `--require-metering-confirmation`.
- Vehicle: `--no-metering-confirmation`, which keeps it silent.

**Test results.**

- **Normal live run.** The stack's station and vehicle programs ran over TCP, with a throwaway P-256 test contract and the station asking in every response after the first. The station asked twice. Both confirmations passed every check, at 1,600 and 2,400 Wh, and the vehicle had counted 2,400 Wh itself.
- **Silent vehicle.** With the vehicle silenced, the station asked once and did not ask again within the 5 seconds it had allowed.
- **Loopback tests.** Eight tests cover the same cases, plus a wrong key and the mode that requires a valid confirmation.
- **Over TLS.** Both programs ran with the TLS backend that implements the ISO 15118-20 profile: TLS 1.3, mutual, P-521 certificates on both sides, and a P-521 contract. The station asked twice, at 1,600 and 2,400 Wh, and every check passed, in two runs out of two ([run notes](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/blob/master/docs/interop-runs/2026-11-27-iso20-dc-pnc-meterconfirm-tls/notes.md)). A second run validated every chain to a root: the vehicle's TLS certificate to the OEM root, the contract to the MO root, and the station's TLS certificate to the V2G root, again with every check passed, in three runs out of three ([run notes](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/blob/master/docs/interop-runs/2026-11-27-iso20-dc-pnc-meterconfirm-tls-chain/notes.md)).
- **What a station must check.** In a variant of that run without the MO root, the station rejected the contract chain, but still accepted both confirmations, because it checks the signature only against the contract certificate the vehicle presented. A station that relies on the confirmation has to require both a valid signature and a contract it trusts. Our station does since the same evening ([WWCP_ISO15118#58](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/58)): with the MO root missing, it now refuses the first confirmation with `FAILED_MeteringSignatureNotValid`.
- **Not tested.** Nothing has run against another stack. No other stack implements the exchange.

**Three choices no second implementation has confirmed yet:**

- **The signed bytes.** The stack signs the EXI fragment of the whole `MeteringConfirmationReq`, with the signature slot left empty, which is how cbV2G's ISO 15118-20 fragment grammar carries this message. The signature reference names `SignedMeteringData` by its `Id`. Whether a foreign station computes the same digest is open.
- **The signature form.** The vehicle signs in the same form as its Plug & Charge `AuthorizationReq`. Since 27 November 2026 that is `ecdsa-sha512` with a SHA-512 digest, over the P-256 key of the test contract. So the hash is the one Section 3 names, but the curve is not P-521, and Ed448 is not used. The station accepts both EXI encodings of `SignedInfo`: the grammar of ISO 15118-20's common messages and the standalone XMLDSig one.
- **The side stream, one at a time.** The vehicle never sends a confirmation while a charge-loop request is outstanding. The station answers every frame in arrival order, on the payload type it came in on. A vehicle that sends both at once is untested.

**What it does not change.** The confirmation still only says "received". The vehicle's own count is shown beside the station's reading, but it is not part of what the vehicle signs: `SignedMeteringData` has no place for it. That gap is extension 3 of Section 11.3, and the prototype makes it concrete.

**On the Charging page.** Since [EV#3](https://github.com/OpenChargingCloud/EV/pull/3), EVCLI's Transparency section shows the confirmations beside the clocks and counters:

| Line | Shows |
| --- | --- |
| Metering confirmations | how many the vehicle signed with its contract key, and the station's answers ("OK to all", or each answer with its count); "the station asked for none" where it did not ask |
| Last confirmed | the last confirmed reading and meter, whether the cost receipt was signed too, and the vehicle's own count with the difference |
| Could not sign | only where the station asked and the vehicle had no contract key or no reading to sign |

A note under them repeats the limit above: a confirmation says the vehicle received the reading, not that it is right. The session log has a line per confirmation as it is answered. An ISO 15118-2 session shows no such lines, because it counts its metering receipts on the run itself. A `FAILED` answer ends the session in the stack, so it appears as the session's error.

In a live run, EVCLI with a throwaway contract charged at the stack's station program, which asked in every response after the first. The station asked four times, at 374, 561, 748 and 935 Wh, and every check passed. The page showed "4 signed with the contract key; the station answered OK to all" and the last reading at 935 Wh, with the vehicle's 935 Wh beside it.

**Recorded, and answered in three languages.** Since 27 November 2026 the exchange is also a recorded session, and the stack's phone vehicles answer it too.

| Where | What |
| --- | --- |
| Session corpus | `iso20-dc-pnc-meterconfirm` ([EVSimulatorApp#46](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/46), recorder in [ISO15118ConformanceTests#167](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/167)): ISO 15118-20 DC with Plug & Charge. The station has a signing meter and asks from its second charge-loop response on. The session holds two confirmations on `0x8102`, both answered `OK` by a station set to end the session on an invalid one. |
| Kotlin and Swift vehicles | [EVSimulatorApp#47](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/47): the Android and iOS vehicles sign and send the confirmation as the C# one does, AC and DC, and report it in the same way. |
| Event stream | All four bridges, in C#, Kotlin, Swift and TypeScript, decode payload type `0x8102`, so the app's session inspector shows the confirmations. |

It is the first recorded message that two parties signed: the meter's signature lies inside the bytes the vehicle signs. That made the corpus comparison harder.

- **Re-recording.** A new recording changes both ECDSA signatures, and because the meter's signature is part of what the vehicle digests, the digest changes too. The comparison therefore takes the recorded signature element whole and checks each recording's digest against its own body.
- **Replaying.** The vehicle copies the reading out of the recorded response, so its bytes and the digest stay exactly as recorded.

Each port replays the session byte for byte. Each also verifies the confirmations the C# vehicle recorded, with its own encoders and digest included, so all three agree on which bytes are signed. Kotlin passed 92 of 92 vehicle tests locally. Swift passed on macOS CI: 268 tests, no failures.

This is agreement among ports of one design, not a second implementation. It shows that the choice of signed bytes is reproducible, not that it is right. The three open choices above stay open.

**Stopping over the meter.** Since 28 November 2026 the vehicle acts on what it sees, in the one way Section 8.6 found open to it. A fixed limit stands in for the band of Section 8.3: a fraction of the station's figure, never less than a floor in watt-hours. It knows nothing of losses, so it has to be set wide enough to leave them room.

| Where | What |
| --- | --- |
| Vehicle | `--stop-on-meter-deviation 5` (5 %, never under 10 Wh; `5:200` for a 200 Wh floor). Every station reading is compared with the vehicle's own count of the same iteration, net in a bidirectional session. The first that strays further ends the charging after that iteration, with `Terminate` even where a pause was asked for. Confirmations the station asks for are still answered (`[V2G20-1084]`). |
| ISO 15118-20 | the `SessionStopReq` carries `EVTerminationCode` `urn:openchargingcloud:EVTerminationCode:MeteringDeviation`, our URN until one is defined, and in `EVTerminationExplanation` the four figures, for instance "meter 880 Wh, vehicle 800 Wh, difference 80 Wh, beyond 44 Wh" |
| ISO 15118-2 | the vehicle stops the same way and keeps the reason itself: its `SessionStopReq` has no field for one |
| Station | `--meter-scale 1.10`, a meter that misreads by that factor and signs what it misread, so the signature still verifies. The station prints the code and the explanation it received. |
| Kotlin and Swift vehicles | stop the same way in ISO 15118-20 and send the same bytes |
| EVCLI | the same switch as the session setting `stopOnMeterDeviation`. The Charging page says the vehicle ended the charging over the station's meter, with the four figures, and whether it told the station so (ISO 15118-20) or kept the reason itself (ISO 15118-2) |

**Test results.**

- **Live runs.** The stack's station and vehicle programs ran over TCP with a meter reading 10 % high. In both protocols the vehicle stopped at the first reading, 880 Wh against its own 800. The ISO 15118-20 station printed the code and the explanation word for word.
- **Recorded session.** `iso20-dc-eim-meter-deviation` holds the exchange. The C#, Kotlin and Swift vehicles replay it byte for byte, the explanation included. That text is therefore the contract between the three, which is why it carries whole watt-hours only, rounded the same way by hand in each.
- **Sabotage.** With the stop removed, the stack's tests and the Kotlin replay fail.
- **Not tested.** No other stack has received the code.

One limit is our own: in ISO 15118-20 DC, the simulated car's count borrows the station's current (see "Readings side by side" above). A meter that misreads what flows through it, as here, is caught. A station whose meter and reported current are wrong by the same factor would pass, because the car would count the same error.

## 12. Further ideas

Sorted by usefulness, the obvious ones first.

- **Connector diagnosis as a by-product.** In DC both sides state their voltage. The difference divided by the current is the resistance of cable and contact. If it grows from session to session, the connector is ageing. That is a safety finding, and it checks the meter's cable-loss compensation at the same time.
- **Recomputing the invoice in the car.** ISO 15118-20 transfers price schedules and a cost receipt. The vehicle computes quantity times tariff live and later compares with the provider's billing record. Deviations in price are more frequent than in the meter.
- **A transparency log for meter keys.** A public, append-only directory as in Certificate Transparency: serial number, key, hash of the calibration certificate. A swapped key stands out because it is entered nowhere. Vehicles can compare the log state among themselves.
- **A hash chain over the session.** Every charge-loop message is appended to a chain whose head both sides sign at the end. The whole session, not just the final register, is then unalterable afterwards.
- **Attesting the parking time.** The vehicle knows to the second when it was plugged in and when the current ended. That belongs in the report, because occupancy fees depend on it.
- **Detecting a tap.** A difference that no loss model explains and that appears abruptly can be a consumer between meter and car.
- **Phase-resolved for AC.** The on-board charger knows the currents per phase. That turns "one third is missing" into "L2 is not being counted".
- **Proof without disclosure.** With a zero-knowledge proof the vehicle can show that its measurement deviates by more than the band, without revealing the charging profile. The pragmatic precursor is the hash tree from the report section.
- **Trust in route planning.** The navigation system shows per station whether it signs, whether its key is in the log, and how the fleet rates it. Transparency becomes a selection criterion.
- **The simulator as a test rig for vehicles.** The fault switches of ChargingStationCLI make detection testable, and every vehicle implementation comparable against the same faults.

## 13. Open questions and next steps

### 13.1 Open questions

- Which meters in the field actually sign intermediate readings? OCMF permits it; practice is open.
- Will there be a digital conformity document for charging meters, and where in it does the meter's key go?
- Does the vehicle count as a "device of the end user"? The revision of the Measuring Instruments Directive lets the measurement result of charging equipment be made accessible through a local display, a remote display or a device of the consumer, traceable to the instrument under control and with manipulation detectable ([Council document 6233/2026](https://data.consilium.europa.eu/doc/document/ST-6233-2026-INIT/de/pdf), No. 10.6). We found no position of PTB on a display in the vehicle.
- What tolerance applies to the clock comparison, and which of the station's two clocks is the legally relevant one in each tariff model?
- Can a statistical finding from the fleet carry more weight than an indication, in the way sampling procedures already do elsewhere in legal metrology?
- What would a recognised test procedure for the verification-office car look like: load points, sealing, treatment of the connector contact, required accuracy of the reference meter?
- How does an app in a real vehicle get voltage, current and auxiliary consumption? The open Android properties suffice for a coarse check, not for an uncertainty budget.
- Which key signs the report, and how does the driver stay pseudonymous without thinning out the fleet network?
- How does the report reach the operator, when OCPP not only has no field for it but deliberately keeps the vehicle's receipt at the station (Section 11.4): as an extension defined by the OCA, or past the station's backend?
- How large is the auxiliary consumption really? There is no citable source, so it takes measurement series of our own.
- Which octets does the signature of a `MeteringConfirmationReq` cover, and which curve do contract certificates carry in practice? The prototype had to choose both (Section 11.6). Only a second implementation can confirm the choice.
- Who defines the `EVTerminationCode` for a metering deviation, and in which URN namespace: the ISO working group, IEC 61851-23, or a convention first (Section 8.6)? Our prototype uses `urn:openchargingcloud:EVTerminationCode:MeteringDeviation` until then. And does any station keep the code it receives, for instance in OCPP 2.1's `ConnectedEV.ChargingState`?
- How does a driver's dispute reach the CPO, when the vehicle's report goes to its eMSP and we found no OCPI message for disputing a CDR?

### 13.2 Next steps

- [x] Clock comparison and the two counters in EVCLI (against the stack's station program; ChargingStationCLI not yet)
- [x] `MeteringConfirmation` as a flow in the stack, with loopback tests and a live run
- [x] A recorded `MeteringConfirmation` session in the corpus, replayed by the Kotlin and Swift vehicles as well
- [x] The same exchange over TLS (our station and vehicle), with every chain validated to its root
- [x] Our station refuses a confirmation whose contract chain it rejected
- [x] An ISO 15118-2 receipt asked for without a `MeterInfo`: signed over the last one by the C#, Kotlin and Swift vehicles, recorded with and without a signing meter
- [x] Bidirectional sessions negotiated by the C#, Kotlin and Swift vehicles, AC and DC, recorded
- [x] A session in which energy actually flows back, with `BPT_DischargedEnergyReadingWh` signed by the meter, so that the discharge comparison of Section 7 can run (DC and AC, Dynamic mode)
- [x] The vehicle's Transparency view in a bidirectional session: set the vehicle's count against charged minus discharged, not the charged register alone (stack, app and EVCLI)
- [x] Send the discharge limits negative, as `[V2G20-1213]` and EVerest do, and read incoming ones by magnitude, since Josev and eVDriveFlow send them positive
- [x] Discharge against a second stack: EVerest 2026.10.0, Dynamic mode, both directions
- [ ] Discharge in Scheduled mode with a discharging schedule, and against Josev and eVDriveFlow
- [ ] Our DC car: stop discharging at empty, and count the current from its own battery model instead of the station's answer
- [x] On a deviation beyond a limit, stop with an `EVTerminationCode` and the figures, and let our station log what it receives (Section 8.6): C#, Kotlin and Swift, recorded
- [ ] The same against the band of Section 8.3 rather than a fixed limit, once the comparator exists
- [ ] Report a vehicle's reason to the backend, e.g. as OCPP 2.1's `ConnectedEV.ChargingState`
- [x] Show the confirmations on EVCLI's Charging page
- [ ] Write down the transparency VAS and the Chargy HTTP paths as a convention, and implement them (including `clock-comparison`, `confirmations`, and `meter-reading-requests`)
- [ ] Extend `SigningMeter` to OCMF and let `ChargyCore.TS` verify against it
- [ ] Implement the CTR EV extensions (`evMeasurements`, `evConfirmations`, `clockComparisons`, `scheduledReadingRequests`) from [CTR-EV-Extensions.md](CTR-EV-Extensions.md) in `ChargyCore.TS` and `ChargyWebApp`
- [ ] Prototype `ScheduleSignedMeterReading` (Section 6.6) in `WWCP_ISO15118` and `EVCLI` for tariff-change and Smart Charging boundaries
- [ ] Comparator with loss model and uncertainty band, first against the station's fault switches
- [ ] Define the charging report as JSON-LD, sign it with the contract key (-2) or vehicle key (-20), export it in the Chargy CTR format
- [ ] Simulate the fleet estimator on synthetic sessions, to find how many sessions and anchors it needs
- [x] Read the prose part of OCPP 2.1 (and 2.0.1) on the metering receipt: the station keeps it, and `RequestMeteringReceipt` makes it a gate (Section 11.4)
- [ ] Model `RequestMeteringReceipt` in our station's OCPP record, and carry the vehicle's receipt there as a proprietary carrier, with the original EXI bytes and the contract certificate
- [ ] Read EN 50470 and VDE-AR-E 2418-3-100 in full and the OCMF rules on timestamp status; confirm the Official Journal number of the directive's revision
- [ ] Write the four extensions to the standard as a short proposal for the working group
- [ ] Discuss sections 6.1 and 10 with PTB and a verification authority

## 14. Sources

Own material:

- XSD schemas of ISO 15118-2 and ISO 15118-20 as used by the WWCP\_ISO15118 stack
- Requirement identifiers on `MeterInfo`, `MeteringReceipt` and `MeteringConfirmation`, and the measurements against EVerest, from the ISO15118ConformanceTests repository
- Source trees in the interoperability rig: Josev `d645255`, everest-core 2026.10.0 `74845c57`, eVDriveFlow `60249c3`, iso15118-simulator-rs `fc51088`
- The prototype: [WWCP\_ISO15118#55](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/55) and [EV#2](https://github.com/OpenChargingCloud/EV/pull/2), merged and pinned in EVCLI on 27 November 2026; the Charging page's confirmations, [EV#3](https://github.com/OpenChargingCloud/EV/pull/3), merged the same day
- The recorded session, [EVSimulatorApp#46](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/46) and [ISO15118ConformanceTests#167](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/167), and the Kotlin and Swift vehicles, [EVSimulatorApp#47](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/47), merged on 27 November 2026
- The ISO 15118-2 receipt without a record: the Kotlin and Swift vehicles, [EVSimulatorApp#50](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/50); the station's switch at a metered station, [WWCP\_ISO15118#59](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/59); the two recorded sessions, [EVSimulatorApp#52](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/52), [ISO15118ConformanceTests#177](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/177) and [#178](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/178), merged on 28 November 2026
- Bidirectional sessions in the Kotlin and Swift vehicles: [EVSimulatorApp#67](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/67) and the recorder, [ISO15118ConformanceTests#179](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/179), merged on 28 November 2026
- Energy that flows back, with a meter that signs both registers: [WWCP\_ISO15118#60](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/60), [EVSimulatorApp#77](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/77) and [ISO15118ConformanceTests#180](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/180), merged on 28 November 2026
- The vehicle's comparison in a bidirectional session: [WWCP\_ISO15118#61](https://github.com/OpenChargingCloud/WWCP_ISO15118/pull/61), [EVSimulatorApp#79](https://github.com/OpenChargingCloud/EVSimulatorApp/pull/79) and [EV#4](https://github.com/OpenChargingCloud/EV/pull/4), pinned in EVCLI on 28 November 2026; the sign of EVerest's discharge limits, [ISO15118ConformanceTests#181](https://github.com/OpenChargingCloud/ISO15118ConformanceTests/pull/181)

Read on the web on 26 November 2026:

- [OCMF specification, S.A.F.E. e.V.](https://raw.githubusercontent.com/SAFE-eV/OCMF-Open-Charge-Metering-Format/master/OCMF-en.md)
- OCPP JSON schemas [2.0.1](https://raw.githubusercontent.com/mobilityhouse/ocpp/master/ocpp/v201/schemas/MeterValuesRequest.json) and [2.1](https://raw.githubusercontent.com/mobilityhouse/ocpp/master/ocpp/v21/schemas/MeterValuesRequest.json), [OCA application note on signed meter values](https://openchargealliance.org/wp-content/uploads/2025/05/signed_meter_values-v10-1.pdf)
- [OCPI 2.2.1, CDR module](https://raw.githubusercontent.com/ocpi/ocpi/release-2.2.1-bugfixes/mod_cdrs.asciidoc)
- [DCC schema 3.3.0](https://www.ptb.de/dcc/v3.3.0/dcc.xsd) and [D-CoC](https://www.dmet.ptb.de/d-coc), PTB
- [Measuring Instruments Directive 2014/32/EU](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32014L0032), [Council document 6233/2026 on its revision](https://data.consilium.europa.eu/doc/document/ST-6233-2026-INIT/de/pdf), [REA document 6-A](https://oar.ptb.de/files/download/681c517e53218de84f08e6bd)
- [Bender, Eichrecht documentation](https://www.bender.de/docs/charge-controller/Eichrecht/), [Isabellenhütte IVT-S](https://www.isabellenhuette.com/hubfs/Files/Data-sheets/IVT-S.pdf), [INL, charging efficiency of the Chevrolet Volt](https://inldigitallibrary.inl.gov/sites/sti/sti/5436981.pdf)
- [Android VehiclePropertyIds](https://developer.android.com/reference/android/car/VehiclePropertyIds)

Read on 30 November 2026:

- OCPP 2.1 Edition 2, Part 2 (2025-12-03): use case `J03` with `J03.FR.04` (p. 313), the introduction of Chapter M (p. 433), and the variable `ISO15118Ctrlr.RequestMeteringReceipt` (p. 780); Part 6, the test cases
- OCPP 2.1 Edition 1, Part 2 (2025-01-23) and OCPP 2.0.1 Edition 3, Part 2 (2024-05-06): the same three passages, with the same content
- ISO/FDIS 15118-20: `[V2G20-1808]`, `[V2G20-904]` and their notes, Table 101 (`MeterSignature`), `[V2G20-2674]` and `[V2G20-2319]`
