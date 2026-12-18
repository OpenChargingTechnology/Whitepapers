# Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy

**Status:** Concept paper, draft for discussion.

**Version:** 0.2 (2026-12-18)

**Point of contact:** Achim Friedland, GraphDefined GmbH

**Prototype:** the format is built in [ChargyCore.TS](https://github.com/OpenChargingCloud/ChargyCore.TS) 0.25.0: the report, the evidence package with the application's identity, the long-term archive with time rounds, and the signed endorsements of an application, a verification service and an officer. [ChargyCore.NET](https://github.com/OpenChargingCloud/ChargyCore.NET) follows it as a second, independent implementation. The building blocks for the applications exist in ChargyGUI.TS and ChargyWebApp, but no released Chargy application offers the use case yet, and the verification service exists only as a stand-in for development. Section 15 lists what is built and what is proposed.

## 1. Summary

A transparency software such as Chargy checks the signed meter readings of a charging session and shows the result: a green tick, or a reason why not. For a driver that is enough. For a calibration authority it is not. An officer who inspects a charging station or examines a disputed invoice needs something for the file, and a screenshot of a green tick says neither which data were checked, nor with which software, nor when, nor by whom. Nobody can repeat the check from it.

This paper describes the **signed verification report** as a new use case for Chargy. Instead of a tick, the application hands over a package that contains

- the **original files** that were checked, byte for byte,
- the **rules** the check was run with,
- the **result**, down to each meter reading and each decision, and
- the **identity of the checking application**, with versions and cryptographic hashes.

A **verification service** replays the package with an implementation of its own and signs whether it reached the same findings. Right after signing it obtains an **independent time stamp**, for example from the national metrology institute. An officer of the authority can add **their own signature** in the desktop or mobile application, also after the service has answered.

The central property is that the package can be **replayed**. A third party installs the named software from an independent source, runs the same check over the same bytes with the same rules, and compares the two results field by field. The signatures say who states what and when. The replay shows whether the statement is true. Neither replaces the other.

The format is built. ChargyCore.TS 0.25.0 has the report in four versions, the Verification Evidence Package (`.vep`) with the application's identity, the long-term archive (`.vepl`) with independent time stamps and renewal, and the endorsements. What is missing is the last step to the user: the verification service in operation, the officer's key in the desktop and mobile applications, a readable document for the file, and the workflow in released applications. The paper names what remains open, above all the legal questions that only authorities can answer.

## 2. A green tick is not a record

Today a check with a transparency software ends on the screen. What an officer can keep of it is weak evidence in five ways:

1. **The inputs are not bound to the result.** The file that was checked may be gone, renamed or replaced. Nothing ties the tick to particular bytes.
2. **The rules are invisible.** Whether a plausibility limit was active, which public key was accepted for the meter and where that key came from are settings of one installation.
3. **The software is unnamed.** "Chargy" is not a version. A defect fixed in a later release can change a result, and so can a modified copy.
4. **The time is the clock of the device.** A screenshot carries whatever date the laptop believed.
5. **Nobody can repeat it.** A court-appointed expert who doubts the result starts from zero and cannot tell whether a different result comes from different data, different rules or different software.

A printed result with a stamp and a handwritten signature fixes the fourth point for the officer's own statement and none of the others.

The situations in which this matters are routine ones: the inspection of a charging station in use, the examination of a station or a meter on request after a complaint (in Germany the *Befundprüfung*), a billing dispute before a conciliation body or a court, and the audit of an operator's records years after the sessions took place.

## 3. Roles

| Role | Interest |
| --- | --- |
| **Driver** | Wants to know whether the invoice matches the signed meter readings. Is served by the tick, and may pass a package on when filing a complaint. |
| **Operator** (CPO, EMP) | Supplies the transparency data. Wants a finding that can be checked, also when it goes against the operator. |
| **Verifier** | The person who runs the check: an officer in the field, a clerk in the office, a driver. |
| **Calibration officer** | A verifier who acts for an authority and whose statement enters a file. |
| **Verification service** | Receives a package, replays it with an implementation of its own and signs the outcome, a confirmation or a refusal. Operated by a third party, at first GraphDefined as an open source service provider. |
| **Reviewer** | A second officer, a court expert, the operator's own metrology staff. Replays the package and does not need to trust the verifier or the service. |
| **Time authority** | Attests that a package existed at a point in time. Independent of everyone above. |
| **Archive** | Keeps packages for as long as the retention period runs and renews their protection. |
| **Software publisher** | Publishes the builds of Chargy, their hashes and their bills of materials, so that a reviewer can obtain the same software independently. |

The same person can hold several roles. The format keeps the statements apart, so that it stays visible which role said what.

## 4. What a report states, and what it does not

A report records the findings of **one run** of a Chargy core over an **ordered list of files** under **one set of rules**. For each charging session it keeps separate verdicts, among them:

| Dimension | Question |
| --- | --- |
| Signature | Do the signatures of the meter readings verify mathematically, for all readings, for some, for none? |
| Public key and key trust | Is the key well-formed and unambiguous, and is it authorized for this meter under a rule the verifier chose? |
| Completeness | Does the series have a signed start and a signed end? |
| Time order | Do the time stamps of the readings strictly increase? |
| Energy plausibility | Does the energy pass the local limit, if one is set? |
| Vehicle evidence | If the vehicle supplied its own signed measurements: do they verify, and do both sides agree within their stated uncertainty? |

A negative finding is a finding. A report on a session with a broken signature is as much a record as one on a valid session, and it is signed and time-stamped in the same way.

What the report does **not** state must be as clear as what it states:

- **A valid signature is not an authorized key.** That a reading verifies under a public key says nothing about whether this key belongs to this meter. Key authorization is its own dimension and defaults to "not evaluated". Where the key came from, a type-examination record, an operator's register, a signed publication, is part of the rules and of the result.
- **A verified session is not a correct invoice.** The report covers meter readings. Tariffs, time-of-use prices, fees and taxes are outside it unless separate signed price evidence is part of the input.
- **The time stamps of the readings are claims of the meter.** The report checks their order. It does not check the meter's clock.
- **The report's own creation time is a claim of the device.** Without an independent time stamp it proves nothing (Section 7).
- **A signature on a report is a statement by its signer.** It authenticates who made the claim. It does not make the claim true. A signed report from an unknown signer is worth as much as an unsigned one.
- **The named software is a claim too.** It tells the reviewer which software to obtain. It does not prove that this software ran (Section 6).
- **An empty result is not a positive result.** A file that was rejected or contained no session yields a report without sessions and no evidence in favor of anything.

## 5. The evidence package

*This section describes what is built* ([Verification Evidence Package](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/VerificationEvidencePackage.md)).

### 5.1 Contents

The Verification Evidence Package is a ZIP file with the suggested extension `.vep`. Any ZIP reader opens it.

| Path | Contents |
| --- | --- |
| `inputs/0001.bin` onwards | The original files, unchanged, in the order of the check |
| `policies/verification.json` | The rules: validation limits, vehicle keys, meter-key trust settings |
| `reports/verification.mcbor` | The report, authoritative encoding |
| `reports/verification.json` | The same report as canonical JSON |
| `reports/decisions.json` | The decision log |
| `reports/verification.cose` | The signed report, optional |
| `software/application.json` | The identity of the checking application, optional (Section 6) |
| `software/build.json` | Build manifest of the producer, optional |
| `software/sbom.cdx.json`, `software/sbom.spdx.json` | Software bills of materials, optional |
| `manifest.mcbor`, `manifest.json`, `manifest.cose` | Inventory of all of the above with length and SHA-384, and its signature, which is optional |

The archive is written in one fixed way: sorted paths, no compression, fixed dates, no optional ZIP features. The same contents therefore always give the same bytes, and one hash identifies the package. Repacking it with an ordinary tool changes the bytes and is detected.

A package may be **unsigned**. The web application produces such packages (Section 8.1): there the verification service and the time stamp carry the statement, not a signature of the producer.

### 5.2 The report

The report lists every input file with its name, length and SHA-256, including files that were rejected. It records the digest of the rules, the status of the import and, per session, the dimensions of Section 4, the error codes and each reading with its energy in joules. For OCMF readings it adds the digest of the signed document and of the public key, so that a single reading can be pointed to. It names the implementation that produced it, `@open-charging-cloud/chargy-core` or `ChargyCore.NET`, with its version.

There are two encodings of the same data. Canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) is for reading and for other tools. [Metrological CBOR](../MetrologicalCBOR/README.md) is authoritative and tags energies as quantities with their unit. The signature is a COSE_Sign1 ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)) over the CBOR bytes, with the algorithm, a content type and the thumbprint of the signer's key ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)) in the protected header.

The library signs only a result it has just computed itself. A report that was read from a file, copied or passed in from elsewhere cannot be signed through this interface. To sign, the files have to be checked again. This keeps an application from signing claims it merely imported.

### 5.3 The decision log

The decision log is an index over the report. Each entry names a rule by a stable identifier and version, the module of the source code that implements it, the result, the reason and pointers to the places in the report it refers to. Signature validity, key use, key trust, completeness, time order, energy limits and vehicle comparison appear as separate decisions.

For a reader of the file this is the bridge from "invalid" to "because of this rule, applied to this reading, with these two operands". The log is derived from the report in a deterministic way. A reviewer regenerates it and compares it byte for byte.

### 5.4 Replay

A reviewer does three things with a package:

1. **Authenticate.** Check the signatures of the manifest and of the report against public keys the reviewer selected beforehand. Keys found inside the package authorize nothing. An unsigned package is accepted only when the reviewer allows it explicitly.
2. **Replay.** Run a separately installed verifier over the original inputs. The rules are either the reviewer's own or the archived ones. The archived rules are used only if the reviewer holds their hash from an independent source, never taken from the package under review.
3. **Compare.** The result keeps three answers apart:
   - `reportMatches`: the canonical reports are identical byte for byte;
   - `findingsMatch`: they are identical apart from the name and version of the implementation, which is the answer that matters between two implementations or two releases;
   - `policyMatches`: the rules are the same.

   If the reports differ, the result lists the differing fields as JSON Pointers. A different software version, different rules and different findings can be told apart.

A package can reproduce even though the session in it is invalid. "Reproduced" means that the reviewer arrived at the same findings, whatever they are.

## 6. Software identity

A reviewer who is to repeat a check needs to know exactly which software produced the original. The check is not run by the core library alone. It is run by an **application**: the web application in a browser, the desktop application, the mobile application. The application decides which files are passed in, which rules apply and what is displayed.

### 6.1 The application identity

*Built* ([application identity in manifest v2](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/VerificationEvidencePackage.md#application-identity-in-manifest-v2), [tests](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/tests/ApplicationIdentity.tests.ts)). The package carries the application's own description in `software/application.json`, listed in the manifest like every other artifact:

```json
{
    "@context":    "https://open.charging.cloud/contexts/ChargyApplicationIdentity/v1",
    "application": { "name": "ChargyWebApp", "version": "1.6.0", "commit": "c48b514…" },
    "components":  [
        { "name": "@open-charging-cloud/chargy-core", "version": "0.25.0" },
        { "name": "@open-charging-cloud/chargy-gui",  "version": "0.8.1"  }
    ],
    "artifacts":   [
        { "path": "assets/index.js", "bytes": 1234567, "sha256": "…", "sha512": "…" }
    ],
    "runtime":     { "kind": "browser", "description": null },
    "origin":      "https://…"
}
```

The artifact hashes are those of the files as delivered: the script bundle of the web application, the application archive of the desktop application, the installed package on a phone. The library always lists itself as a component, with the version that produced the report; an identity that claims another version of the library is rejected. One **build digest** over the sorted list of artifacts names the whole build in one value, so that an identity, a release and a release manifest can be compared at a glance.

A package without an identity stays byte-identical to the earlier format.

### 6.2 What a self-reported identity is worth

An application that reports its own hashes makes a claim. A modified application can report the hashes of the original. The identity therefore shows **what was served and what is claimed, not what actually ran**. In a browser the running code can differ from the served files even on an honest server: an extension or an injected script changes the page without changing the files. The paper does not present the identity as proof that unmodified software ran.

Its value lies elsewhere:

- It tells the reviewer **which build to obtain** for the replay. If the reviewer's independently obtained build yields the same findings from the same inputs, it no longer matters what ran originally. The finding stands on the replay.
- The verification service compensates for the browser in exactly this way: it does not trust the page that produced the package, it replays the package itself (Section 8.2).
- If the replay differs, the identity narrows down why: a different version, a build the publisher never released, or a real difference in the findings.
- It makes later defects traceable. When a release turns out to have judged a certain format wrongly, every package produced with it can be found and replayed.

A verification service can also compare the claimed identity with the releases the publisher has published. Its signed statement then names the release it found, or says that it found none, together with the address and the digest of the reference it compared with (Section 8.2). This shows that the claim matches a release. It still does not show that the release ran.

### 6.3 What is still missing

- **Published releases.** The publisher has to publish, with each release, a signed list of the hashes of all served files, so that a service and a reviewer can look a build up. *Proposed.*
- **A reproducible build of the applications**, as the core library has, so that anyone can rebuild a release and obtain the same hashes. *Proposed.*
- **Stronger statements about the running software** need support from the platform: a code-signed installer and an operating system that verifies it, a managed device of the authority, or remote attestation. These are named as options in Section 16.

## 7. Three times

A reader of a package has to keep three times apart.

| Time | Who says so | What it is worth |
| --- | --- | --- |
| **Measurement time** | The meter, inside the signed reading | A claim of the meter's clock. The report checks the order of the readings, not the clock. |
| **Creation time** of the report | The device that ran the check | A claim of that device. Optional, and empty by default. |
| **Proven existence** | An independent time authority | An upper bound: these exact bytes existed no later than this time. |

Only the third is evidence, and only as an upper bound. It shows that the package was not created or changed after that point. It does not show when the check actually ran, and it says nothing about the meter's clock.

### 7.1 How the time stamp is obtained

*Decided:* the **verification service** obtains the time stamp, right after it signs. The time stamp therefore covers the service's statement, and the application needs no connection to a time authority of its own. The intended time authority is the **national metrology institute (PTB)** via [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161). Whether and how the PTB offers such a service is still to be asked (Section 16).

The time service is not hard-wired. Other RFC 3161 time-stamping authorities, including qualified trust service providers under eIDAS, and time authorities that sign with their own COSE key, clock and stated uncertainty, can be used as well, and several of them together.

*Built* ([parallel time evidence](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/LongTermVerification.md#parallel-time-evidence-in-v3), [which form a time stamp takes](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/LongTermVerification.md#which-form-a-time-stamp-takes)): the service computes a hash over the complete archive and sends **only this hash** to the time authorities. Each signs the hash together with its own time. The tokens are stored as one **time round** next to the unchanged package. No measurement data reach a time authority.

- An RFC 3161 token enters the archive only inside a time round, checked offline against a certificate and a policy that the reviewer pinned beforehand.
- A rule of the reviewer, the **time quorum**, demands for example two independent holders whose time intervals overlap. Two keys of the same holder count once.
- A single serial COSE time stamp, which the format also knows, yields **no quorum**: the assessment then reports the time as unproven. For the evidence described here the service therefore always appends a time round.
- A fresh round whose stated uncertainty has not yet passed reads as **not yet settled**, not as broken. Evaluated again a moment later, it settles.

The time authority must be independent of the party that signed. The verifier refuses a time authority whose key also signed an endorsement in the archive, as COSE key or as RFC 3161 certificate. This check compares **keys, not organizations**: a time stamp by GraphDefined over an endorsement by GraphDefined is technically allowed, but it is not an independent statement. An independent statement needs the PTB or another third party.

### 7.2 Offline first

Chargy checks offline, and it should stay that way. An inspection in an underground car park has no network. The package is produced on site without independent time. The time stamp is added when the package goes to the verification service, which needs a connection anyway, and then covers the service's statement too. An officer's signature added later is covered by the next time round (Section 9). The proven existence time is the time of the first round, and the file says so.

The related paper [Time-Stamp Protocol over OCPP](../SecureTimeSync/TSP-over-OCPP.md) describes the same mechanism one step earlier in the chain, for the readings of the charging station itself. A reading time-stamped at the source and a verification report time-stamped by the service complement each other.

## 8. Signatures, and what each one means

A complete package can carry several kinds of signature. Each belongs to a different party and makes a different statement.

| Signature | Signer | Statement |
| --- | --- | --- |
| On the meter readings | The meter | "I measured this." Part of the input, checked by the report. |
| On manifest and report | An application instance with a key of its own (desktop, mobile) | "This run over these bytes under these rules gave this result." |
| Endorsement, role `service` | The verification service | "I replayed this package with my own implementation and rules, and reached the same findings", or a signed refusal. |
| Endorsement, role `officer` | A person | "I replayed this package and reached the same findings", or "I did not replay it" (Section 8.3). |
| Endorsement, role `application` | An application instance (desktop, mobile) | The same as the service's statement, by an installation. |
| Time round | Time authorities | "This hash existed at this time." |

No signature makes a package more valid. A package with five signatures whose replay fails is a failed package.

*Built* ([endorsements](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/EvidenceEndorsements.md), [tests](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/tests/EvidenceEndorsements.tests.ts)): an endorsement is a small signed document of its own, a COSE_Sign1 over deterministic Metrological CBOR, that refers to the original package by digest and leaves it untouched. Endorsements are appended to the archive; each later time round covers them.

| Field | Meaning |
| --- | --- |
| `packageDigest` | Digest of the unchanged original package, written with its algorithm, e.g. `SHA-512:…` |
| `role` | `application`, `service` or `officer` |
| `statement` | `replayed`: the signer replayed the package. `acknowledged`: the signer did not replay it, and says so. A service may only sign `replayed`. |
| `replay` | For `replayed`: whether report, findings and rules matched, the digests of the original and of the replayed report, the archived rules, whether the manifest was signed, and the implementation and application that replayed |
| `applicationCheck` | Optional: whether the claimed application identity matched a published release, which one, and the address and digest of the reference compared with |
| `authority`, `reference` | Optional: e.g. the authority and a file number |
| `claimedAt` | Optional: the signer's own clock, a claim and no evidence of time |

Each endorsement is checked separately against a public key the reviewer selected for that role. An unknown signer, a key used in the wrong role and a damaged signature are reported apart.

### 8.1 The application's signature

*Decided:* the **web application does not sign.** A page in a browser has no key that identifies its publisher, and anything a script can use, a modified script can use too. The alternative of version 0.1, a non-exportable installation key in the browser, would only prove "the same browser profile as before". It is dropped for the web application. The web application produces an unsigned package and sends it to the verification service (Section 8.2).

A desktop or mobile application can hold a private key in the key store of the operating system or on a hardware token. Such a key identifies an installation, and the authority can register its public key: "device 17 of the calibration office". It can sign the manifest and the report, and endorse a package in the role `application`. *Format built; key handling in the applications proposed.*

### 8.2 The verification service

*Decided; format built; the service itself proposed* ([service flow](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/EvidenceEndorsements.md#service-flow)).

The service receives the package, replays it with an implementation of its own and its own rules, and signs an endorsement in the role `service`:

- If the findings and the rules match, the endorsement is a **confirmation**.
- If they differ, it is a **signed refusal**. It records that the findings differ and binds the digest of the service's own replayed report. The service stores that report in the archive beside its endorsement, so the archive explains the refusal on its own. A refusal without its report is not accepted at all.
- The **list of differences** that a reader sees is not signed. It is a convenience: a reader recomputes it from the two reports, and both are bound by signed digests.
- In both cases the service obtains a time round right after signing (Section 7.1) and returns the archive.

The intended implementation of the service is **ChargyCore.NET**, a second implementation of the same format in another language. Its port is cross-checked against ChargyCore.TS on the same archives: both read the endorsements, the time rounds and the original package alike, and both reach the same answers. A confirmation by the service then says that an independent implementation agreed, not only that the same code ran twice. Until the service runs ChargyCore.NET, ChargyCore.TS can stand in; the endorsement names the implementation in either case.

What a service endorsement does **not** say:

- It is the statement of a **third party**, the operator of the service, and not of the authority. Its value rests on the independent implementation and on the operator's key management. The reviewer obtains the service's public key through a separate channel, never from the package.
- It says nothing about whether the **manifest was signed**. A package from the web application is unsigned, and the endorsement records exactly that.
- It does not say that the **application was unmodified**. It says that the findings in the package are the ones an independent replay reaches. A modified application that produced correct findings is confirmed; one that produced wrong findings is refused.
- A confirmation of findings is not a statement about the charging session beyond them (Section 4).

### 8.3 The endorsement of a person

*Decided; format built; key handling in the applications proposed.*

An officer who has examined a package signs an endorsement in the role `officer`. Two rules keep it honest:

1. **The statement names what was done.** The application offers `replayed` only after a successful local replay in the same session. Without one, the officer can sign `acknowledged`, which says explicitly that no replay took place.
2. **The signer sees what is signed.** Before the signature the application shows exactly the content that will be signed: the package digest, the findings and the statement in plain words.

The officer can sign before or after the verification service has answered; an endorsement after a time round is covered by the next round (Section 9).

*Decided:* on the desktop the officer's key sits on a smart card or token, used through PKCS#11. On a phone it sits in the key store or the Secure Enclave, released by fingerprint or face. A qualified electronic signature on the readable record (Section 11) is not built in advance; whether it is needed is a question to the authorities (Section 12).

## 9. Reproduction years later

A dispute over a charging session can reach a court years after the session. Retention periods for records of authorities are longer still. Over such periods three things age: signature algorithms weaken, keys expire or are revoked, and the software that produced the package is no longer the current one.

*This section describes what is built* ([offline long-term verification](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/LongTermVerification.md)).

The long-term archive (`.vepl`) keeps the unchanged package and adds time rounds. Each new round covers the package and everything before it, earlier rounds and endorsements alike, with a current hash function and current keys, before the old ones lose their strength. This is the principle of evidence records ([RFC 4998](https://www.rfc-editor.org/rfc/rfc4998)) in a profile of its own. A renewal can move to post-quantum signatures; the example in the repository renews ECDSA tokens with ML-DSA-65 and replays the archive under a simulated date in 2045.

Endorsements and rounds share one sequence. An officer or a second service can therefore sign a package that a service has already answered, and the next round covers that signature. Whoever receives an archive back can check that it kept everything that was sent and only added entries ([after a time round](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/EvidenceEndorsements.md#after-a-time-round)).

The assessment of an archive is a separate, optionally signed document. It leaves the original report and its decision log as they were. It evaluates, under a history of algorithms, keys and revocations that the reviewer supplies:

- whether the chain of time stamps is unbroken, and from when the package provably existed,
- whether the package signer's key was valid at that time and is valid now, or, for an unsigned package from the web application, that there is no such signer and the time evidence carries the archive alone,
- for each reading, whether the meter's key and algorithm were acceptable both at the claimed measurement time and at the first proof, and
- whether a reading claims a time after the proof, which is a contradiction.

A gap in the chain cannot be closed afterwards. A later time stamp does not repair an earlier period without protection, and the assessment says "unproven" for it.

For the replay itself the old software is needed. This is why the application identity (Section 6), the publisher's signed list of releases and the software audit packages belong to the use case: an archive of packages is only as reproducible as the archive of the software that goes with it. An authority that keeps packages should keep the named builds as well. A second implementation helps here too: a package from 2026 can be replayed years later by ChargyCore.NET as well as by ChargyCore.TS, and both must reach the same findings.

## 10. The workflow at a calibration authority

*The format and the steps marked "built" exist as functions of the library. No released application offers the workflow yet, and the verification service is not in operation.*

### 10.1 In the web application

1. The officer obtains the transparency data of a session: from the operator's portal, from an invoice, or by reading the station.
2. The officer opens the files in Chargy. The application checks them and shows the result as today.
3. The officer chooses **Create verification report**. The application copies the original bytes, runs a fresh check and writes the package with the rules, the report, the decision log and its identity. It signs nothing. *(Built in the library.)*
4. The application shows the report: inputs with hashes, the findings per session and reading, the software, and a fixed list of what the report does not state.
5. To obtain the service's signature, the officer sends the package. Before sending, the application says what is sent, to whom, for what purpose, and that the service keeps it (Section 13). The officer confirms the request itself, for example with "Send for verification and signature".
6. The service replays the package, signs a confirmation or a refusal, obtains a time round and returns the archive. *(Format built; service proposed.)*
7. The application checks that the answer kept everything that was sent, checks the service's signature against the service key it knows and the time round against the time authorities it trusts, and shows both. *(Built in the library.)*
8. The officer saves the archive and, if wanted, the readable record (Section 11).

**Without sending.** An authority that does not want to send the package still gets a complete, replayable report: step 5 to 7 are skipped. The package then carries no service signature and no independent time stamp, and the application says so plainly. Anyone can still replay it.

### 10.2 In the office

9. The desktop or mobile application opens the archive, authenticates it against the keys registered at the authority and **replays** it. *(Built in the library.)*
10. If the replay reaches the same findings, the officer signs an endorsement with the statement `replayed`, otherwise at most `acknowledged`. *(Format built; key handling proposed.)*
11. The officer's endorsement is appended after the service's round, and a new time round covers it. *(Built in the library.)*
12. The archive, the readable record and the reference to the software build go into the file.

### 10.3 Later

13. The archive renews its time rounds before algorithms or keys run out. *(Built.)*
14. A reviewer, years later, obtains the named build independently, replays the archive under the then current history of algorithms and keys, and receives an assessment of what is still supported. *(Built.)*

### 10.4 The three applications

| | Web | Desktop | Mobile |
| --- | --- | --- | --- |
| Create a package | yes, unsigned | yes | yes |
| Application signature | none; the verification service signs | key store or token | key store |
| Verification service | send with notice and confirmation | optional | optional |
| Time stamp | through the verification service | through the verification service | through the verification service |
| Open and replay a package | yes | yes | yes |
| Officer's endorsement | no | smart card or token (PKCS#11) | key store or Secure Enclave with biometric release |
| Readable record | yes | yes | yes |

The web application needs no installation and is the natural tool for creating, sending and replaying. The endorsement of a person belongs where a key under the person's sole control can be used.

## 11. The human-readable record

A file at an authority, and a court, need something a person can read and print. A ZIP file of CBOR is not that.

*Decided; not built:* the application renders the report as a **PDF/A-3 document with the package embedded**. PDF/A is the archival profile of PDF, and its third part (ISO 19005-3) allows arbitrary files as attachments. The readable record and the machine-readable evidence are then **one file**. The pages state what was checked, with which software, under which rules, the findings per session and per reading in plain words, the times with their meaning, the signatures with their statements, and the limits of Section 4. They show the digest of the embedded package, so that a printout still points to the exact evidence.

A document signature in the PAdES profile, including a qualified electronic signature of the officer, and a document time stamp fit this container. They are not built in advance; whether an authority needs them is asked in Section 12.

The rule is: **the document is a view, the package is the evidence.** Whoever doubts the document extracts the package and replays it. The document must not state anything that is not in the report, and a test should regenerate it from the package and compare.

## 12. Legal context: questions, not findings

The authors are engineers. This section lists the points on which the format was designed to meet legal requirements, and marks them as questions to the authorities and to the PTB.

- **Calibration law.** In Germany the Measurement and Calibration Act (MessEG) and its ordinance (MessEV) require that measurement results used for billing can be checked by the party concerned, which for charging stations is done with signed readings and a transparency software. *Question:* can the output of such a software, in the form described here, serve as the documented result of an official examination, and what would an authority require of the software, its release process, the verification service and their operation for that?
- **Electronic signatures and time stamps.** Under the eIDAS Regulation (EU) No 910/2014 a qualified electronic signature has the legal effect of a handwritten one (Article 25), and a qualified electronic time stamp enjoys the presumption of the accuracy of its time and of the integrity of the data it is bound to (Article 41). Other signatures and time stamps are admissible as evidence and weighed by the court. *Questions:* which level do authorities need for the officer's signature: qualified, advanced with a key issued by the office, or is a registered key sufficient for internal files? Is a qualified signature on the readable record needed in addition to the endorsement? Is a time stamp of the PTB sufficient, or must it be a qualified one?
- **Preservation.** Technical guidelines for the long-term preservation of signed documents exist, in Germany BSI TR-03125 (TR-ESOR), based on evidence records. The long-term archive of Section 9 follows the same principle in its own profile and accepts RFC 3161 tokens. *Question:* is an own profile acceptable, or should the archive be exportable into an existing preservation system?
- **Retention.** *Question:* how long must such records be kept, and does the period cover the software builds needed for the replay?
- **The record in an electronic file.** *Questions:* which house style, case reference and language do authorities expect on the readable record, and are there size limits for electronic filing?
- **Cross-border use.** The format is not specific to one country. *Question:* which authorities outside Germany have comparable procedures, and what would they need?

## 13. Privacy

A package contains the original transparency data. These can include the identifier of a charging card or contract, the location and identifier of the station, the exact times of a charging session and, in some formats, further customer data. The report repeats identifiers, times and energy values, and file names can carry more.

- A package is personal data and is to be handled as such. It is not encrypted. Protection in transit and at rest is the task of the systems that carry and store it.
- A request to a time authority contains a hash and nothing else.
- The rules can reveal which keys an authority trusts and how it is configured. An authority may not want to hand this to an outside party together with the findings.
- The format has no redaction. A package with removed inputs can no longer be replayed. Where less must be disclosed, the report alone can be passed on as a signed claim, with the package kept at the authority for inspection.

**The upload to the verification service.** *Partly decided.* Sending the package is not an optional extra. It is the purpose of the request: the service can only replay and sign what it receives, so the whole package with the original records leaves the authority's computer.

- **No signature without upload.** An authority that does not send the package gets a report without a service signature, clearly labelled (Section 10.1).
- **A notice, not a consent dialog.** Before the upload the application states what is sent, to whom, for what purpose, and that the service keeps the package. The user then confirms the request itself.
- **Storage.** For now the service keeps packages without automatic deletion.
- **Logs.** The service's operational logs contain no charging data.
- **Signing journal.** Separately, the service keeps a journal of what it confirmed or refused, and when. It holds hashes and the issued signatures, no charging data, and stays valid if packages are deleted later.

*Open:* the legal basis of the upload, which is probably not consent but the authority's own task with the service working for it; whether a data processing agreement is needed or the operator is a controller of its own; the retention period and the deletion of packages; a separate, longer retention period for the signing journal; and the location of the servers.

## 14. Threats and limits

| Threat | Countered by | Remaining risk |
| --- | --- | --- |
| Inputs are exchanged after the check | Hashes in report and manifest, signatures, time rounds | Before the first time round only a signature protects, and a package from the web application has none |
| The result is edited | Canonical encodings, signatures, replay | None if the reviewer replays |
| A modified application produces a false report | Replay by the verification service with an independent implementation, and by the reviewer | A reviewer who only checks signatures is deceived |
| A modified application claims to be the original | Comparison with published releases by the service (Section 6.2) | The identity shows what was served and claimed, not what ran. Only the replay helps. |
| The browser runs other code than was served | Replay by the verification service | The package's findings are checked, not the page |
| The report is backdated | Independent time round | The device's own creation time proves nothing |
| The service's answer drops or replaces an entry | The application checks that the answer extends what was sent | None if the application checks |
| The service refuses without reason | A refusal is accepted only with the service's replayed report | The list of differences is not signed; a reader recomputes it |
| An officer endorses without having checked | The statement names what was done; `replayed` requires a replay in the application | A modified application can lift the restriction. The key holder remains responsible. |
| A signing key is stolen | Registration and revocation of keys; time rounds bound the period | Packages signed before the revocation takes effect. Rollover and revocation of the service key are still to be specified (Section 16). |
| A time authority is not independent | A key that signed an endorsement is refused as time authority | The check compares keys, not organizations. A time stamp by the service's own operator is technically allowed but not independent. |
| The reviewer takes trust from the package | Keys, rule hashes and time-authority certificates must come from outside | Operating errors |
| Algorithms weaken over the years | Renewal of time rounds, assessment under an algorithm history | Gaps that were not renewed in time stay unproven |
| A meter key is valid but not authorized | Separate key-trust dimension | The source of the key assignment itself must be trustworthy |

Beyond these, four limits are structural. The package proves what a software concluded from files, not what happened at the charging station. It covers what is in the files, and data that were never signed by a meter are outside it. Every statement about a time before the first independent time stamp rests on claims. And a confirmation by the verification service is the statement of its operator: it is as good as the independence of its implementation and the care for its key.

## 15. Status

**Built** in ChargyCore.TS 0.25.0, with tests and published schemas:

- Verification reports in four versions (base, meter-key bindings, embedded key proofs, energy balances with measurement uncertainty), as canonical JSON, Metrological CBOR and signed with COSE
- The Verification Evidence Package with original inputs, rules, report, decision log, optional build manifest and bills of materials, optional signed manifest, decoding and replay, with separate answers for report, findings and rules
- The application identity in the package, with a build digest ([tests](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/tests/ApplicationIdentity.tests.ts))
- Endorsements in the roles application, service and officer, signed refusals with the service's report, the comparison with a published release, a preview of exactly what is signed, endorsements after a time round, and the check that an answer kept what was sent ([tests](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/tests/EvidenceEndorsements.tests.ts))
- The long-term archive with serial time stamps and time rounds, RFC 3161 tokens in an offline profile, quorum rules, renewal including post-quantum signatures, assessment of unsigned packages, and a signed assessment ([tests](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/tests/TimeQuorum.tests.ts))
- Example files of the whole flow, from the export of the web application to a service's confirmation and refusal, with the expected outcome of each ([fixtures](https://github.com/OpenChargingCloud/ChargyCore.TS/tree/v0.25.0/tests/fixtures/VerificationReportFlow))
- Signed, reproducible software audit packages for the core library

**Built, not released:**

- ChargyCore.NET follows the format up to ChargyCore.TS 0.25.0 and is cross-checked against it on shared files.
- ChargyGUI.TS has the building blocks for the applications: creating, opening, replaying and exporting packages, the notice before sending, the check and view of the service's answer, and the preview of an officer's endorsement.
- ChargyWebApp creates a verification report of what it checked, with its own identity, and talks to a stand-in of the verification service for development.

**Not built**, proposed in this paper:

- The verification service in operation, with its signing key in a hardware security module, its signing journal and its comparison with published releases
- The publisher's signed release lists and a reproducible build of the applications (Section 6.3)
- The officer's key in the desktop and mobile applications (Section 8.3)
- The readable record (Section 11)
- The workflow in released applications

## 16. Open questions

**Decided since version 0.1:**

- *Key of the web application:* the web application does not sign; a verification service replays and signs (Section 8.1, 8.2).
- *Endorsement or document signature:* the endorsement is built. Whether a qualified signature on the readable record is needed as well is asked (Section 12).
- *Which time authorities:* RFC 3161, intended from the PTB, obtained by the verification service right after it signs; other time-stamping authorities and COSE time authorities remain usable, also in a quorum (Section 7.1).
- *Readable record:* PDF/A-3 with the package embedded (Section 11).
- *Officer's key:* smart card or token on the desktop, key store or Secure Enclave on a phone (Section 8.3).

**Open:**

1. **Time stamps of the PTB.** Does the PTB offer an RFC 3161 service for this, and who takes care of long-term renewal?
2. **The interface of the verification service.** Request, response and errors; whether it accepts archives with earlier signatures; which rules and which manifest signers it trusts; whether it may answer before the time stamp has arrived.
3. **Rollover and revocation of the service key.** How a new key reaches applications already deployed, what an application does with an endorsement from a retired key, and how a revocation is published.
4. **Data protection at the service.** The open points of Section 13.
5. **Stronger software identity.** Should desktop and mobile applications use platform attestation where it exists, and is a managed device of the authority the more practical answer?
6. **Registration of keys.** Who keeps the list of device and officer keys of an authority, and how does a reviewer outside the authority obtain it?
7. **Publisher's release list.** In which form are the hashes of all released builds published so that a reviewer finds them in twenty years?
8. **One format for all transparency software.** The report describes findings in terms that are not specific to Chargy, and two implementations already share it. Would other transparency software produce the same package, so that a reviewer can replay one vendor's package with another vendor's software?
9. **Operators as producers.** Should an operator be able to attach a package to each invoice, so that the driver receives the evidence with the bill?
10. **The questions of Section 12.**

## 17. Relation to other white papers

- [Metrological CBOR](../MetrologicalCBOR/README.md): the encoding of quantities used in the report, the signed manifests and the endorsements.
- [Time-Stamp Protocol over OCPP](../SecureTimeSync/TSP-over-OCPP.md): time stamps for the charging station's own records, the step before the one described here.
- [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md): why time used as evidence needs an accountable source.
- [Chargy in the Vehicle](../ChargyInTheVehicle/README.md): the vehicle as a second, independent witness of a session. Its signed measurements are an input that the report evaluates.

## 18. Sources

- ChargyCore.TS 0.25.0: [Verification reports](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/VerificationReport.md), [Verification Evidence Package](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/VerificationEvidencePackage.md), [Endorsements](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/EvidenceEndorsements.md), [Offline long-term verification](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/LongTermVerification.md), [Reviewing a software release](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/v0.25.0/documentation/SoftwareAudit.md)
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) Time-Stamp Protocol, [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998) Evidence Record Syntax, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON Canonicalization Scheme, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) COSE, [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679) COSE Key Thumbprint
- Regulation (EU) No 910/2014 (eIDAS), Articles 25 and 41
- ISO 19005-3 (PDF/A-3), ETSI EN 319 142 (PAdES)
- BSI TR-03125 (TR-ESOR)
- Mess- und Eichgesetz (MessEG), Mess- und Eichverordnung (MessEV)

Statements about laws and standards are paraphrased from memory of their content and have not been checked against the current texts for this draft. They are to be verified before version 1.0.
