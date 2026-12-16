# Signed Verification Reports: Reproducible Evidence for Market Surveillance with Chargy

**Status:** Concept paper, draft for discussion.

**Version:** 0.1 (2026-12-16)

**Point of contact:** Achim Friedland, GraphDefined GmbH

**Prototype:** the report, the evidence package and the long-term archive are built in [ChargyCore.TS](https://github.com/OpenChargingCloud/ChargyCore.TS) 0.23.0, and a review model in [ChargyGUI.TS](https://github.com/OpenChargingCloud/ChargyGUI.TS) 0.8.1. None of the Chargy applications offers them yet. Section 15 lists what is built and what is proposed.

## 1. Summary

A transparency software such as Chargy checks the signed meter readings of a charging session and shows the result: a green tick, or a reason why not. For a driver that is enough. For a calibration authority it is not. An officer who inspects a charging station or examines a disputed invoice needs something for the file, and a screenshot of a green tick says neither which data were checked, nor with which software, nor when, nor by whom. Nobody can repeat the check from it.

This paper describes the **signed verification report** as a new use case for Chargy. Instead of a tick, the application hands over a package that contains

- the **original files** that were checked, byte for byte,
- the **rules** the check was run with,
- the **result**, down to each meter reading and each decision,
- the **identity of the checking software**, with versions and cryptographic hashes,
- an **independently signed time stamp**, and
- a **signature of the application** that produced it.

A member of staff of the authority can add **their own signature**, in the desktop or mobile application.

The central property is that the package can be **replayed**. A third party installs the named software version from an independent source, runs the same check over the same bytes with the same rules, and compares the two results field by field. The signatures say who states what and when. The replay shows whether the statement is true. Neither replaces the other.

Most of the format exists. ChargyCore.TS has the report in four versions, the Verification Evidence Package (`.vep`) and a long-term archive with independent time stamps and signature renewal (`.vepl`). What is missing is the last step to the user: the application's own identity in the package, a signature by a person, a readable document for the file, and the workflow in the applications. The paper proposes these four parts and names what remains open, above all the legal questions that only authorities can answer.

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
| **Reviewer** | A second officer, a court expert, the operator's own metrology staff. Replays the package and does not need to trust the verifier. |
| **Time authority** | Attests that a package existed at a point in time. Independent of everyone above. |
| **Archive** | Keeps packages for as long as the retention period runs and renews their protection. |
| **Software publisher** | Publishes the builds of Chargy, their hashes and their bills of materials, so that a reviewer can obtain the same software independently. |

The same person can hold several roles. The format keeps the statements apart, so that it stays visible which role said what.

## 4. What a report states, and what it does not

A report records the findings of **one run** of the Chargy core over an **ordered list of files** under **one set of rules**. For each charging session it keeps separate verdicts, among them:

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
- **The named software version is a claim too.** It tells the reviewer which software to obtain. It does not prove that this software ran (Section 6).
- **An empty result is not a positive result.** A file that was rejected or contained no session yields a report without sessions and no evidence in favor of anything.

## 5. The evidence package

*This section describes what is built.*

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
| `software/build.json` | Build manifest of the producer, optional |
| `software/sbom.cdx.json`, `software/sbom.spdx.json` | Software bills of materials, optional |
| `manifest.mcbor`, `manifest.json`, `manifest.cose` | Inventory of all of the above with length and SHA-384, and its signature |

The archive is written in one fixed way: sorted paths, no compression, fixed dates, no optional ZIP features. The same contents therefore always give the same bytes, and one hash identifies the package. Repacking it with an ordinary tool changes the bytes and is detected.

### 5.2 The report

The report lists every input file with its name, length and SHA-256, including files that were rejected. It records the digest of the rules, the status of the import and, per session, the dimensions of Section 4, the error codes and each reading with its energy in joules. For OCMF readings it adds the digest of the signed document and of the public key, so that a single reading can be pointed to.

There are two encodings of the same data. Canonical JSON ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) is for reading and for other tools. [Metrological CBOR](../MetrologicalCBOR/README.md) is authoritative and tags energies as quantities with their unit. The signature is a COSE_Sign1 ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)) over the CBOR bytes, with the algorithm, a content type and the thumbprint of the signer's key ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)) in the protected header.

The library signs only a result it has just computed itself. A report that was read from a file, copied or passed in from elsewhere cannot be signed through this interface. To sign, the files have to be checked again. This keeps an application from signing claims it merely imported.

### 5.3 The decision log

The decision log is an index over the report. Each entry names a rule by a stable identifier and version, the module of the source code that implements it, the result, the reason and pointers to the places in the report it refers to. Signature validity, key use, key trust, completeness, time order, energy limits and vehicle comparison appear as separate decisions.

For a reader of the file this is the bridge from "invalid" to "because of this rule, applied to this reading, with these two operands". The log is derived from the report in a deterministic way. A reviewer regenerates it and compares it byte for byte.

### 5.4 Replay

A reviewer does three things with a package:

1. **Authenticate.** Check the signatures of the manifest and of the report against public keys the reviewer selected beforehand. Keys found inside the package authorize nothing.
2. **Replay.** Run a separately installed verifier over the original inputs. The rules are either the reviewer's own or the archived ones. The archived rules are used only if the reviewer holds their hash from an independent source, never taken from the package under review.
3. **Compare.** The canonical reports must be identical. If they differ, the result lists the differing fields. A different software version, different rules and different findings can be told apart.

A package can reproduce even though the session in it is invalid. "Reproduced" means that the reviewer arrived at the same findings, whatever they are.

## 6. Software identity

A reviewer who is to repeat a check needs to know exactly which software produced the original. This is the part of the use case where the least is built.

### 6.1 What exists

- The report names the core library and its version.
- The package can carry a build manifest and bills of materials in CycloneDX and SPDX. A signed manifest protects their bytes.
- For each release of the core there is a signed software audit package: the source tree at one commit, the test results, the module graph, the build manifest and checksums of the published package, verifiable offline against the publisher's key. The build is checked for reproducibility.

### 6.2 What is missing

The check is not run by the core library alone. It is run by an **application**: the web application in a browser, the desktop application, the mobile application. The application decides which files are passed in, which rules apply and what is displayed. Its version and its files are named nowhere in the package today.

### 6.3 Proposal: an application identity

*Proposed, names not final.* The package gains one more artifact, `software/application.json`:

```json
{
    "@context":    "https://open.charging.cloud/contexts/ChargyApplicationIdentity/v1",
    "application": { "name": "ChargyWebApp", "version": "1.6.0", "commit": "1dd335ca…" },
    "components":  [
        { "name": "@open-charging-cloud/chargy-core", "version": "0.23.0" },
        { "name": "@open-charging-cloud/chargy-gui",  "version": "0.8.1"  },
        { "name": "@open-charging-cloud/wwcp-poi",    "version": "0.8.0"  }
    ],
    "artifacts":   [
        { "path": "chargyWebApp-bundle.js", "bytes": 0, "sha256": "…", "sha512": "…" }
    ],
    "runtime":     { "kind": "browser", "description": "…" },
    "origin":      "https://…"
}
```

The artifact hashes are those of the files as delivered: the script bundle of the web application, the application archive of the desktop application, the installed package on a phone. The publisher lists the same hashes with each release, signed, so that a reviewer can look a build up.

### 6.4 What a self-reported identity is worth

An application that reports its own hashes makes a claim. A modified application can report the hashes of the original. The identity is therefore **not** proof that unmodified software ran, and the paper does not present it as such.

Its value lies elsewhere:

- It tells the reviewer **which build to obtain** for the replay. If the reviewer's independently obtained build yields the same report from the same inputs, it no longer matters what ran originally. The finding stands on the replay.
- If the replay differs, the identity narrows down why: a different version, a build the publisher never released, or a real difference in the findings.
- It makes later defects traceable. When a release turns out to have judged a certain format wrongly, every package produced with it can be found and replayed.

Stronger statements about the running software need support from the platform: a code-signed installer and an operating system that verifies it, a managed device of the authority, or remote attestation. These are named as options in Section 16 and are not part of this proposal.

## 7. Three times

A reader of a package has to keep three times apart.

| Time | Who says so | What it is worth |
| --- | --- | --- |
| **Measurement time** | The meter, inside the signed reading | A claim of the meter's clock. The report checks the order of the readings, not the clock. |
| **Creation time** of the report | The device that ran the check | A claim of that device. Optional, and empty by default. |
| **Proven existence** | An independent time authority | An upper bound: these exact bytes existed no later than this time. |

Only the third is evidence, and only as an upper bound. It shows that the package was not created or changed after that point. It does not show when the check actually ran, and it says nothing about the meter's clock.

### 7.1 How the time stamp is obtained

The application computes a hash over the complete package and sends **only this hash** to a time authority. The authority signs the hash together with its own time. The token is stored next to the unchanged package. No measurement data leave the device.

Two kinds of token are supported by the core:

- time stamps according to [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161), the format of public time-stamping services including qualified trust service providers under eIDAS, checked offline against a certificate and policy the reviewer approved beforehand, and
- COSE tokens of an authority that signs with its own key, clock and stated uncertainty.

Several authorities can be asked for the same package. A rule of the reviewer then demands, for example, two independent holders whose time intervals overlap. Two keys of the same holder count once.

The time authority must be independent of the party that produced the package. The verifier refuses an authority key that is also the key of the package or report signer. Organizational independence is something the reviewer has to establish; a library cannot.

### 7.2 Offline first, time stamp later

Chargy checks offline, and it should stay that way. An inspection in an underground car park has no network. The time stamp is therefore a separate, later step: the package is produced on site without independent time, and the hash is sent to the time authority when the device is online again, or by the office. The proven existence time is then the later one, and the file says so. A request to a time authority is a network connection to a third party and needs the explicit consent of the user each time or as a standing setting of the installation.

The related paper [Time-Stamp Protocol over OCPP](../SecureTimeSync/TSP-over-OCPP.md) describes the same mechanism one step earlier in the chain, for the readings of the charging station itself. A reading time-stamped at the source and a verification report time-stamped at the authority complement each other.

## 8. Signatures, and what each one means

A complete package can carry four kinds of signature. Each belongs to a different party and makes a different statement.

| Signature | Signer | Statement |
| --- | --- | --- |
| On the meter readings | The meter | "I measured this." Part of the input, checked by the report. |
| On manifest and report | The application instance that ran the check | "This run over these bytes under these rules gave this result." |
| Time stamp | A time authority | "This hash existed at this time." |
| Endorsement | A person or an office | "I replayed this package with this software and obtained the same result", or a weaker statement that says what was done. |

No signature makes a package more valid. A package with five signatures whose replay fails is a failed package.

### 8.1 The application's signature

*The format is built. Where an application gets its key from is open.*

A desktop or mobile application can hold a private key in the key store of the operating system or on a hardware token. Such a key identifies an installation, and the authority can register its public key: "device 17 of the calibration office".

A web application cannot do the same. A page in a browser has no key that identifies its publisher, and anything a script can use, a modified script can use too. Three ways are open:

- **(a) An installation key.** The browser generates a key pair whose private part cannot be exported and keeps it in the storage of the page. The signature then states "the same browser profile that produced the earlier packages". It links packages to each other and to a fingerprint the officer can read out and note. It identifies neither the publisher nor a person, and it is lost when the browser data are cleared. *Proposed as the default, labelled as what it is.*
- **(b) A signing service.** A server signs the package. To mean anything, the server has to replay the package itself before signing, which makes it a second verifier and moves the original data to the server. It contradicts the offline principle and raises privacy questions.
- **(c) No application signature in the browser.** The package is unsigned. The time stamp and the endorsement of a person carry it. Honest, and weaker against changes made before the time stamp.

### 8.2 The endorsement of a person

*Proposed. Not built.*

An officer who has examined a package wants to say so in a way that can be verified. The paper proposes the **endorsement**: a small signed document of its own that refers to the package by hash and leaves it untouched.

| Field | Meaning |
| --- | --- |
| Package digest | SHA-512 over the exact bytes of the `.vep` or `.vepl` |
| Role | `application` or `officer`; further roles can be added |
| Statement | `reproduced`: replayed locally with identical result. `examined`: opened and read, not replayed. `issued`: produced by this signer. |
| Software | Digest of the application identity the signer used for the replay |
| Reference | Optional: authority, file number, free text |

The encoding follows the rest of the format: deterministic Metrological CBOR in a COSE_Sign1 with its own content type. Several endorsements can stand side by side, for instance the inspecting officer and a second officer who countersigns. A later time stamp covers the package together with its endorsements.

Two rules keep the endorsement honest:

1. **The statement names what was done.** The application offers `reproduced` only after a successful local replay in the same session. Without one, the officer can sign `examined` and nothing stronger.
2. **The signer sees what is signed.** Before the signature the application displays the package digest, the findings and the statement in plain words.

Where the officer's key lives is a question for the authorities: a smart card or hardware token issued by the office, the key store of a managed phone released by fingerprint or face, or a qualified electronic signature. The last one usually signs a document, which leads to Section 11.

## 9. Reproduction years later

A dispute over a charging session can reach a court years after the session. Retention periods for records of authorities are longer still. Over such periods three things age: signature algorithms weaken, keys expire or are revoked, and the software that produced the package is no longer the current one.

*This section describes what is built in the core.*

The long-term archive (`.vepl`) wraps the unchanged package and adds time stamps in rounds. Each new round covers the package and all earlier rounds, with a current hash function and current keys, before the old ones lose their strength. This is the principle of evidence records ([RFC 4998](https://www.rfc-editor.org/rfc/rfc4998)) in a profile of its own. A renewal can move to post-quantum signatures; the example in the repository renews ECDSA tokens with ML-DSA-65 and replays the archive under a simulated date in 2045.

The assessment of an archive is a separate, optionally signed document. It leaves the original report and its decision log as they were. It evaluates, under a history of algorithms, keys and revocations that the reviewer supplies:

- whether the chain of time stamps is unbroken, and from when the package provably existed,
- whether the package signer's key was valid at that time and is valid now,
- for each reading, whether the meter's key and algorithm were acceptable both at the claimed measurement time and at the first proof, and
- whether a reading claims a time after the proof, which is a contradiction.

A gap in the chain cannot be closed afterwards. A later time stamp does not repair an earlier period without protection, and the assessment says "unproven" for it.

For the replay itself the old software is needed. This is why the application identity (Section 6), the publisher's signed list of releases and the software audit packages belong to the use case: an archive of packages is only as reproducible as the archive of the software that goes with it. An authority that keeps packages should keep the named builds as well.

## 10. The workflow at a calibration authority

*Proposed. The steps marked "built" exist as functions of the library; no application offers them yet.*

### 10.1 On site

1. The officer obtains the transparency data of a session: from the operator's portal, from an invoice, or by reading the station.
2. The officer opens the files in Chargy. The application checks them and shows the result as today.
3. The officer chooses **Create verification report**. The application copies the original bytes, runs a fresh check, and writes the package with the rules, the report, the decision log, the software identity and its signature. *(Package: built. Software identity: proposed.)*
4. The application shows the report: inputs with hashes, the findings per session and reading, the software, the times, the signatures and a fixed list of what the report does not state.
5. If the device is online and the officer agrees, the application requests a time stamp. Otherwise the package is marked as not yet time-stamped.
6. The officer saves the package and, if wanted, the readable record (Section 11).

### 10.2 In the office

7. A second device opens the package: desktop application, or the web application in a fresh browser profile.
8. The application authenticates the package against the keys registered at the authority and **replays** it. *(Built.)*
9. If the replay is identical, the officer signs an endorsement with the statement `reproduced`. *(Proposed.)*
10. The application requests the time stamp, now covering package and endorsements, and writes the long-term archive. *(Archive: built.)*
11. The archive, the readable record and the reference to the software build go into the file.

### 10.3 Later

12. The archive renews the time stamps before algorithms or keys run out. *(Built.)*
13. A reviewer, years later, obtains the named build independently, replays the archive under the then current history of algorithms and keys, and receives an assessment of what is still supported. *(Built.)*

### 10.4 The three applications

| | Web | Desktop | Mobile |
| --- | --- | --- | --- |
| Create a package | yes | yes | yes |
| Application signature | installation key (Section 8.1) | key store or token | key store |
| Time stamp | with consent | with consent | with consent |
| Open and replay a package | yes | yes | yes |
| Officer's endorsement | no | smart card or token | key store with biometric release |
| Readable record | yes | yes | yes |

The web application needs no installation and is the natural tool for creating and replaying. The endorsement of a person belongs where a key under the person's sole control can be used.

## 11. The human-readable record

A file at an authority, and a court, need something a person can read and print. A ZIP file of CBOR is not that.

*Proposed.* The application renders the report as a document: what was checked, with which software, under which rules, the findings per session and per reading in plain words, the times with their meaning, the signatures with their statements, and the limits of Section 4.

Two forms are possible:

- **PDF/A-3 with the package embedded.** PDF/A is the archival profile of PDF, and its third part (ISO 19005-3) allows arbitrary files as attachments. The readable record and the machine-readable evidence are then **one file**. The pages show the hash of the embedded package, so that a printout still points to the exact evidence. A document signature in the PAdES profile, including a qualified electronic signature of the officer, fits this container, as does a document time stamp. *Preferred.*
- **A print view in HTML**, saved or printed by the browser. Simple, with no binding between the paper and the package beyond a printed hash.

In both cases the rule is the same: **the document is a view, the package is the evidence.** Whoever doubts the document extracts the package and replays it. The document must not state anything that is not in the report, and a test should regenerate it from the package and compare.

## 12. Legal context: questions, not findings

The authors are engineers. This section lists the points on which the format was designed to meet legal requirements, and marks them as questions to the authorities and to PTB.

- **Calibration law.** In Germany the Measurement and Calibration Act (MessEG) and its ordinance (MessEV) require that measurement results used for billing can be checked by the party concerned, which for charging stations is done with signed readings and a transparency software. *Question:* can the output of such a software, in the form described here, serve as the documented result of an official examination, and what would an authority require of the software, its release process and its operation for that?
- **Electronic signatures and time stamps.** Under the eIDAS Regulation (EU) No 910/2014 a qualified electronic signature has the legal effect of a handwritten one (Article 25), and a qualified electronic time stamp enjoys the presumption of the accuracy of its time and of the integrity of the data it is bound to (Article 41). Other signatures and time stamps are admissible as evidence and weighed by the court. *Question:* which level do authorities need for the officer's signature and for the time stamp: qualified, advanced with a key issued by the office, or is a registered device key sufficient for internal files?
- **Preservation.** Technical guidelines for the long-term preservation of signed documents exist, in Germany BSI TR-03125 (TR-ESOR), based on evidence records. The long-term archive of Section 9 follows the same principle in its own profile and accepts RFC 3161 tokens. *Question:* is an own profile acceptable, or should the archive be exportable into an existing preservation system?
- **Retention.** *Question:* how long must such records be kept, and does the period cover the software builds needed for the replay?
- **Cross-border use.** The format is not specific to one country. *Question:* which authorities outside Germany have comparable procedures, and what would they need?

## 13. Privacy

A package contains the original transparency data. These can include the identifier of a charging card or contract, the location and identifier of the station, the exact times of a charging session and, in some formats, further customer data. The report repeats identifiers, times and energy values, and file names can carry more.

- A package is personal data and is to be handled as such. It is not encrypted. Protection in transit and at rest is the task of the systems that carry and store it.
- The request to a time authority contains a hash and nothing else.
- The rules can reveal which keys an authority trusts and how it is configured. An authority may not want to hand this to an outside party together with the findings.
- The format has no redaction. A package with removed inputs can no longer be replayed. Where less must be disclosed, the report alone can be passed on as a signed claim, with the package kept at the authority for inspection.

## 14. Threats and limits

| Threat | Countered by | Remaining risk |
| --- | --- | --- |
| Inputs are exchanged after the check | Hashes in report and manifest, signature, time stamp | None once time-stamped; before that only the signature protects |
| The result is edited | Canonical encodings, signature, replay | None if the reviewer replays |
| A modified application produces a false report | Replay with an independently obtained build | A reviewer who only checks signatures is deceived |
| A modified application claims to be the original | Nothing in the package | See Section 6.4. Only the replay helps. |
| The report is backdated | Independent time stamp | The device's own creation time proves nothing |
| An officer endorses without having checked | The statement names what was done; `reproduced` requires a replay in the application | A modified application can lift the restriction. The key holder remains responsible. |
| The signing key of a device is stolen | Registration and revocation of device keys at the authority; time stamps bound the period | Packages signed before the revocation takes effect |
| The reviewer takes trust from the package | Keys, rule hashes and time-authority certificates must come from outside | Operating errors |
| Algorithms weaken over the years | Renewal of time stamps, assessment under an algorithm history | Gaps that were not renewed in time stay unproven |
| A meter key is valid but not authorized | Separate key-trust dimension | The source of the key assignment itself must be trustworthy |

Beyond these, three limits are structural. The package proves what a software concluded from files, not what happened at the charging station. It covers what is in the files, and data that were never signed by a meter are outside it. And every statement about a time before the first independent time stamp rests on claims.

## 15. Status

**Built** in ChargyCore.TS 0.23.0, with tests and published schemas:

- Verification reports in four versions (base, meter-key bindings, embedded key proofs, energy balances with measurement uncertainty), as canonical JSON, Metrological CBOR and signed with COSE
- The Verification Evidence Package with original inputs, rules, report, decision log, optional build manifest and bills of materials, signed manifest, decoding and replay
- The long-term archive with serial and parallel time stamps, RFC 3161 tokens in an offline profile, quorum rules, renewal including post-quantum signatures, and a signed assessment
- Signed, reproducible software audit packages for the core library

**Built** in ChargyGUI.TS 0.8.1: a review model that creates, opens, exports and replays packages, and views for long-term assessments.

**Not built**, proposed in this paper:

- The application identity in the package (Section 6.3)
- The application's signing key and its handling in the three applications (Section 8.1)
- The endorsement of a person (Section 8.2)
- The request to a time authority from within an application (Section 7)
- The readable record (Section 11)
- The workflow itself: none of the web, desktop or mobile applications offers the creation or replay of a package to the user yet

## 16. Open questions

1. **Key of the web application.** Is the installation key of Section 8.1 (a) useful enough to be offered, or does it suggest more than it proves?
2. **Stronger software identity.** Should desktop and mobile applications use platform attestation where it exists, and is a managed device of the authority the more practical answer?
3. **Endorsement or document signature.** Does an authority want the endorsement as its own document next to the package, a qualified signature on the PDF, or both?
4. **Which time authorities.** A public qualified service, a time authority operated by the metrology institute, the authority's own, or a quorum of several?
5. **Registration of keys.** Who keeps the list of device and officer keys of an authority, and how does a reviewer outside the authority obtain it?
6. **Publisher's release list.** In which form are the hashes of all released builds published so that a reviewer finds them in twenty years?
7. **One format for all transparency software.** The report describes findings in terms that are not specific to Chargy. Would other transparency software produce the same package, so that a reviewer can replay one vendor's package with another vendor's software?
8. **Operators as producers.** Should an operator be able to attach a package to each invoice, so that the driver receives the evidence with the bill?
9. **The questions of Section 12.**

## 17. Relation to other white papers

- [Metrological CBOR](../MetrologicalCBOR/README.md): the encoding of quantities used in the report and in the signed manifests.
- [Time-Stamp Protocol over OCPP](../SecureTimeSync/TSP-over-OCPP.md): time stamps for the charging station's own records, the step before the one described here.
- [Critical Legal Time Services](../SecureTimeSync/CriticalLegalTimeServices.md): why time used as evidence needs an accountable source.
- [Chargy in the Vehicle](../ChargyInTheVehicle/README.md): the vehicle as a second, independent witness of a session. Its signed measurements are an input that the report evaluates.

## 18. Sources

- ChargyCore.TS 0.23.0: [Verification reports](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/master/documentation/VerificationReport.md), [Verification Evidence Package](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/master/documentation/VerificationEvidencePackage.md), [Offline long-term verification](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/master/documentation/LongTermVerification.md), [Reviewing a software release](https://github.com/OpenChargingCloud/ChargyCore.TS/blob/master/documentation/SoftwareAudit.md)
- ChargyGUI.TS 0.8.1: `src/verificationEvidence.ts`, `src/longTermReview.ts`
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) Time-Stamp Protocol, [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998) Evidence Record Syntax, [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON Canonicalization Scheme, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) COSE, [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679) COSE Key Thumbprint
- Regulation (EU) No 910/2014 (eIDAS), Articles 25 and 41
- ISO 19005-3 (PDF/A-3), ETSI EN 319 142 (PAdES)
- BSI TR-03125 (TR-ESOR)
- Mess- und Eichgesetz (MessEG), Mess- und Eichverordnung (MessEV)

Statements about laws and standards are paraphrased from memory of their content and have not been checked against the current texts for this draft. They are to be verified before version 1.0.
