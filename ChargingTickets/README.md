# Charging Tickets: Charging on an EMSP's Word, Without Saying Who

**Version 0.5, Draft**, 2026-12-30
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementation: [OpenChargingCloud/EMSP](https://github.com/OpenChargingCloud/EMSP) (issuer, starts and stops, the browser's side), CBOR of [Vanaheimr/MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) and COSE of [Vanaheimr/COSE.NET](https://github.com/Vanaheimr/COSE.NET)

A charging ticket says that whoever holds a key may charge - between two moments, within
limits, under conditions - on the word of the e-mobility service provider (EMSP) that signed
it. It does not say who that is. A charge point operator (CPO) who believes the EMSP's ticket
issuer believes the ticket, and lets whoever proves to hold its key charge; the EMSP alone
knows whose ticket it was, for billing the charge and for stopping a ticket that is misused.

This paper specifies the format of a ticket (version 3, its key of any **signature
algorithm** the EMSP accepts - by default the composite of **ML-DSA-44 and Ed25519**, which a
quantum computer does not break alone; versions 2 and 1 for history), how a driver asks for
one, how the holder starts and stops a charge with it, how an account key signs its driver
in without a password, how a station decides on a ticket **by itself, offline** - with the
EMSP's status list of the tickets taken back -, and what each side checks. It ends with test
vectors that any implementation can check itself against byte for byte.

State of the code described: EMSP 4fb5dee, WWCP_OCPI 0a0ba2c2 and WWCP_Core 64a76cb2 (pinned in
EMSPCLI 5d87658), CSMS f128056 (pinned in CSMSCLI 7b183aa).

---

## Contents

0. [Summary](#0-summary)
1. [Who takes part](#1-who-takes-part)
2. [Keys](#2-keys)
3. [The ticket](#3-the-ticket)
4. [Conditions](#4-conditions)
5. [Asking for a ticket](#5-asking-for-a-ticket)
6. [Starting and stopping a charge](#6-starting-and-stopping-a-charge)
7. [What each side checks](#7-what-each-side-checks)
8. [Privacy](#8-privacy)
9. [Signing in with an account key](#9-signing-in-with-an-account-key)
10. [Offline at the station](#10-offline-at-the-station)
11. [Versions 1, 2 and 3](#11-versions-1-2-and-3)
12. [Test vectors](#12-test-vectors)
13. [Open questions](#13-open-questions)
14. [References](#14-references)

---

## 0. Summary

- Every key is, by default, a **composite of ML-DSA-44 and Ed25519** (RFC 10073, COSE
  algorithm -58): one key of two, whose signature holds only where both halves do. A forger
  has to break ML-DSA-44 *and* Ed25519, so a ticket stays sound while either of them does.
  ES256 - ECDSA on P-256, all that version 2 knew - is accepted where an EMSP lists it.
- A ticket is a **COSE_Sign** (RFC 9052, CBOR tag 98) whose payload is a CBOR map with text
  keys, written deterministically (RFC 8949, §4.2.1). The body's protected header is
  `{3: "application/charging-ticket+cbor"}`.
- The ticket carries **its own key**, made for this ticket alone. It is signed by that key and
  by the EMSP's **ticket issuer**; the driver's account key signs the request for it, and that
  signature is taken off before the EMSP signs.
- Version 2 adds **conditions**: the current (AC or DC), countries, CPOs and EVSEs a charge with
  the ticket may be made at. Every condition given has to hold; within a list, one entry is
  enough. **A condition that is not known is refused**: whoever does not understand a
  condition does not charge.
- AC or DC is **strict**: every connector of the EVSE has to be of that current.
- The EMSP may **require** conditions - for everyone, or for one driver. A request for a ticket
  that does not name them, or names more than they allow, is refused; the EMSP does not add
  them on its own, because the driver signs what the ticket says.
- **Version 3** lets the ticket key be of any algorithm the EMSP accepts; version 2 is the
  same with a key on P-256 alone. Everything is written in version 3 from now on. An EMSP may
  accept requests of version 1 for a transition, behind a switch.
- An account key also **signs its driver in**, without a password: the EMSP gives a
  challenge, the account key signs it, and the answer opens a session (§9).
- A station may decide on a ticket **by itself, offline** (§10). It holds the EMSP's ticket
  issuers and a **status list** of the tickets taken back, which the EMSP signs and which is
  believed for a day; whoever carries it to the station carries it unchanged. Without a list
  that is not over, a station starts nothing by itself. Offline, a ticket needs **limits**,
  and the start request a **challenge** of the station; both come over **NFC or BLE**.
- Where the phone alone is offline, the CPO **asks the EMSP in real time**, over OCPI's
  authorization of a token, with the ticket and the start request beside the location
  (§10.12). The EMSP decides, by its own register.
- For a station offline every app asks for **one kind of ticket**, the EMSP's **offline
  profile**: the same limits, the same days, beginning at the start of the day in UTC - so
  that neither its limits nor the second it was asked for single its holder out. A station
  holds a ticket to its own limits where they are lower, and refuses only a ticket without any.

---

## 1. Who takes part

| Who | What it does |
|---|---|
| The **driver** | Has an account at the EMSP, and one or more account keys. Asks for tickets, holds them, charges with them. |
| The driver's **app** or **browser** | Makes the keys, writes the payloads, signs them, keeps the private keys - encrypted with passwords the driver chooses. |
| The **EMSP** | Signs account certificates and tickets; countersigns start and stop requests and sends them on to the CPO; bills the charge. |
| The **CPO** | Holds the EMSP's ticket issuer certificate; believes a ticket signed with it; starts and stops the charge at its EVSE. |

The EMSP and the CPO talk OCPI (2.2.1 or later: a start needs an authorization reference,
which 2.1.1 does not have).

---

## 2. Keys

| Key | Whose | Lives | Says |
|---|---|---|---|
| **Account key** | the driver's, any number | two years, with a certificate below the EMSP's **account CA**, `digitalSignature` alone | "this is me", to the EMSP alone; opens nothing on its own |
| **Ticket key** | the ticket's, one per ticket | as long as the ticket | "I hold this ticket" |
| **Ticket issuer key** | the EMSP's, one of each algorithm it accepts | its certificate is what a CPO trusts | "this EMSP vouches for this ticket" |

The account key's certificate is X.509 (the EMSP's own business: nobody else sees it). The
ticket key goes into the ticket as a COSE_Key (§2.2).

Keys are named in a signature's protected header (`4: kid`): the ticket key as `"ticket"` - it
needs no other name, the key is in the payload -, every other key as the SHA-256 of its
certificate.

### 2.1 Signature algorithms

Every key is of one signature algorithm. An EMSP says which it accepts for account keys and
ticket keys - the reference implementation in `contracts.signatureAlgorithms` - and makes its
account CA of the first of them, and a ticket issuer of each, the first signing:

| Algorithm | COSE `alg` | X.509 | Public key | Signature |
|---|---|---|---|---|
| **ML-DSA-44-Ed25519**, the default | -58 | `id-MLDSA44-Ed25519-SHA512`, 1.3.6.1.5.5.7.6.39 | 1344 bytes | 2484 bytes |
| **ES256**, where listed | -7 | `id-ecPublicKey` on P-256, `ecdsa-with-SHA256` | 64 bytes | 64 bytes |

The composite of RFC 10073 is one key of two: ML-DSA-44 (FIPS 204) and Ed25519 (RFC 8032).
Both halves sign one message representative, and the signature is both signatures; it is
valid where both are, and nowhere else:

```
Label       = "COMPSIG-MLDSA44-Ed25519-SHA512"
M'          = "CompositeAlgorithmSignatures2025" || Label || len(ctx) || ctx || SHA-512(M)
signature   = ML-DSA-44.Sign(M', context = Label) || Ed25519.Sign(M')        ; 2420 + 64
public key  = ML-DSA-44 public key                || Ed25519 public key      ; 1312 + 32
private key = ML-DSA-44 seed                      || Ed25519 private key     ;   32 + 32
```

In COSE, `M` is the `Sig_structure` and `ctx` is empty. Ed25519 is checked as RFC 8032 says
(not by the looser rules of ZIP 215).

Why both: ML-DSA is believed to withstand a quantum computer, but it is young; Ed25519 has
been looked at for long, but falls to a quantum computer. A forger of the composite has to
break both, so a ticket stays sound while either holds. COSE algorithm -58 is the number
`draft-ietf-jose-pq-composite-sigs` asks for; it is not registered yet, and may change until it
is.

ES256 is what version 2 knew. An EMSP lists it - second - for as long as its drivers still have
account keys on P-256; without it, those keys and every request they sign are refused.

### 2.2 How a key is written

| | ML-DSA-44-Ed25519 | ES256 |
|---|---|---|
| in a ticket (COSE_Key) | `{1: 7, 3: -58, -1: h'public key'}`: kty AKP, its `alg`, `pub` | `{1: 2, -1: 1, -2: h'x', -3: h'y'}`: kty EC2, crv P-256, 32 bytes each |
| in a certificate (SubjectPublicKeyInfo) | the OID above without parameters; the public key as the BIT STRING | as RFC 5480 says |
| a private key (PKCS#8) | the OID; the 64 bytes as the OCTET STRING | as RFC 5915 says |

A ticket key has no private part in the ticket: a COSE_Key that carries one is refused. The
algorithm of every signature (`1: alg` in its protected header) has to be the algorithm of the
key it is checked with; a signature that names another is refused.

---

## 3. The ticket

### 3.1 The payload

```
{
  "typ":        "ChargingTicket",
  "v":          3,
  "id":         h'16 random bytes',
  "emsp":       "DE*GDF",
  "key":        { 1: 7, 3: -58, -1: h'1344 bytes' },  ; or { 1: 2, -1: 1, -2: h'x', -3: h'y' }
  "nbf":        1798761600,                        ; seconds since 1970
  "exp":        1799366400,
  "limits":     { "kW": 11.5, "minutes": 120, "kWh": 20 },
  "conditions": { "current": "AC", "countries": ["DE", "AT"], "cpos": ["DE*GEF"],
                  "evses": ["DE*GEF*E2*1", "DE*GEF*E2*2"] }
}
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `typ` | text | yes | `"ChargingTicket"` |
| `v` | unsigned | yes | `3`; `2` or `1` for a ticket of those versions (§11) |
| `id` | bytes (16) | yes | chosen at random by the driver's app; unique at the EMSP |
| `emsp` | text | yes | the EMSP as its party: country code, `*`, party id |
| `key` | COSE_Key | yes | the ticket's public key, of an algorithm the EMSP accepts (§2.2); in version 2 and 1 on P-256 |
| `nbf` | unsigned | yes | from when, in seconds since 1970 |
| `exp` | unsigned | yes | until when |
| `limits` | map | no | each optional: `kW` (the most power), `minutes` (the longest a charge may take), `kWh` (the most energy); each above 0 |
| `conditions` | map | no | §4; version 2 and later |

A map that names a key twice is refused. A key of the payload that is not listed here is
**passed over**, so that a later version can add to a ticket without every reader refusing
it: what only informs - a label, a hint for the app - may go there. What narrows where or how
a ticket charges never goes there, but into `conditions`, where a key that is not known is
refused (§4.1): a reader that passed over a restriction would let a ticket charge where its
holder said it would not.

### 3.2 Writing it

- Deterministic CBOR (RFC 8949, §4.2.1): the shortest form of every head; map keys sorted by
  their encoded bytes, which for text keys means the shorter first, then byte for byte. The
  order of the entries of an array is the order given.
- Numbers as JavaScript writes them: a whole number as an integer, any other as the
  shortest float that keeps it (11.5 is the half float `F9 49C0`). A reader takes integers and
  floats of every width.
- Nothing empty: a `limits` or `conditions` map without entries is left out, and so is a list
  without entries.

What is signed are the bytes as they came: a reader checks the signatures over those bytes,
and never over the payload written anew. An implementation that writes a payload differently
from the browser is still checked right; the test vectors (§12) are there so that it writes
the same.

### 3.3 The signatures

A ticket as the EMSP answers it is a COSE_Sign with two signatures:

1. the ticket key's: protected header `{1: alg, 4: "ticket"}`, `alg` the ticket key's;
2. the ticket issuer's: protected header `{1: alg, 4: SHA-256 of its certificate}`, `alg`
   the issuer's - which need not be the ticket key's.

The payload and the body's protected header are the bytes of the request (§5), unchanged.

Of the composite, a ticket is some 6.5 KB: a payload of about 1.5 KB, most of it the key, and
two signatures of 2484 bytes. Of ES256, it is some 500 bytes. The reference implementation
reads a request, a ticket, a start or a stop of 16 KiB at the most.

---

## 4. Conditions

### 4.1 What they say

| Key | Type | Holds where |
|---|---|---|
| `current` | `"AC"` or `"DC"` | **every** connector of the EVSE is of that current. AC: OCPI's `AC_1_PHASE`, `AC_2_PHASE`, `AC_2_PHASE_SPLIT`, `AC_3_PHASE`; DC: `DC`. |
| `countries` | array of text, ISO 3166-1 alpha-2 | the location of the EVSE is in one of them |
| `cpos` | array of text, `"DE*GEF"` | the EVSE is one of these CPOs' |
| `evses` | array of text, EVSE ids | the EVSE is one of these |

- Every condition given has to hold. Within a list, one entry is enough.
- A list has 1 to 32 entries, none twice. A map without entries, or a list without entries,
  is refused: a condition that names nothing would hold nowhere, and is more likely a mistake
  than a ticket good nowhere.
- **A key this paper does not name is refused** - at the EMSP when it is asked to sign, at the
  EMSP when a charge is started, and at a CPO that checks conditions itself. Conditions only
  ever narrow a ticket, so a reader that skipped one it did not know would let a ticket charge
  where its holder said it would not.
- CPO and EVSE ids are compared without their `*` and `-` and spaces, in upper case: `DE*GEF*E2*1`
  and `DEGEFE21` are the same EVSE. They are written with stars.
- What cannot be told counts as **not held**: an EVSE whose connectors are not known holds no
  current; a location without a country holds no country.

### 4.2 Strict AC or DC

An EVSE with an AC and a DC connector holds neither `"AC"` nor `"DC"`. A ticket that says
`"AC"` is meant to keep a charge at AC prices and powers; at a mixed EVSE nothing but the
station decides which connector is used, and the EMSP, which decides whether to start, cannot
tell.

### 4.3 Conditions the EMSP requires

An EMSP may require conditions: for every ticket, and for the tickets of one driver (which
take the place of the EMSP's own condition by condition - a driver's `countries` replaces the
EMSP's, its `current` left out takes the EMSP's).

A request is refused unless, for each condition required,

- it names that condition, and
- `current` is the same, and every entry of a list is one of those required.

The EMSP does **not** add a required condition to a request on its own: the driver's app
writes the payload and the ticket key signs it, and a ticket that says more than its holder
signed would not be the holder's. The app is told what is required (the EMSP's API names
it with the account) and offers it.

### 4.4 Where they are checked

- By the EMSP, when it is asked to sign: the format, the required conditions.
- By the EMSP, when it is asked to start a charge: at the EVSE the start request names - its
  country, its CPO, its id, the power types of its connectors - from the locations the CPO
  pushed. A start where a condition does not hold is refused, and nothing goes to the CPO.
- By a CPO that checks tickets itself (offline, at the station): the same, at its own EVSE.

---

## 5. Asking for a ticket

1. The driver's app makes a key pair for this ticket and writes the payload (§3).
2. It signs it twice, each key with its own algorithm: with the ticket key (`4: "ticket"`),
   which shows that it holds it, and with one of the driver's account keys (`4:` the SHA-256
   of its certificate), which shows whose it is. The two keys need not be of one algorithm.
3. It sends it: `POST /api/v1/tickets` with `{"request": "<base64>"}`, or the COSE_Sign as
   `application/cose`.

The EMSP checks

- the payload: version, `typ`, every field, the conditions (§4.1), and that the ticket key is
  of an algorithm it accepts and one its version allows;
- that the ticket is for this EMSP, not over, begins no earlier than the start of the day in
  UTC - or five minutes ago, where that is earlier -, and is good for 30 days at the most -
  less, where the account is held to less;
- that its id was never seen;
- the account's limits and required conditions (§4.3), and that the account is let in;
- both signatures: the ticket key's against the key in the payload, the account key's against
  an account certificate of the account that asks, good at that moment and of an algorithm it
  still accepts.

It takes the account's signature off, signs with its ticket issuer - of the first algorithm it
lists -, keeps whose the ticket is and which account key asked, and answers with the ticket
(§3.3).

An account key is certified as before: the app sends a PKCS#10 request, signed by the key it
names - by both halves, for the composite -, and the EMSP signs a certificate below the
account CA, of the first algorithm it lists. A request for a key of an algorithm the EMSP does
not accept is refused.

A ticket may begin at the **start of the day** in UTC, though that is hours ago: the second a
ticket was asked for, written into its `nbf`, would tell a CPO more than it needs to know.
Where an app keeps tickets for a station offline (§10), it asks for the EMSP's **offline
profile** - `GET /api/v1/tickets` names it, as `"offline"`:

```
"offline": { "limits": { "maxKWh": 20 }, "validityDays": 7, "count": 3, "notBefore": "startOfDayUTC" }
```

- `limits`: what the ticket names - `maxKW`, `maxKWh`, `maxMinutes`; one of energy or time at
  least.
- `validityDays`: `exp` is `nbf` and that many days.
- `count`: how many such tickets an app holds at the most. Where that is not below the
  account's own `maxOpenTickets`, an app holds one fewer: the ticket left free is the one a
  start through the EMSP is issued.
- `notBefore`: `nbf` is the start of the day in UTC on which it is asked for.

The reference implementation takes it from `contracts.offlineTickets` - or, where that says
nothing, from its ticket limits -, each value no higher than the account's own limits. It is
`null` where neither names a limit of energy or time: a station offline starts on no ticket
without one (§10.8).

---

## 6. Starting and stopping a charge

### 6.1 The start request

```
{3: "application/start-request+cbor"}
{
  "typ":    "StartRequest",
  "v":      1,
  "ticket": h'SHA-256 of the ticket, as the EMSP issued it',
  "evse":   "DE*GEF*E2*1",
  "at":     1798765200,
  "nonce":  h'16 random bytes'
}
```

A COSE_Sign signed by the ticket key alone. The holder sends it with the ticket to
`POST /api/v1/tickets/{id}/start` (`{"ticket", "request"}`, both in Base64).

The EMSP checks the ticket (the signature of one of its own ticket issuers, of any algorithm
it lists, issued to whoever asks, good now), the
request (taken within five minutes of its clock, its nonce once, the ticket's hash), finds the
EVSE among the locations its CPOs pushed, checks the **conditions** there (§4.4) and the
limits, makes a token of this start alone and an authorization reference, adds its own
signature - with `token`, `authRef` and `iat` in its protected header, the request's bytes as
they came - and sends OCPI START_SESSION to that CPO, with `charging_ticket` and
`start_request` beside it.

### 6.2 The stop request

The same, `"typ": "StopRequest"`, `application/stop-request+cbor`, naming the start it ends by
the SHA-256 of the start as the EMSP countersigned it (`"start"`) instead of an EVSE; sent to
`POST /api/v1/tickets/{id}/stop` with `{"ticket", "start", "request"}`. It goes to the CPO as
STOP_SESSION of the session reported for that authorization reference.

The start and stop requests stay at version 1: versions 2 and 3 of the ticket change nothing in
them. They are signed with the ticket key's algorithm, and countersigned with the issuer's. A
start request to a station offline is of version 2, with the station's challenge (§10.6).

### 6.3 The token

The token is good while the ticket is, at the EVSE of its start alone, for the CPO it went to;
a real-time authorization of it anywhere else is NOT_ALLOWED. It is blocked once the session
is over.

A ticket shown at a station gets no such token: the CPO asks for the ticket's id itself, with
what it was shown (§10.12).

---

## 7. What each side checks

| Check | EMSP, signing | EMSP, starting | CPO |
|---|---|---|---|
| ticket key's signature | ✓ | ✓ (request) | ✓ |
| account key's signature | ✓ | - | - (never sees it) |
| ticket issuer's signature | - | ✓ | ✓ |
| every key of an algorithm accepted, and the version allows it | ✓ | ✓ | ✓ |
| `emsp`, `nbf`, `exp` | ✓ | ✓ | ✓ |
| limits | account's | - | while charging |
| conditions: known, well-formed | ✓ | ✓ | ✓ |
| conditions: required | ✓ | - | - |
| conditions: held at the EVSE | - | ✓ | ✓ (offline) |
| nonce once, clock within five minutes | - | ✓ | where it starts itself |
| a status list of the EMSP, not over; the ticket not on it | - | - (its own register) | ✓ (offline, §10.8) |
| limits given | - | - | ✓ (offline) |
| the station's challenge | - | - | ✓ (offline) |

Where the CPO asks the EMSP for a ticket shown at its station (§10.12), the EMSP checks what it
checks when starting, but for the nonce and the clock: the station's challenge, which the CPO
checks, stands for both.

---

## 8. Privacy

A ticket names no driver: its key is made for it alone, and the account's signature is gone
before anyone else sees it. But what a ticket says can still single its holder out:

- **Limits and conditions are a fingerprint.** A ticket held to "11.5 kW, at DE\*GEF\*E2\*1"
  may be the only one of its kind, and so tell a CPO that the same person charged twice. Apps
  should offer coarse values that many drivers choose alike - the same few limits, a country
  rather than an EVSE - and EMSPs should require conditions that are the same for many
  accounts.
- The `id` is random and the ticket key new for every ticket: two tickets of one driver share
  nothing a CPO can see.
- **So is the second it was asked for.** An `nbf` to the second tells when the app asked; a
  ticket may begin at the start of the day in UTC instead (§5), and every ticket of the offline
  profile does - the same limits, the same days, for every app.
- **The algorithm is a fingerprint too**, while an EMSP accepts two: a ticket key on P-256
  tells that its app is an old one. Apps make their keys of the first algorithm the EMSP
  lists, and an EMSP lists ES256 no longer than it has to.
- The EMSP knows everything: whose ticket, which account key asked, where it charged. It tells
  nobody else.

---

## 9. Signing in with an account key

An account key says "this is me" to the EMSP - in a request for a ticket, and also when its
driver signs in: without a password, in the browser or in an app, by answering a challenge.

1. `POST /api/v1/auth/key/challenge`, asked by anybody, answers
   `{"challenge": "<32 bytes, Base64>", "expires", "emsp": "DE*GDF", "algorithms": [...]}`:
   a challenge good for one answer and for one minute, the EMSP as its party, and the
   algorithms it accepts.
2. The app answers with a COSE_Sign, `POST /api/v1/auth/key/login` with
   `{"request": "<base64>"}` or as `application/cose`:

   ```
   {3: "application/key-login+cbor"}
   {
     "typ":       "KeyLogin",
     "v":         1,
     "emsp":      "DE*GDF",
     "challenge": h'the 32 bytes',
     "at":        1798765200
   }
   ```

   signed once, by the account key: `{1: alg, 4: SHA-256 of its certificate}`.

The EMSP checks that the answer is for it, made within five minutes of its clock, and signed
once; it takes the challenge - the first answer that names it uses it up, right or wrong, and
any later one finds none -, finds the account certificate the `kid` names, good at that
moment and of an algorithm it still accepts, checks the signature against it, and that the
account is there and let in. Then the driver is signed in as with a password: a session, its
cookies, the account.

- The content type is the answer's own: a request for a ticket or a start is never taken for
  a sign-in, nor a sign-in for them, though the same key signs them.
- Taking an account certificate back ends every session its key opened; the sessions of the
  password stay.
- The reference implementation answers ten challenges and sign-ins a minute to one address at
  the most, and keeps ten thousand challenges open at the most.

---

## 10. Offline at the station

A station that decides on a ticket by itself - because it does not reach its CSMS, or because
the phone does not reach the EMSP - has to know beforehand what the EMSP would tell it at the
start: whose tickets it believes, and which of them were taken back. This section says what an
EMSP gives for that, what a station holds and checks, how a ticket reaches it, and who carries
which risk. It builds on the draft of the reference implementation's app,
[Charging with a ticket shown at the station](https://github.com/OpenChargingCloud/Smartphone/blob/master/docs/ChargingWithATicketAtTheStation.md),
which goes further into the app's side.

### 10.1 Who is offline

| | The phone | The station | Who decides on the ticket |
|---|---|---|---|
| **1** | offline | reaches its CSMS | the EMSP, asked by the CPO in real time (§10.12) |
| **2** | online, or not | does not reach its CSMS | the station alone |
| **3** | offline | does not reach its CSMS | the station alone |

Cases 2 and 3 are §10.2 to §10.11, case 1 is §10.12 - with the challenge, the start request and
NFC or BLE of the others (§10.5 to §10.7). A phone that is offline cannot get a ticket at the station: it
keeps a few, fetched beforehand (§5), with their keys.

### 10.2 What the EMSP gives

| | Route of the reference implementation | Who may ask |
|---|---|---|
| **its ticket issuers** - the certificate of each, its algorithm, the `kid` its signatures name, which of them signs now | `GET /api/v1/tickets/issuers` | anybody: they are public keys |
| **the status list** of its tickets (§10.3), as `application/cose` | `GET /api/v1/tickets/status` | anybody: it is signed |
| **the roots of its CPOs** - of each CPO it knows, the certificates its stations' keys are certified up to (§10.5) | `GET /api/v1/tickets/operators` | the apps of its accounts |

```
{
  "emsp":           "DE*GDF",
  "statusLifetime": 86400,
  "issuers": [ { "algorithm": "ML-DSA-44-Ed25519", "kid": "<SHA-256 of the certificate, hex>",
                 "signs": true, "subject": "...", "notAfter": "...", "pem": "-----BEGIN ..." } ]
}
```

Whether these issuers are the EMSP's, a CPO does not learn from the EMSP alone: it learns it
where it learns of the EMSP - its OCPI peering, or a roaming network that attests the EMSP and
its keys. A station believes them because its CSMS gave them to it (§10.11). An issuer's
certificate is believed until its `notAfter`, and not after.

The app reads the **offline profile** (§5) with its tickets, and the status list as anybody
does: a ticket of its own that is on it was taken back - on another device of the account,
say -, and the app deletes it and its key.

With them it reads the **roots of the EMSP's CPOs**, and reads them again whenever it reads
the status list:

```
{
  "operators": [ { "cpo": "DE*GEF",
                   "roots": [ { "kid": "<SHA-256 of the certificate, hex>", "subject": "...",
                                "notAfter": "...", "pem": "-----BEGIN ..." } ] } ]
}
```

The EMSP learns them where it learns of the CPO - its OCPI peering, or a roaming network that
attests the CPO and its keys -, as a CPO learns the EMSP's issuers. They are public keys; what
the list tells is with whom the EMSP peers, and so it is given to the apps of its accounts
alone. A root is believed until its `notAfter`, and not after, and while the EMSP peers with
its CPO: a CPO that is no longer a roaming partner takes its roots with it.

Each root is one certificate of a CA (`cA` true in its basic constraints), of any algorithm,
not a chain: the chain up to it comes with the challenge (§10.5). Its `kid` is the SHA-256 of
its DER, as an issuer's. OCPI carries no roots today (§13), so the reference implementation
takes them from the EMSP's partner managers: `POST /api/v1/tickets/operators`
`{"cpo", "pem"}` adds one, `DELETE /api/v1/tickets/operators/{cpo}/roots/{kid}` takes it
away. A partner manager is shown the roots that are over as well, under `"over"`; an app
never.

### 10.3 The status list

```
{3: "application/ticket-status+cbor"}
{
  "typ":     "TicketStatus",
  "v":       1,
  "emsp":    "DE*GDF",
  "iat":     1798761600,                        ; signed at
  "exp":     1798848000,                        ; believed until
  "revoked": [ h'16 bytes', h'16 bytes', ... ]  ; the ids of the tickets taken back
}
```

A COSE_Sign signed once, by the ticket issuer that signs tickets now: `{1: alg, 4: kid}`.

| Key | Type | Meaning |
|---|---|---|
| `typ` | text | `"TicketStatus"` |
| `v` | unsigned | `1` |
| `emsp` | text | the EMSP as its party |
| `iat` | unsigned | when it was signed, in seconds since 1970 |
| `exp` | unsigned | until when it is believed; after `iat` |
| `revoked` | array of bytes (16) | the ids of the tickets taken back that are not over, sorted byte for byte, each once; possibly empty |

- A ticket leaves the list once it is over: it is refused for that anyhow.
- `exp` is `iat` and the EMSP's **status lifetime**: a day in the reference implementation,
  `contracts.ticketStatusHours` between 1 and 168 hours.
- The EMSP signs the list anew once a ticket is taken back, and once half its lifetime is
  over: whoever asks gets a list good for half the lifetime at least. Every list is signed
  later than the one before, by a second at least.
- What takes a ticket back: its driver, the EMSP's operator; suspending an account takes back
  all of its tickets; and taking back an **account key takes back the tickets it asked for**
  that are not over - a phone lost with its account key is lost with their keys.
- It goes from the EMSP to the CPO, its CSMS and the station **unchanged**. None of them can
  take a ticket off it without breaking the signature; what any of them can do is hold a
  newer list back - which the lifetime bounds.
- Size: 17 bytes for each ticket taken back, and one signature. Ten thousand tickets taken
  back and not over are some 170 KB.
- It is signed **once**, by the issuer that signs now - of the first algorithm the EMSP lists,
  the composite by default. A station that cannot check that algorithm starts no ticket of
  that EMSP offline, not even one whose key is of ES256.
- A station checks a list **when it is given**: signed by an issuer of that EMSP it holds,
  `emsp` that EMSP, `iat` later than the list it holds. Once held, a list is believed until
  its `exp`, though its issuer may have left the issuers' list since.

### 10.4 What the station holds

- the ticket issuers of every EMSP whose tickets it starts on by itself;
- of each such EMSP, the status list with the latest `iat` it was given - a list with an
  earlier or the same `iat` does not replace it;
- the ids of the tickets it started on, until each is over.

**Without a list that is not over, nothing.** Where it holds no status list of an EMSP, or
the one it holds is over by its clock, a station starts no charge on that EMSP's tickets by
itself. A station that has been offline for longer than the status lifetime takes no ticket
until it is online again; the EMSP's risk ends there.

Its **clock**: a station offline keeps time as it can. It never takes now as earlier than the
`iat` of the newest list it holds - a clock that went back does not make a list young again.

A station gets them from its CSMS (§10.11): the certificates as PEM, the list as the bytes
the EMSP signed. A station keeps the latest `iat` it was given on its disk: a restart does not
make an older list new, nor its clock young.

A **local controller** in front of several stations may hold the ids of the tickets started
on for its whole site: a ticket is then started once per site, not only once per station.

### 10.5 Which station

The app has to know which station it talks to before it hands a ticket over: a start request
names one EVSE, and whoever gets it started elsewhere charges at its holder's cost. Over NFC
the distance - a few centimetres - says much; over BLE anything in range can claim an EVSE.
So the station answers the app's nonce with a **challenge** of its own:

```
COSE_Sign1, protected {1: alg, 33: x5chain - the station key's certificate up to the CPO's root}
{
  "typ":       "StationChallenge",
  "v":         1,
  "station":   "DE*GEF*S2",
  "evses":     [ "DE*GEF*E2*1", "DE*GEF*E2*2" ],
  "at":        1798765190,                ; the station's clock
  "nonce":     h'the 16 bytes of the app',
  "challenge": h'16 random bytes'
}
```

The **station key** is a key of the station alone - not its TLS key, nor its SSH key, nor a
key of its meters, which sign measurements and nothing else. The station shows it on its own
page, as its SSH key; the CPO certifies it through its CSMS, as it certifies an SSH key. ES256
will do: it lives in the station's secure element, and is checked afterwards, not for years.

A challenge is good **once**, for the one NFC field or BLE connection it was given in, for a
minute at the most; a connection holds one challenge at a time, and the station drops it
after a start or an error.

The app **proves the station** by the roots of the EMSP's CPOs it holds (§10.2): where the
chain of the challenge leads to one of them, the station is the CPO's, there and then, offline
too. Where it leads to none - a CPO the EMSP does not know, roots not read yet, a station key
without a certificate -, the app starts all the same, keeps the challenge, and checks it once
it is online again, against the roots the EMSP gives then; a challenge that does not hold is
told to the driver. The start does not rest on the root: a start request is
good at the station whose challenge it carries alone, and for an EVSE that challenge names
(§10.8, step 7). A station that is none gets a start request no station takes; one that passes
on another station's challenge gets one for an EVSE the app did not ask for, and the app
refuses it. What the root proves is where the holder charged: its evidence, and that its
ticket went to the CPO and to nobody else.

A station whose key has **no certificate** yet signs all the same, without `x5chain`, and names
its key in the unprotected header instead: `{4: kid}`, the SHA-256 of the key's
SubjectPublicKeyInfo. The app cannot follow such a challenge to a root; it holds the key
against the one the station's page shows, or decides that it does not trust it.

The reference implementation is `StationChallenge` in WWCP_CoreData, beside
`OfflineTicketCheck` (§10.8): `Sign` for the station, `IsSignedFor` the CPO's roots and
`IsSignedBy` a key the app knows for the app, and `Answers` for whether it answers the app's
nonce.

### 10.6 The start request, offline

```
{3: "application/start-request+cbor"}
{
  "typ":       "StartRequest",
  "v":         2,
  "ticket":    h'SHA-256 of the ticket, as the EMSP issued it',
  "evse":      "DE*GEF*E2*1",
  "at":        1798765200,
  "nonce":     h'16 random bytes',
  "challenge": h'the 16 bytes of the station'
}
```

Version 2 of the start request is version 1 and the station's `challenge`, which it requires:
the request is one this station asked for just now, and of no use anywhere else - without its
clock being right. Its `at` is therefore told, not checked: a station offline does not hold
it against its clock. It is signed by the ticket key alone; no EMSP countersigns it.

A **stop request** to a station offline is of version 2 too, `"typ": "StopRequest"`, with a
new challenge, and names the start it ends by `"start"`: the SHA-256 of the start request of
version 2 as it was sent - offline nobody countersigns a start.

### 10.7 NFC and BLE

The app sends one CBOR map, `{"ticket": h'the COSE_Sign of the ticket', "start": h'the
COSE_Sign of the start request'}` - to stop, `{"ticket": h'...', "stop": h'the COSE_Sign of
the stop request'}`; the station answers `{"started": true}` or
`{"started": false, "reason": "..."}` - to a stop, `{"stopped": true}` or
`{"stopped": false, "reason": "..."}` -, the reason one of

`NoStatusList`, `UnknownIssuer`, `BadSignature`, `NotValidNow`, `Revoked`, `AlreadyUsed`,
`NoLimits`, `ConditionNotMet`, `BadStartRequest`, `BadChallenge`, `NotCharging`, `Unknown`

\- an app tells its driver what each means; `Unknown` may come with a text beside it. A
ticket that cannot be read is refused as `BadSignature`, and one whose issuer's certificate
is over as `UnknownIssuer`. A stop is refused as `BadStartRequest` where this station started
no charge on the ticket, or the stop request's `start` is not that of its start; as
`BadSignature` or `BadChallenge` where its signature or challenge is not right; and as
`NotCharging` where the charge it ends is over already - unplugged, or at its limit -, which
an app takes as done, not as an error. The answer is not signed: what the holder has
afterwards is the meter's signed start value.

| | Of the composite | Of ES256 |
|---|---|---|
| the ticket | some 6.6 KB | some 0.5 KB |
| the start request | some 2.7 KB | some 0.2 KB |
| together | **some 9.3 KB** | some 0.7 KB |

- **NFC:** the phone acts as a card (host card emulation) of the application
  `F0 4F 43 43 54 4B 54` - "OCCTKT" behind `F0`, a proprietary AID of category F (ISO/IEC
  7816-5), which needs no registration; Android's AID group "other". The version is not in the
  AID but in the answer to SELECT and in `v`. A card never speaks first, it answers: the
  station is the reader.

  1. SELECT the AID (`00 A4 04 00`): the app answers `{"v": 1, "nonce": h'16 bytes'}` in
     CBOR, and `90 00`.
  2. CHALLENGE (`80 10 00 00`): the station sends its signed challenge (§10.5), chained as
     ISO/IEC 7816-4 says where it is longer than one command; the app answers `90 00`.
  3. GET TICKET (`80 20 00 00`): the app answers with the map - 9.3 KB in **response
     chaining**, `61 xx` and GET RESPONSE (`00 C0 00 00`), about 37 short APDUs, or a few
     extended ones where the reader takes them.
  4. RESULT (`80 30 00 00`): the station sends its answer; the app answers `90 00`.

  CLA `80` is the proprietary class of ISO/IEC 7816-4; P1 and P2 are `00`.

  At 106 to 424 kbit/s and some 10 to 30 ms for each APDU, that is half a second to a
  second and a half. The app tells its driver to hold the phone still until the station
  answers; a phone taken away before step 4 learns the outcome over BLE, or from its bill.
- **BLE:** a GATT service of the station, its UUID alone in the advertisement - an
  advertisement anybody can fake, so the app learns the EVSEs from the signed challenge:

  | | UUID | |
  |---|---|---|
  | the service | `b4d73cff-3858-4207-a70d-9f49affd77e7` | |
  | Challenge | `5165c869-edcb-4879-ae43-b94a9820d716` | the app writes its nonce; the station indicates its challenge |
  | Request | `e9264bd6-2596-4c87-b02d-d013486b2f1d` | the app writes the map, in pieces |
  | Result | `e22ed1ab-d92d-4584-b4ba-199d47c5cc40` | the station indicates its answer, and meter values while charging |

  The MTU is agreed before the first write. The first piece begins with the length of the map,
  four bytes, big-endian; every piece is a write with response, which is the flow control.
  The station indicates its challenge and its answer framed the same way - the length first,
  four bytes, big-endian, then the value, in pieces of the MTU less three bytes, each
  confirmed before the next -, as a challenge with its certificate chain does not fit one
  indication. With an MTU of 247 it takes under a second, with the 23 of BLE 4.0 a few
  seconds.

  A connection holds one challenge: a new nonce takes the place of the one before, a map
  takes it, and the end of the connection lets go of it. A write the station does not take
  is answered with an ATT error: `0x0D` (Invalid Attribute Value Length) for a nonce that is
  not 16 bytes, or a map of no length, of more than 64 KiB or longer than it says; `0x80`
  where the station gives no challenge now, and `0x81` while it still decides on the map
  before - both application errors of ATT.
- **iOS** lets an app emulate a card in a few countries alone: BLE is the way there, not the
  exception. A station offers both.
- **No QR code**: one holds 2953 bytes at the most.

The full ticket goes to the station, with both signatures of the composite: a station offline
believes nothing but signatures, and the composite is why it may believe them for long.

### 10.8 What the station checks

The reference implementation checks with the code the EMSP issues by: `OfflineTicketCheck`
in WWCP_CoreData (namespace `cloud.charging.open.protocols.WWCP.ChargingTickets`), beside
the ticket, its conditions, the start and stop request and the status list.

1. It holds a status list of the ticket's `emsp` that is not over (§10.4): now not before its
   `iat`, and before its `exp`.
2. The ticket is signed by one of the ticket issuers it holds of that EMSP, with that
   issuer's algorithm, whose certificate is not over, and by its own key (§3.3); version,
   `typ` and every field as in §3.
3. It is good now: `nbf` before, `exp` after.
4. Its id is not on the status list, and not among the tickets this station started on -
   **one ticket, one charge**: a ticket is not started again, not even after a stop (§6.3).
5. It has **limits** - of energy or time, `kWh` or `minutes` in its `limits` (§3.1); a ticket
   without either is a promise without end, and is not started offline. Where the station's
   operator takes less of that EMSP, the station **holds the ticket to the lower** limit and
   starts; it refuses no ticket for promising more.
6. Its conditions hold at this EVSE (§4.4); a condition it does not know is refused.
7. The start request is of version 2, its `ticket` the SHA-256 of this ticket, its `evse` one
   of the station's own, its `challenge` the one the station just gave, and it is signed by
   the ticket's key.

The cheap checks come first - the challenge, the list, the id, the limits -, the signatures
last: nobody keeps a station busy with 9.3 KB of rubbish.

It starts the transaction with the ticket's id as its idToken - 32 hexadecimal characters,
**lower case**, of the type `ChargingTicket` -, keeps the limits as the transaction's and
enforces them while charging, and keeps the ticket and the start request with the
transaction: they are its evidence that the EMSP promised to pay and that the holder asked
for this start at this EVSE.

Under **OCPP 1.6** the idTag is a CiString20, too short for the id. Here the reference
implementation departs from OCPP on purpose: its idTag is `<emsp>*<id>` - the EMSP as in the
`additionalInfo` of 2.1, then all 32 hexadecimal characters of the id, lower case, 39
characters in all, e.g. `DE*GDF*3f2a91c04b7d4e18a6c2d0f9b1e87a55` -, in `Authorize`,
`StartTransaction` and `StopTransaction` alike. The first 20 hexadecimal characters alone,
80 bits, cannot be told from the UID of a card of 10 bytes and name no EMSP: a first start
with them was refused as `Invalid`, and brought neither a CDR nor a report of a double use.
A CSMS still takes the 20 characters where a station sends them. Every check, the evidence
kept and the CDR use the full id.

### 10.9 Afterwards

Once the station is online again, it reports the transaction, started offline, with the
ticket and the start request (§10.11). The CPO sends the CDR to the EMSP, its token of the type
`APP_USER`, its `uid` and `contract_id` the ticket's full id - also for a station of OCPP
1.6, whose idTag `<emsp>*<id>` (§10.8) the CSMS takes apart; the EMSP takes the idTag as
well. The EMSP knows whose ticket that is, and bills the account; where a CDR came with a
shortened id after all, it goes by the ticket.

A ticket started on twice - at two stations offline, both before they learned of the other -
shows at the EMSP as two CDRs of one ticket. The app never does that: the ticket key was copied.
The EMSP pays both, as the ticket promised, and takes back the account's other tickets. A CSMS
that sees one ticket's id in the transactions of two of its stations knows it before the CDRs
do, and may tell the EMSP: its charge point operator sends `{"ticketId", "emsp", "uses": [two
or more]}` - each use with the station, the EVSE, the transaction, its start and the evidence -
to the EMSP's `POST /api/v1/tickets/doubleUses`, with the OCPI token the EMSP gave it. OCPI has
no module for it; the reference implementation takes back the same tickets for it as for two
CDRs, and again for a third use.

### 10.10 Who carries which risk

| Who | The risk | What bounds it |
|---|---|---|
| **EMSP** | a start on a ticket taken back, at a station that does not yet hold the list that says so; a ticket started on twice | the limits of a ticket, how many tickets a phone holds, how long a ticket is good, the status lifetime |
| **CPO** | a start on a ticket it did not check right, or of an EMSP whose issuers it does not hold | its station refuses it |
| **Driver** | a lost phone, with its tickets and their keys | taking back its account key, which takes back its tickets; the app's lock |

A day of status lifetime and three tickets of 20 kWh on a phone: once the phone is reported
lost, its tickets charge at most 60 kWh more, and only within that day, and only at stations
offline since before.

### 10.11 OCPP

OCPP has none of this. The reference implementation's OCPP 2.1 and 1.6 carry it in messages of
their own, the same in both, each with a right of its own:

| Message | From, to | What it carries |
|---|---|---|
| `SetTicketIssuers` | CSMS to station | `{"emsp", "issuers": [{"algorithm", "kid", "pem"}]}` |
| `SetTicketStatus` | CSMS to station | `{"emsp", "status"}`: the status list, the bytes the EMSP signed - raw over CBOR, Base64 in JSON |

The CSMS takes them from the EMSPs it is peered with over OCPI (§10.2), asks again within a
quarter of the status lifetime, and gives every newer list to its stations online.

The station reports a transaction started offline in **OCPP 2.1** as a `TransactionEvent` of
`Started`, with `offline = true`, the idToken `{"idToken": "<id>", "type": "ChargingTicket"}`
with the EMSP in its `additionalInfo` (`{"additionalIdToken": "DE*GDF", "type": "EMSP"}`), the
limits in `transactionInfo.transactionLimit`, and the ticket and the start request in its
`customData` - in this event alone, not in every update. Under **OCPP 1.6** the station
names the idTag `<emsp>*<id>` (§10.8), and carries the same evidence, the limits among it, in
the `customData` of its `StartTransaction`, which OCPP 1.6 does not know: the reference
implementation departs from it here as with the idTag. The CSMS answers its `StartTransaction` with
`Accepted` - a second start is a double use (§10.9) -, and its `Authorize` with `Accepted`, or
`Blocked` for a ticket already started on, elsewhere or here and ended; a transaction of the
same station that still runs on it does not count, for the ticket is shown again to stop it.
Both answers carry an `expiryDate` of now, so that the station does not keep the ticket in its
cache like a card; a card of a roaming partner stays a card.

### 10.12 The phone offline, the station online

The station gives its challenge and is shown the ticket and a start request of version 2 as if
it were offline (§10.5 to §10.7). It checks that the challenge is the one it just gave - nobody
else can - and hands both on to its CSMS. The CPO then asks the EMSP, with OCPI's real-time
authorization (2.2.1 or later), the ticket's id as the uid, and beside the location reference
what it was shown, each COSE_Sign in Base64, as `START_SESSION` carries them (§6.1):

```
POST …/tokens/3f2a91c04b7d4e18a6c2d0f9b1e87a55/authorize?type=APP_USER

{
  "location_id":     "LOC1",
  "evse_uids":       [ "E1" ],
  "charging_ticket": "<the ticket>",
  "start_request":   "<the start request, version 2>"
}
```

The two fields are not OCPI's. An EMSP that does not know them does not know the token either,
and answers as for every unknown token. Over a line of the reference implementation - WebSocket
or SSH - the message `AuthorizeToken` carries the same object in its `location`.

The id alone is not enough: every CPO the ticket was ever shown to knows it. The EMSP checks,
in this order:

1. The uid is the id of a ticket of its own, all 32 characters of it, and the type `APP_USER`;
   anything else is an unknown token (status code 2004).
2. It can tell which CPO asks, by its access token or its line.
3. The ticket was not taken back (`BLOCKED`), and is not over (`EXPIRED`).
4. The ticket sent is the one of that id, signed by its key and by the EMSP's ticket issuer.
5. The start request is of version 2, its `ticket` the SHA-256 of that ticket, signed by the
   ticket's key. Its `at` is told, not checked (§10.6).
6. The driver's account is let in. Where it is not, the answer is `BLOCKED`, and says no more:
   that is between the EMSP and its driver.
7. The `evse` of the start request is one of the CPO asking, at the location it asks about, and
   among the `evse_uids` where it names any.
8. The ticket's conditions hold there (§4.4).
9. **One ticket, one charge**: no charge was started on the ticket through the EMSP, at another
   station, or - as a session or a CDR told - at a station offline.

Whatever fails without a word of its own above is `NOT_ALLOWED`, and `info` says why. An
`ALLOWED` carries an `authorization_reference`; its token has the ticket's id as `uid` and
`contract_id`, the type `APP_USER` and the whitelist `NEVER`: it is good for this charge, and
never from a cache. The CPO names both in the session and the CDR.

The EMSP **writes the start down before it answers**, and allows nothing where it cannot. From
then on the ticket is good for that charge alone, and is not started through the EMSP either.
An answer can get lost, though, and a plug not hold: the same CPO that asks again for the same
EVSE gets the same `authorization_reference` - for the same start request until the charge is
over, for a new one of the holder as long as no session was reported. A charge that never
began uses the ticket up; the app has others.

The limits are the CPO's to enforce while charging, as after any start. Unlike a station
offline (§10.8), the EMSP does not require any: it decides with its own register before it, as
at a start of its own. Once the phone is online again, its app sees the session at the EMSP and
may stop it there (§6.2), the `start` of its stop request the SHA-256 of the start request of
version 2.

Where the EMSP cannot be reached, or does not know the two fields, a CPO may decide as a station
offline does (§10.8), with the same list, the same limits and the same risk (§10.10).

A **hub** between the two has to hand the two fields on as they came. One that drops them gets
`NOT_ALLOWED`, never a start.

---

## 11. Versions 1, 2 and 3

| Version | Conditions | Ticket key |
|---|---|---|
| 1 | none | P-256 |
| 2 | §4 | P-256 |
| 3 | §4 | any algorithm the EMSP accepts (§2.1) |

A ticket of version 1 that carries `conditions` is refused, and so is a ticket of version 1 or
2 whose key is not on P-256: an old reader would not know them, and they would not hold.

From now on, everything writes version 3 - the EMSP's pages and the apps alike. A request of
version 2 is signed where its key is of an algorithm the EMSP accepts, which is where it lists
ES256. An EMSP may still sign requests of version 1 while apps are being updated: the reference
implementation does so where `contracts.acceptTicketsV1` is true (the default for now), logs
each one, and refuses them where it is false. Requests of version 1 cannot meet required
conditions; where an EMSP requires any, they are refused anyhow.

A ticket that was signed stays good until it expires: starts read all three versions, and an
EMSP believes a ticket signed by any of its ticket issuers. Where it puts the composite first
and ES256 second, a ticket its issuer on P-256 signed before stays good.

---

## 12. Test vectors

The key of the first three is the public test key of RFC 6979, A.2.5 (P-256) - known to
everyone, so these tickets can never be good:

```
x = 60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
y = 7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
```

Common to all: `id` = `000102030405060708090A0B0C0D0E0F`, `emsp` = `"DE*GDF"`,
`nbf` = 2027-01-01T00:00:00Z (1798761600), `exp` = 2027-01-08T00:00:00Z (1799366400); `v` = 2
in the first three.

**1. Plain** - nothing more.

```
A761760262696450000102030405060708090A0B0C0D0E0F636578701A6B402700636B6579A4010220
0121582060FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB62258207903
FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299636E62661A6B36EC806374
79706E4368617267696E675469636B657464656D73706644452A474446
```

SHA-256 `8C43BA2F9C03CB50A45592A4869AE7CB7B64B915355E2AF7A3FB05B965E85AD0`

**2. Limits** - `kWh` 20, `minutes` 120.

```
A861760262696450000102030405060708090A0B0C0D0E0F636578701A6B402700636B6579A4010220
0121582060FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB62258207903
FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299636E62661A6B36EC806374
79706E4368617267696E675469636B657464656D73706644452A474446666C696D697473A2636B5768
14676D696E757465731878
```

SHA-256 `535775F9B99883666FA05F1071AE815CF180F791EF2AC954FB1A10BA0F109042`

**3. Conditions** - `kW` 11.5 (a half float), `kWh` 20, `minutes` 120; `current` AC,
`countries` DE and AT, `cpos` DE\*GEF, `evses` DE\*GEF\*E2\*1 and DE\*GEF\*E2\*2.

```
A961760262696450000102030405060708090A0B0C0D0E0F636578701A6B402700636B6579A4010220
0121582060FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB62258207903
FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299636E62661A6B36EC806374
79706E4368617267696E675469636B657464656D73706644452A474446666C696D697473A3626B57F9
49C0636B576814676D696E7574657318786A636F6E646974696F6E73A46463706F73816644452A4745
46656576736573826B44452A4745462A45322A316B44452A4745462A45322A326763757272656E7462
414369636F756E747269657382624445624154
```

SHA-256 `6FDC61CCC027A0AC7B81078C55E9B7033D9A753D0998594B66FDCC02F41CDED7`

The order of the keys shows the deterministic sorting: `v`, `id`, `exp`, `key`, `nbf`, `typ`,
`emsp`, `limits`, `conditions` in the payload; `kW`, `kWh`, `minutes` in the limits; `cpos`,
`evses`, `current`, `countries` in the conditions. The lists keep their order.

**4. Version 3, a composite key** - the third, with `v` = 3 and its key the composite of
ML-DSA-44 and Ed25519 whose private key is 64 zero bytes (the key of the COSE example of
`draft-ietf-jose-pq-composite-sigs`; known to everyone as well). Its public key is the
ML-DSA-44 key of the seed of 32 zero bytes, then the Ed25519 key of 32 zero bytes:

```
BA71F9F64E11BAEB58FA9C6FBB6E14E6 ... (1312 bytes) ... || 3B6A27BCCEB6A42D62A3A8D02A6F0D73653215771DE243A63AC048A18B59DA29
```

SHA-256 of the public key `B930F85DD9BE4A043A2886286E6DEC21CBDD88F8E9D9AA57075F2B7C8C08AD32`

The payload is 1544 bytes: the third vector with `61760362` for `v` and, for its key,

```
A3 01 07 03 38 39 20 59 05 40 <the 1344 bytes of the public key>
```

that is `{1: 7, 3: -58, -1: h'...'}`, its keys sorted by their encoding: `01`, `03`, `20`.
Everything else is the bytes of the third vector, unchanged.

SHA-256 `421C802B2D93F9D47388BC15648F350CD2490BEC0FD54FD892410030369B64D3`

**5. A status list** (§10.3) - of `emsp` `"DE*GDF"`, `iat` 2027-01-01T00:00:00Z (1798761600),
`exp` a day later (1798848000), two tickets taken back: `000102030405060708090A0B0C0D0E0F` and
`0F0E0D0C0B0A09080706050403020100`, in that order whatever order they were taken back in.

```
A6617601636578701A6B383E00636961741A6B36EC80637479706C5469636B657453746174757364656D7370
6644452A474446677265766F6B65648250000102030405060708090A0B0C0D0E0F500F0E0D0C0B0A0908
0706050403020100
```

SHA-256 `377E93274BEFFAA3656655797EA09B8060D8E8CA42E3668F41BF5BF5F8E507CE`

The reference implementation checks them in its browser code (`crypto/cose.test.ts`) and in
WWCP_CoreData, whose format the EMSP and a station read alike (`WWCP_Core_Tests/ChargingTickets`:
`TicketVectorTests`, and `TicketStatusListTests` for the fifth). The composite itself -
M', both halves, the key files and certificate requests - it checks against the vectors of RFC
10073 (`crypto/composite.test.ts`, and COSE.NET's `COSECompositeSignatureTests` and
`COSECompositeX509Tests`).

---

## 13. Open questions

- **More conditions.** Times of day, a tariff, a power class. Each would be a new key - and
  so, by §4.1, refused by every reader that does not know it yet. That is meant: a ticket
  that relies on a new condition does not charge where it is not understood. Whether a new
  condition needs version 4 or only an addition to this table is not decided.
- **The size of a composite ticket.** Some 6.5 KB do not fit into a QR code. Offline they go
  over NFC or BLE in full (§10.7); whether readers that take only short APDUs are fast enough
  in practice is to be measured.
- **ML-DSA-44 or more.** ML-DSA-44 is NIST's category 2; ML-DSA-65 (category 3) is the same
  composite with larger keys and signatures. Tickets live for days, not years: 44 was chosen
  for their size.
- **COSE algorithm -58** is requested, not registered. Until it is, an implementation should
  treat the number as provisional, and the reference implementation will follow the registry.
- **Passkeys.** A sign-in with WebAuthn would keep the key in the platform's authenticator -
  but authenticators sign with ES256 or Ed25519 alone today, so the account key stays in the
  app, and composite.
- **OCPP for a station offline.** The messages of §10.11, the idToken type `ChargingTicket`
  and the evidence in `customData` are the reference implementation's; they belong in OCPP
  itself. OCPP 1.6 has no `customData`, and its idTag of 20 characters no room for the id:
  the reference implementation departs from 1.6 on purpose in both - the idTag `<emsp>*<id>`
  of 39 characters (§10.8), and the evidence in the `customData` of `StartTransaction`
  (§10.11) - and gives a station of 1.6 the issuers and the list with the same two messages as
  2.1. Decided (Achim, 2026-12-07 and 2026-12-11); a CSMS that validates 1.6 strictly refuses
  both.
- **The phone offline, the station online** (§10.1, case 1): the CPO asks the EMSP over OCPI
  `POST tokens/{uid}/authorize`, the uid the ticket's id (§10.12). Decided (Achim,
  2026-12-30), and done in the reference implementation's EMSP; its CSMS does not ask yet. The
  two fields beside the location reference belong in OCPI itself.
- **OCPI for the status list.** A CPO asks the EMSP's API today; a module of OCPI - or the
  EMSP pushing a new list - would carry it over the peering that already authenticates both.
  Likewise the CDR: it has no field for the ticket and the start request.
- **A long list.** Every list holds every ticket taken back that is not over. Where that grows
  large, a list of what changed since the one before would be smaller - and a CSMS of ten
  thousand stations gives out 1.7 GB for each list of 170 KB.
- **One signature on the list.** A list signed by an issuer of each algorithm would let a
  station that checks ES256 alone start ES256 tickets offline. Not done: a station offline
  believes for long, and is to check the composite.
- **The CPO's root on a phone offline** (§10.5): the EMSP hands out the roots of the CPOs it
  peers with, read with the tickets and again with every status list (§10.2); a station
  the app cannot prove there and then is checked once the app is online again. Decided
  (Achim, 2026-12-11). OCPI carries no roots: the reference implementation's partner managers
  enter them; how OCPI itself might carry them is open.
- **A signed answer of the station** (§10.7): the station might sign its answer with its key,
  over the SHA-256 of the start request, as the holder's evidence beside the meter's.
- **Required conditions told in the ticket.** Today an app learns what is required from the
  EMSP's API. A CPO cannot tell from a ticket whether its conditions were the driver's choice
  or the EMSP's - and need not.

---

## 14. References

- RFC 8949: Concise Binary Object Representation (CBOR)
- RFC 9052, RFC 9053: CBOR Object Signing and Encryption (COSE)
- RFC 10073: Composite ML-DSA for use in X.509 Public Key Infrastructure
- `draft-ietf-jose-pq-composite-sigs`: PQ/T Hybrid Composite Signatures for JOSE and COSE (COSE
  algorithm -58)
- `draft-ietf-cose-dilithium`: ML-DSA for JOSE and COSE (the key type AKP)
- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
- RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 6979: Deterministic ECDSA, Appendix A.2.5 (the test key)
- OCPI 2.2.1 and 2.3.0: START_SESSION, STOP_SESSION, the authorization reference, CDRs
- OCPP 2.0.1 and 2.1: the idToken, the Local Authorization List, transactions started offline
- ISO/IEC 7816-4: APDUs, command and response chaining, GET RESPONSE; Android host card
  emulation
- ISO/IEC 7816-5: application identifiers, category F
- Bluetooth Core Specification: GATT, the ATT MTU, indications
- [Charging with a ticket shown at the station](https://github.com/OpenChargingCloud/Smartphone/blob/master/docs/ChargingWithATicketAtTheStation.md),
  the draft of the reference implementation's app
- [Roles and Rights of Connections](../SecureConnections/ConnectionRolesAndRights.md)
