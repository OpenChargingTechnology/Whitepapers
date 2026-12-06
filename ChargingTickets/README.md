# Charging Tickets: Charging on an EMSP's Word, Without Saying Who

**Version 0.2, Draft**, 2026-12-05
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementation: [OpenChargingCloud/EMSP](https://github.com/OpenChargingCloud/EMSP) (issuer, starts and stops, the browser's side), CBOR and COSE of [Vanaheimr/Styx](https://github.com/Vanaheimr/Styx)

A charging ticket says that whoever holds a key may charge - between two moments, within
limits, under conditions - on the word of the e-mobility service provider (EMSP) that signed
it. It does not say who that is. A charge point operator (CPO) who believes the EMSP's ticket
issuer believes the ticket, and lets whoever proves to hold its key charge; the EMSP alone
knows whose ticket it was, for billing the charge and for stopping a ticket that is misused.

This paper specifies the format of a ticket (version 3, its key of any **signature
algorithm** the EMSP accepts - by default the composite of **ML-DSA-44 and Ed25519**, which a
quantum computer does not break alone; versions 2 and 1 for history), how a driver asks for
one, how the holder starts and stops a charge with it, how an account key signs its driver
in without a password, and what each side checks. It ends with test vectors that any
implementation can check itself against byte for byte.

State of the code described: EMSP 94d85db and Styx a6be9f3 (pinned in EMSPCLI 940f213).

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
10. [Versions 1, 2 and 3](#10-versions-1-2-and-3)
11. [Test vectors](#11-test-vectors)
12. [Open questions](#12-open-questions)
13. [References](#13-references)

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
| `v` | unsigned | yes | `3`; `2` or `1` for a ticket of those versions (§10) |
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
from the browser is still checked right; the test vectors (§11) are there so that it writes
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
- that the ticket is for this EMSP, not over, begins no more than five minutes in the past,
  and is good for 30 days at the most - less, where the account is held to less;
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
them. They are signed with the ticket key's algorithm, and countersigned with the issuer's.

### 6.3 The token

The token is good while the ticket is, at the EVSE of its start alone, for the CPO it went to;
a real-time authorization of it anywhere else is NOT_ALLOWED. It is blocked once the session
is over.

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

## 10. Versions 1, 2 and 3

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

## 11. Test vectors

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

The reference implementation checks them in its browser code (`crypto/cose.test.ts`) and in
its server (`TicketVectorTests`). The composite itself - M', both halves, the key files and
certificate requests - it checks against the vectors of RFC 10073 (`crypto/composite.test.ts`,
and Styx's `COSECompositeSignatureTests` and `COSECompositeX509Tests`).

---

## 11. Open questions

- **More conditions.** Times of day, a tariff, a power class. Each would be a new key - and
  so, by §4.1, refused by every reader that does not know it yet. That is meant: a ticket
  that relies on a new condition does not charge where it is not understood. Whether a new
  condition needs version 4 or only an addition to this table is not decided.
- **The size of a composite ticket.** Some 6.5 KB do not fit into one QR code (2953 bytes at
  the most) nor into most NFC tags. A station that reads tickets offline needs another way:
  a ticket fetched by its hash, a ticket of ES256 beside it for that path, or a signature
  that is smaller - none is decided.
- **ML-DSA-44 or more.** ML-DSA-44 is NIST's category 2; ML-DSA-65 (category 3) is the same
  composite with larger keys and signatures. Tickets live for days, not years: 44 was chosen
  for their size.
- **COSE algorithm -58** is requested, not registered. Until it is, an implementation should
  treat the number as provisional, and the reference implementation will follow the registry.
- **Passkeys.** A sign-in with WebAuthn would keep the key in the platform's authenticator -
  but authenticators sign with ES256 or Ed25519 alone today, so the account key stays in the
  app, and composite.
- **Start and stop requests offline.** A station that checks tickets itself, without asking
  the EMSP, needs the same checks (§7); how it reports the charge afterwards is the subject of
  another paper.
- **Required conditions told in the ticket.** Today an app learns what is required from the
  EMSP's API. A CPO cannot tell from a ticket whether its conditions were the driver's choice
  or the EMSP's - and need not.

---

## 12. References

- RFC 8949: Concise Binary Object Representation (CBOR)
- RFC 9052, RFC 9053: CBOR Object Signing and Encryption (COSE)
- RFC 10073: Composite ML-DSA for use in X.509 Public Key Infrastructure
- `draft-ietf-jose-pq-composite-sigs`: PQ/T Hybrid Composite Signatures for JOSE and COSE (COSE
  algorithm -58)
- `draft-ietf-cose-dilithium`: ML-DSA for JOSE and COSE (the key type AKP)
- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)
- RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 6979: Deterministic ECDSA, Appendix A.2.5 (the test key)
- OCPI 2.2.1 and 2.3.0: START_SESSION, STOP_SESSION, the authorization reference
- [Roles and Rights of Connections](../ConnectionRolesAndRights/README.md)
