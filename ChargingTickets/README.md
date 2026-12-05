# Charging Tickets: Charging on an EMSP's Word, Without Saying Who

**Version 0.1, Draft**, 2026-12-05
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) · [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers) · reference implementation: [OpenChargingCloud/EMSP](https://github.com/OpenChargingCloud/EMSP) (issuer, starts and stops, the browser's side), CBOR and COSE of [Vanaheimr/Styx](https://github.com/Vanaheimr/Styx)

A charging ticket says that whoever holds a key may charge - between two moments, within
limits, under conditions - on the word of the e-mobility service provider (EMSP) that signed
it. It does not say who that is. A charge point operator (CPO) who believes the EMSP's ticket
issuer believes the ticket, and lets whoever proves to hold its key charge; the EMSP alone
knows whose ticket it was, for billing the charge and for stopping a ticket that is misused.

This paper specifies the format of a ticket (version 2, with **conditions**; version 1 for
history), how a driver asks for one, how the holder starts and stops a charge with it, and
what each side checks. It ends with test vectors that any implementation can check itself
against byte for byte.

State of the code described: EMSP c8454f6 (pinned in EMSPCLI e301e59).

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
9. [Version 1, and the way to version 2](#9-version-1-and-the-way-to-version-2)
10. [Test vectors](#10-test-vectors)
11. [Open questions](#11-open-questions)
12. [References](#12-references)

---

## 0. Summary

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
- Everything is written in version 2 from now on. An EMSP may accept requests of version 1 for
  a transition, behind a switch.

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
| **Ticket issuer key** | the EMSP's | its certificate is what a CPO trusts | "this EMSP vouches for this ticket" |

All of them are ECDSA keys on P-256, signing with ES256. The account key's certificate is
X.509 (the EMSP's own business: nobody else sees it). The ticket key goes into the ticket as a
COSE_Key: `{1: 2, -1: 1, -2: h'x', -3: h'y'}` (kty EC2, crv P-256, x and y as 32 bytes each).

Keys are named in a signature's protected header (`4: kid`): the ticket key as `"ticket"` - it
needs no other name, the key is in the payload -, every other key as the SHA-256 of its
certificate.

---

## 3. The ticket

### 3.1 The payload

```
{
  "typ":        "ChargingTicket",
  "v":          2,
  "id":         h'16 random bytes',
  "emsp":       "DE*GDF",
  "key":        { 1: 2, -1: 1, -2: h'x', -3: h'y' },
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
| `v` | unsigned | yes | `2`; `1` for a ticket of version 1 (§9) |
| `id` | bytes (16) | yes | chosen at random by the driver's app; unique at the EMSP |
| `emsp` | text | yes | the EMSP as its party: country code, `*`, party id |
| `key` | COSE_Key | yes | the ticket's public key |
| `nbf` | unsigned | yes | from when, in seconds since 1970 |
| `exp` | unsigned | yes | until when |
| `limits` | map | no | each optional: `kW` (the most power), `minutes` (the longest a charge may take), `kWh` (the most energy); each above 0 |
| `conditions` | map | no | §4; version 2 alone |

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
from the browser is still checked right; the test vectors (§10) are there so that it writes
the same.

### 3.3 The signatures

A ticket as the EMSP answers it is a COSE_Sign with two signatures:

1. the ticket key's: protected header `{1: -7, 4: "ticket"}`;
2. the ticket issuer's: protected header `{1: -7, 4: SHA-256 of its certificate}`.

The payload and the body's protected header are the bytes of the request (§5), unchanged.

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
2. It signs it twice with ES256: with the ticket key (`4: "ticket"`), which shows that it
   holds it, and with one of the driver's account keys (`4:` the SHA-256 of its certificate),
   which shows whose it is.
3. It sends it: `POST /api/v1/tickets` with `{"request": "<base64>"}`, or the COSE_Sign as
   `application/cose`.

The EMSP checks

- the payload: version, `typ`, every field, the conditions (§4.1);
- that the ticket is for this EMSP, not over, begins no more than five minutes in the past,
  and is good for 30 days at the most - less, where the account is held to less;
- that its id was never seen;
- the account's limits and required conditions (§4.3), and that the account is let in;
- both signatures: the ticket key's against the key in the payload, the account key's against
  an account certificate of the account that asks, good at that moment.

It takes the account's signature off, signs with its ticket issuer, keeps whose the ticket is
and which account key asked, and answers with the ticket (§3.3).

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

The EMSP checks the ticket (its own issuer's signature, issued to whoever asks, good now), the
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

The start and stop requests stay at version 1: version 2 of the ticket changes nothing in them.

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
- The EMSP knows everything: whose ticket, which account key asked, where it charged. It tells
  nobody else.

---

## 9. Version 1, and the way to version 2

Version 1 is version 2 without `conditions`, `"v": 1`. A ticket of version 1 that carries
`conditions` is refused: an old reader would not know them, and they would not hold.

From now on, everything writes version 2 - the EMSP's pages and the apps alike. An EMSP may
still sign requests of version 1 while apps are being updated: the reference implementation
does so where `contracts.acceptTicketsV1` is true (the default for now), logs each one, and
refuses them where it is false. Requests of version 1 cannot meet required conditions; where
an EMSP requires any, they are refused anyhow.

A ticket of version 1 that was signed stays good until it expires: starts read both.

---

## 10. Test vectors

The key of all three is the public test key of RFC 6979, A.2.5 (P-256) - known to everyone,
so these tickets can never be good:

```
x = 60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
y = 7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
```

Common to all: `id` = `000102030405060708090A0B0C0D0E0F`, `emsp` = `"DE*GDF"`,
`nbf` = 2027-01-01T00:00:00Z (1798761600), `exp` = 2027-01-08T00:00:00Z (1799366400), `v` = 2.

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

The reference implementation checks them in its browser code (`crypto/cose.test.ts`) and in
its server (`TicketVectorTests`).

---

## 11. Open questions

- **More conditions.** Times of day, a tariff, a power class. Each would be a new key - and
  so, by §4.1, refused by every reader that does not know it yet. That is meant: a ticket
  that relies on a new condition does not charge where it is not understood. Whether a new
  condition needs version 3 or only an addition to this table is not decided.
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
- RFC 6979: Deterministic ECDSA, Appendix A.2.5 (the test key)
- OCPI 2.2.1 and 2.3.0: START_SESSION, STOP_SESSION, the authorization reference
- [Roles and Rights of Connections](../ConnectionRolesAndRights/README.md)
