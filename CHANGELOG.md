# Changelog

## [0.4.5] - RELEASE_DATE

### Security

- Ed25519 verification now follows the strict policy shared by all Attestix SDKs, and `DidKey.decode` refuses small-order and non-canonical keys.

## [0.4.4] - 2026-12-28

### Verification

- Delegation chains: capabilities must narrow at every link up to the root.
  Before, only the given parent and child were compared.
- Delegation chains: reject a token whose `nbf` is more than 60 seconds later
  than `now`, for every token up to the root. `exp` gets no tolerance. The
  tolerance is `DelegationVerifier.CLOCK_TOLERANCE_SECONDS`.
- Credentials: reject an `issuanceDate` or `validFrom` more than 60 seconds
  later than `now`, reported by the new `VerificationResult.notBefore()`. A
  missing date is no failure. Before, a credential issued in the future passed.
- Delegation chains: a token whose signature fails, or whose `prf` holds an
  entry that is not a decodable token, gives an invalid result again instead
  of throwing. Capabilities above the parent are compared only after every
  signature verifies.

## [0.4.3] - 2026-12-27

### Verification

- Delegation chains: reject a child whose `delegator` is not the audience of its
  parent, at every link of the proof chain.
- Delegation chains: reject a parent token that is not in the child's `prf`.
- Add `DelegationResult.brokenLink()`, which names the broken link.
- Throw `JsonException` for JSON that repeats a key or nests more than 127 levels
  deep, in credentials and tokens. Deep nesting caused a `StackOverflowError`.
- Delegation tokens: throw for a claim of the wrong type, and accept a
  fractional `exp`.

## [0.4.2] - 2026-10-12

Includes the verification fixes merged after 0.4.1; earlier artifacts remain
unchanged.

### Verification

- Reject distinct keys that collide after NFC normalization.
- Treat canonicalization failures and malformed pinned keys as invalid
  signatures; reject malformed present credential expiry values.
- Update Bouncy Castle bcprov-jdk18on to 1.86.

### Documentation

- Explain caller-pinned issuer trust, input exceptions, offline revocation, and
  the explicit pair versus recursive delegation checks.
- Document JDK 17 builds, Java 11 output, and bounded canonical numeric support.
