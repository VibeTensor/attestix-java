package io.vibetensor.attestix;

import io.vibetensor.attestix.crypto.Ed25519;
import io.vibetensor.attestix.json.Json;
import io.vibetensor.attestix.util.Base64Url;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Offline verifier for Attestix UCAN delegation chains.
 *
 * <p>Delegations are <b>EdDSA JWTs</b> (compact serialization), NOT JCS-signed.
 * The signed message is {@code base64url(header) + "." + base64url(payload)}
 * (unpadded, per the JWT spec). Only {@code alg=EdDSA} is accepted -
 * {@code alg:none} and any other algorithm are rejected.
 *
 * <p>Chain verification (mirrors {@code verify_delegation}):
 * <ol>
 *   <li>every JWT signature verifies under the server public key;</li>
 *   <li>no token is expired ({@code exp}) or used before its {@code nbf}
 *       (with {@link #CLOCK_TOLERANCE_SECONDS} of clock skew on {@code nbf} only);</li>
 *   <li>the {@code prf[]} ancestry is recursively verified, rejecting cycles
 *       (a repeated {@code jti});</li>
 *   <li>capability attenuation: at every link up to the root, the child
 *       {@code att} is a subset of its parent's (privilege escalation is rejected);</li>
 *   <li>the parent is in the child's {@code prf[]}, and at every link the
 *       child's {@code delegator} is the parent's {@code aud}.</li>
 * </ol>
 */
public final class DelegationVerifier {

    /**
     * Seconds a not-before time ({@code nbf}, and a credential's
     * {@code issuanceDate} / {@code validFrom}) may be ahead of the verifier
     * clock. Expiry gets no tolerance.
     */
    public static final long CLOCK_TOLERANCE_SECONDS = 60;

    private DelegationVerifier() {}

    /**
     * Verify a root-&gt;child delegation chain.
     *
     * @param parentToken  the parent (root) JWT compact token
     * @param childToken   the child JWT compact token (its {@code prf[]} contains the parent)
     * @param serverPublicKey the raw 32-byte Ed25519 server public key that signs all links
     * @param now          reference time for expiry checks
     */
    public static DelegationResult verifyChain(String parentToken, String childToken,
                                               byte[] serverPublicKey, Instant now) {
        boolean parentSig = verifyJwtSignature(parentToken, serverPublicKey);
        boolean childSig = verifyJwtSignature(childToken, serverPublicKey);

        Map<String, Object> parentPayload = decodePayload(parentToken);
        Map<String, Object> childPayload = decodePayload(childToken);

        boolean notExpired = notExpired(parentPayload, now) && notExpired(childPayload, now);

        // Recursively verify the child's prf[] ancestry (signatures + expiry + cycle-free).
        boolean chainValid = verifyProofChain(childPayload, serverPublicKey, now, new HashSet<>());

        Set<String> parentAtt = attSet(parentPayload);
        Set<String> childAtt = attSet(childPayload);
        boolean subset = parentAtt.containsAll(childAtt);

        String brokenLink = null;
        if (parentSig && childSig && chainValid) {
            // Only now is every prf entry known to be a signed, decodable token;
            // decoding unverified ones would throw on junk.
            subset = subset && narrowsAtEveryLink(childPayload);
            brokenLink = proofs(childPayload).contains(parentToken)
                    ? brokenLink(childPayload)
                    : "Broken chain: a listed parent is not in the child proof chain";
        }

        return new DelegationResult(
                parentSig && chainValid,
                childSig,
                subset,
                notExpired,
                brokenLink);
    }

    /** First break in delegator/audience continuity above {@code child}, or null. */
    private static String brokenLink(Map<String, Object> child) {
        Object delegator = child.get("delegator");
        for (Object token : proofs(child)) {
            Map<String, Object> parent = decodePayload((String) token);
            if (delegator == null || "".equals(delegator) || !delegator.equals(parent.get("aud"))) {
                return "Broken chain: delegator is not the parent's audience";
            }
            String above = brokenLink(parent);
            if (above != null) {
                return above;
            }
        }
        return null;
    }

    /** Whether every token above {@code child} grants a superset of its child's capabilities. */
    private static boolean narrowsAtEveryLink(Map<String, Object> child) {
        for (Object token : proofs(child)) {
            Map<String, Object> parent = decodePayload((String) token);
            if (!attSet(parent).containsAll(attSet(child)) || !narrowsAtEveryLink(parent)) {
                return false;
            }
        }
        return true;
    }

    private static List<?> proofs(Map<String, Object> payload) {
        Object prf = payload.get("prf");
        return prf instanceof List ? (List<?>) prf : List.of();
    }

    /** Verify a single JWT compact token's EdDSA signature. Rejects non-EdDSA algorithms. */
    public static boolean verifyJwtSignature(String token, byte[] publicKey) {
        if (token == null) {
            return false;
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            return false;
        }
        Map<String, Object> header;
        try {
            header = decodeJsonSegment(parts[0]);
        } catch (RuntimeException ex) {
            return false;
        }
        Object alg = header.get("alg");
        if (!"EdDSA".equals(alg)) {
            // Reject alg:none and everything that is not EdDSA.
            return false;
        }
        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] signature;
        try {
            signature = Base64Url.decode(parts[2]);
        } catch (RuntimeException ex) {
            return false;
        }
        try {
            return Ed25519.verify(publicKey, signingInput, signature);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    private static boolean verifyProofChain(Map<String, Object> payload, byte[] publicKey,
                                            Instant now, Set<String> seenJti) {
        Object jti = payload.get("jti");
        if (jti instanceof String) {
            if (!seenJti.add((String) jti)) {
                return false; // cycle: repeated jti
            }
        }
        Object prf = payload.get("prf");
        if (!(prf instanceof List)) {
            return true;
        }
        for (Object ancestorObj : (List<?>) prf) {
            if (!(ancestorObj instanceof String)) {
                return false;
            }
            String ancestorToken = (String) ancestorObj;
            if (!verifyJwtSignature(ancestorToken, publicKey)) {
                return false;
            }
            Map<String, Object> ancestorPayload = decodePayload(ancestorToken);
            if (!notExpired(ancestorPayload, now)) {
                return false;
            }
            if (!verifyProofChain(ancestorPayload, publicKey, now, seenJti)) {
                return false;
            }
        }
        return true;
    }

    /** {@code nbf <= now + CLOCK_TOLERANCE_SECONDS} and {@code now < exp} (no tolerance on exp). */
    private static boolean notExpired(Map<String, Object> payload, Instant now) {
        Object exp = payload.get("exp");
        Object nbf = payload.get("nbf");
        if (nbf != null && ((Number) nbf).doubleValue() > now.getEpochSecond() + CLOCK_TOLERANCE_SECONDS) {
            return false;
        }
        return exp == null || now.getEpochSecond() < Math.floor(((Number) exp).doubleValue());
    }

    private static Set<String> attSet(Map<String, Object> payload) {
        Set<String> result = new LinkedHashSet<>();
        Object att = payload.get("att");
        if (att instanceof List) {
            for (Object cap : (List<?>) att) {
                if (cap instanceof String) {
                    result.add((String) cap);
                } else {
                    result.add(String.valueOf(cap));
                }
            }
        }
        return result;
    }

    static Map<String, Object> decodePayload(String token) {
        String[] parts = token.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Malformed JWT");
        }
        Map<String, Object> claims = decodeJsonSegment(parts[1]);
        checkClaims(claims);
        return claims;
    }

    /** Refuse claims of the wrong type, which would otherwise read as absent. */
    private static void checkClaims(Map<String, Object> claims) {
        for (String name : List.of("iss", "aud", "sub", "delegator", "jti")) {
            if (claims.containsKey(name) && !(claims.get(name) instanceof String)) {
                throw new IllegalArgumentException(name + " is not a string");
            }
        }
        for (String name : List.of("exp", "nbf", "iat")) {
            Object value = claims.get(name);
            if (claims.containsKey(name) && !(value instanceof Number
                    && Double.isFinite(((Number) value).doubleValue()))) {
                throw new IllegalArgumentException(name + " is not a number");
            }
        }
        for (String name : List.of("att", "prf")) {
            Object value = claims.get(name);
            if (claims.containsKey(name) && !(value instanceof List
                    && ((List<?>) value).stream().allMatch(String.class::isInstance))) {
                throw new IllegalArgumentException(name + " is not a list of strings");
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> decodeJsonSegment(String segment) {
        byte[] bytes = Base64Url.decode(segment);
        Object parsed = Json.parse(new String(bytes, StandardCharsets.UTF_8));
        if (!(parsed instanceof Map)) {
            throw new IllegalArgumentException("JWT segment is not a JSON object");
        }
        return (Map<String, Object>) parsed;
    }
}
