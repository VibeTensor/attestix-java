package io.vibetensor.attestix;

import io.vibetensor.attestix.json.Json;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Not-before checks allow 60 seconds of clock skew: a token's nbf or a
 * credential's issuanceDate / validFrom up to 60 s ahead of the verifier clock
 * is accepted, anything further ahead is rejected.
 */
class ClockToleranceTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> root() throws Exception {
        try (InputStream in = ClockToleranceTest.class.getResourceAsStream("/vectors.json")) {
            return (Map<String, Object>) Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vector(Map<String, Object> root, String id) {
        for (Object v : (List<?>) root.get("vectors")) {
            Map<String, Object> vec = (Map<String, Object>) v;
            if (id.equals(vec.get("id"))) {
                return vec;
            }
        }
        throw new AssertionError("missing vector " + id);
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static DelegationResult chainAt(long now) throws Exception {
        Map<String, Object> root = root();
        Map<String, Object> input = (Map<String, Object>) vector(root, "ucan-chain-valid-001").get("input");
        return DelegationVerifier.verifyChain((String) input.get("parent_token"), (String) input.get("token"),
                hex((String) root.get("issuer_pubkey_raw_hex")), Instant.ofEpochSecond(now));
    }

    @SuppressWarnings("unchecked")
    private static VerificationResult credentialAt(Instant now, String validFrom) throws Exception {
        Map<String, Object> root = root();
        Map<String, Object> vc = new LinkedHashMap<>((Map<String, Object>) vector(root, "vc-valid-001").get("input"));
        if (validFrom != null) {
            vc.put("validFrom", validFrom);
        }
        return CredentialVerifier.verifyCredential(vc, hex((String) root.get("issuer_pubkey_raw_hex")), now);
    }

    private static final long NBF = 1767225600L; // nbf of both tokens in ucan-chain-valid-001
    private static final Instant ISSUED = OffsetDateTime.parse("2026-01-01T00:00:00+00:00").toInstant();

    @Test
    void toleranceIsSixtySeconds() {
        assertEquals(60L, DelegationVerifier.CLOCK_TOLERANCE_SECONDS);
    }

    @Test
    void nbfThirtySecondsAheadIsAccepted() throws Exception {
        assertTrue(chainAt(NBF - 30).verify());
    }

    @Test
    void nbfTwoMinutesAheadIsRejected() throws Exception {
        DelegationResult r = chainAt(NBF - 120);
        assertFalse(r.notExpired());
        assertFalse(r.verify());
    }

    @Test
    void issuanceDateThirtySecondsAheadIsAccepted() throws Exception {
        VerificationResult r = credentialAt(ISSUED.minusSeconds(30), null);
        assertTrue(r.notBefore());
        assertTrue(r.verify());
    }

    @Test
    void issuanceDateTwoMinutesAheadIsRejected() throws Exception {
        VerificationResult r = credentialAt(ISSUED.minusSeconds(120), null);
        assertTrue(r.signatureValid());
        assertFalse(r.notBefore());
        assertFalse(r.verify());
    }

    @Test
    void validFromThirtySecondsAheadIsAccepted() throws Exception {
        assertTrue(credentialAt(ISSUED, "2026-01-01T00:00:30+00:00").notBefore());
    }

    @Test
    void validFromTwoMinutesAheadIsRejected() throws Exception {
        VerificationResult r = credentialAt(ISSUED, "2026-01-01T00:02:00+00:00");
        assertFalse(r.notBefore());
        assertFalse(r.verify());
    }

    @Test
    void malformedNotBeforeDatesFailClosed() {
        for (String field : List.of("issuanceDate", "validFrom")) {
            for (Object bad : new Object[]{null, false, 123, "", "invalid"}) {
                Map<String, Object> vc = new LinkedHashMap<>();
                vc.put("proof", Map.of("proofValue", "invalid"));
                vc.put(field, bad);
                assertFalse(CredentialVerifier.verifyCredential(vc, new byte[32], Instant.now()).notBefore(),
                        field + "=" + bad);
            }
        }
    }

    @Test
    void missingNotBeforeDatesAreNotAFailure() {
        assertTrue(CredentialVerifier.verifyCredential(Map.of("proof", Map.of("proofValue", "AQ==")),
                new byte[32], Instant.now()).notBefore());
    }
}
