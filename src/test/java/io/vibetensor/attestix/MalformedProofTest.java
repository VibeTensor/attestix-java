package io.vibetensor.attestix;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * A token whose signature does not verify must give an ordinary invalid
 * result, whatever its {@code prf} holds. 0.4.3 returned false here.
 */
class MalformedProofTest {

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String unsigned(String prfJson) {
        return b64("{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}") + "."
                + b64("{\"jti\":\"c\",\"att\":[\"read\"],\"prf\":" + prfJson + "}") + ".AAAA";
    }

    private static void assertInvalid(String prfJson) {
        String parent = b64("{\"alg\":\"EdDSA\"}") + "." + b64("{\"jti\":\"p\",\"att\":[\"read\"]}") + ".AAAA";
        DelegationResult r = assertDoesNotThrow(() ->
                DelegationVerifier.verifyChain(parent, unsigned(prfJson), new byte[32], Instant.now()), prfJson);
        assertFalse(r.verify(), prfJson);
    }

    @Test
    void garbageProofEntryIsInvalidNotAnException() {
        assertInvalid("[\"garbage\"]");
    }

    @Test
    void threePartGarbageProofEntryIsInvalidNotAnException() {
        assertInvalid("[\"x.y.z\"]");
    }

    @Test
    void undecodablePayloadInProofEntryIsInvalidNotAnException() {
        assertInvalid("[\"" + b64("{\"alg\":\"EdDSA\"}") + ".%%%.AAAA\"]");
    }
}
