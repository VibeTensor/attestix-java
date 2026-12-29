package io.vibetensor.attestix;

import io.vibetensor.attestix.crypto.Ed25519;
import io.vibetensor.attestix.json.Json;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Runs the shared Ed25519 key and signature policy vectors, copied verbatim from
 * the foundation repo at {@code VibeTensor/attestix:spec/verify/ed25519-policy/}
 * (see testdata/ed25519-policy/README.md for format, sources and licences).
 */
class Ed25519PolicyVectorsTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> loadVectors() throws Exception {
        try (InputStream in = Ed25519PolicyVectorsTest.class.getResourceAsStream("/ed25519-policy/vectors.json")) {
            assertNotNull(in, "ed25519-policy/vectors.json must be on the test classpath");
            return (Map<String, Object>) Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @TestFactory
    List<DynamicTest> ed25519PolicyVectors() throws Exception {
        Map<String, Object> root = loadVectors();
        List<?> vectors = (List<?>) root.get("vectors");
        assertEquals(((Number) root.get("vector_count")).intValue(), vectors.size(), "vector_count mismatch");
        Instant now = OffsetDateTime.parse((String) root.get("now_reference")).toInstant();

        List<DynamicTest> tests = new ArrayList<>();
        for (Object vObj : vectors) {
            @SuppressWarnings("unchecked")
            Map<String, Object> vec = (Map<String, Object>) vObj;
            tests.add(DynamicTest.dynamicTest(vec.get("id") + " [" + vec.get("kind") + "]", () -> runVector(vec, now)));
        }
        return tests;
    }

    @SuppressWarnings("unchecked")
    private void runVector(Map<String, Object> vec, Instant now) {
        Map<String, Object> input = (Map<String, Object>) vec.get("input");
        Map<String, Object> expected = (Map<String, Object>) vec.get("expected");
        switch ((String) vec.get("kind")) {
            case "verify_credential": {
                // A refused issuer did:key is an error: the signature is not valid.
                Object issuer = input.get("issuer");
                String did = (String) (issuer instanceof Map ? ((Map<String, Object>) issuer).get("id") : issuer);
                boolean signatureValid;
                boolean verify;
                try {
                    VerificationResult r = CredentialVerifier.verifyCredential(input, DidKey.decode(did), now);
                    signatureValid = r.signatureValid();
                    verify = r.verify();
                } catch (IllegalArgumentException ex) {
                    signatureValid = false;
                    verify = false;
                }
                assertEquals(expected.get("signature_valid"), signatureValid, "signature_valid mismatch");
                assertEquals(expected.get("verify"), verify, "verify mismatch");
                break;
            }
            case "did_key_refused": {
                String did = (String) input.get("did");
                IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> DidKey.decode(did),
                        "DidKey.decode must refuse " + did);
                String reason = (String) expected.get("reason");
                assertTrue(String.valueOf(ex.getMessage()).contains(reason),
                        "refusal message '" + ex.getMessage() + "' must contain '" + reason + "'");
                break;
            }
            case "did_key_decode":
                assertEquals(expected.get("pubkey_raw_hex"), bytesToHex(DidKey.decode((String) input.get("did"))),
                        "pubkey_raw_hex mismatch");
                break;
            case "ed25519_verify": {
                boolean valid;
                try {
                    valid = Ed25519.verify(hexToBytes((String) input.get("pubkey_hex")),
                            hexToBytes((String) input.get("msg_hex")), hexToBytes((String) input.get("sig_hex")));
                } catch (IllegalArgumentException ex) {
                    valid = false; // key refused with an error
                }
                assertEquals(expected.get("valid"), valid, "ed25519 verify verdict mismatch");
                break;
            }
            default:
                fail("Unknown vector kind: " + vec.get("kind"));
        }
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            out[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
        }
        return out;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
