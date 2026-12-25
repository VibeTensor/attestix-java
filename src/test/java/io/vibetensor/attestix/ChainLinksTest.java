package io.vibetensor.attestix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.vibetensor.attestix.json.Json;
import io.vibetensor.attestix.json.JsonException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class ChainLinksTest {

    @Test
    void repeatedKeysAreRefused() {
        assertThrows(JsonException.class, () -> Json.parse("{\"a\":1,\"\\u0061\":null}"));
        assertThrows(JsonException.class, () -> Json.parse("{\"a\":null,\"a\":1}"));
    }

    @Test
    void deepNestingIsRefused() {
        assertThrows(JsonException.class, () -> Json.parse("[".repeat(100_000)));
        assertThrows(JsonException.class, () -> Attestix.verifyCredential("{\"a\":".repeat(100_000), new byte[32], Instant.now()));
    }

    @TestFactory
    List<DynamicTest> delegationChainLinks() throws Exception {
        Map<?, ?> doc;
        try (InputStream in = getClass().getResourceAsStream("/chain-links.json")) {
            doc = (Map<?, ?>) Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
        byte[] signed = new BigInteger((String) doc.get("pubkey_raw_hex"), 16).toByteArray();
        byte[] key = new byte[32];
        int n = Math.min(32, signed.length);
        System.arraycopy(signed, signed.length - n, key, 32 - n, n);
        Instant now = Instant.ofEpochSecond(((Number) doc.get("now")).longValue());

        List<DynamicTest> tests = new ArrayList<>();
        for (Object o : (List<?>) doc.get("cases")) {
            Map<?, ?> c = (Map<?, ?>) o;
            List<?> chain = (List<?>) c.get("chain");
            tests.add(DynamicTest.dynamicTest((String) c.get("name"), () -> {
                DelegationResult result = Attestix.verifyDelegationChain(
                        (String) chain.get(chain.size() - 2), (String) chain.get(chain.size() - 1), key, now);
                assertEquals(c.get("reason") == null, result.verify());
                assertEquals(c.get("reason"), result.brokenLink());
            }));
        }
        for (Object o : (List<?>) doc.get("malformed")) {
            Map<?, ?> c = (Map<?, ?>) o;
            List<?> chain = (List<?>) c.get("chain");
            tests.add(DynamicTest.dynamicTest("malformed: " + c.get("name"), () -> {
                boolean verified;
                try {
                    verified = Attestix.verifyDelegationChain(
                            (String) chain.get(chain.size() - 2), (String) chain.get(chain.size() - 1), key, now).verify();
                } catch (RuntimeException refused) {
                    verified = false;
                }
                assertEquals(c.get("valid"), verified);
            }));
        }
        return tests;
    }
}
