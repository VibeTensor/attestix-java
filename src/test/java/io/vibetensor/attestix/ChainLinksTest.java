package io.vibetensor.attestix;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.vibetensor.attestix.json.Json;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

class ChainLinksTest {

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
        return tests;
    }
}
