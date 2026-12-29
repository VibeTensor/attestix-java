package io.vibetensor.attestix.crypto;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Set;

/**
 * Ed25519 (RFC 8032) signature verification, backed by BouncyCastle's pure-Java,
 * deterministic implementation (no JCA provider registration required).
 *
 * <p>The policy is the one every Attestix SDK applies (shared vectors in
 * testdata/ed25519-policy): strict RFC 8032, cofactorless, refusing small-order
 * or non-canonical A and R and S &gt;= L.
 */
public final class Ed25519 {

    /** Length in bytes of a raw Ed25519 public key. */
    public static final int PUBLIC_KEY_LENGTH = 32;
    /** Length in bytes of an Ed25519 signature. */
    public static final int SIGNATURE_LENGTH = 64;

    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L =
            BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D =
            BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
    private static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final BigInteger ORDER8_Y =
            new BigInteger("2707385501144840649318225287225658788936804267575313519463743609750303402022");
    // y of the 8 small-order points: 0 and p-1 (orders 4 and 2), 1 (the identity)
    // and the order-8 pair. The x sign bit does not matter.
    private static final Set<BigInteger> SMALL_ORDER_Y =
            Set.of(BigInteger.ZERO, BigInteger.ONE, P.subtract(BigInteger.ONE), ORDER8_Y, P.subtract(ORDER8_Y));
    private static final BigInteger BASE_Y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P);
    private static final BigInteger[] BASE = {recoverX(BASE_Y, false), BASE_Y};

    private Ed25519() {}

    /**
     * Why an encoded Ed25519 point (a public key or a signature's R) must be
     * refused, or null. A small-order key signs for nobody, since anyone can make
     * signatures that verify under it, and a non-canonical encoding (y &gt;= p)
     * aliases another point.
     */
    public static String pointProblem(byte[] encoded) {
        if (encoded == null || encoded.length != PUBLIC_KEY_LENGTH) {
            return "Ed25519 point must be 32 bytes";
        }
        BigInteger y = littleEndian(encoded, 0, 32).clearBit(255);
        if (y.compareTo(P) >= 0) {
            return "non-canonical Ed25519 point encoding";
        }
        if (SMALL_ORDER_Y.contains(y)) {
            return "small-order Ed25519 point";
        }
        return null;
    }

    /**
     * Verify an Ed25519 signature.
     *
     * @param rawPublicKey the 32-byte raw public key
     * @param message      the signed message bytes
     * @param signature    the 64-byte signature
     * @return true iff the signature is valid for the message under the key
     */
    public static boolean verify(byte[] rawPublicKey, byte[] message, byte[] signature) {
        if (rawPublicKey == null || rawPublicKey.length != PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("Ed25519 public key must be 32 bytes");
        }
        if (signature == null || signature.length != SIGNATURE_LENGTH) {
            return false;
        }
        byte[] r = Arrays.copyOfRange(signature, 0, 32);
        BigInteger s = littleEndian(signature, 32, 64);
        if (pointProblem(rawPublicKey) != null || pointProblem(r) != null || s.compareTo(L) >= 0) {
            return false;
        }
        Ed25519PublicKeyParameters pub = new Ed25519PublicKeyParameters(rawPublicKey, 0);
        Ed25519Signer verifier = new Ed25519Signer();
        verifier.init(false, pub);
        verifier.update(message, 0, message.length);
        if (!verifier.verifySignature(signature)) {
            return false;
        }
        // BouncyCastle checks the cofactored equation. Also require the
        // cofactorless one, R = [S]B - [k]A, as ed25519-dalek verify_strict, Go
        // and libsodium do, so no Attestix SDK accepts a mixed-order signature
        // another refuses.
        BigInteger[] a = decodePoint(rawPublicKey);
        if (a == null) {
            return false;
        }
        BigInteger k = littleEndian(sha512(r, rawPublicKey, message), 0, 64).mod(L);
        BigInteger[] minusKA = mul(a, k);
        minusKA[0] = P.subtract(minusKA[0]).mod(P);
        return Arrays.equals(encodePoint(add(mul(BASE, s), minusKA)), r);
    }

    // ponytail: affine BigInteger arithmetic, one inversion per add (a few ms per
    // verify); move to extended coordinates if verification gets hot.
    private static BigInteger[] add(BigInteger[] p1, BigInteger[] p2) {
        BigInteger xx = p1[0].multiply(p2[0]);
        BigInteger yy = p1[1].multiply(p2[1]);
        BigInteger t = D.multiply(xx).mod(P).multiply(yy).mod(P);
        BigInteger x = p1[0].multiply(p2[1]).add(p1[1].multiply(p2[0]))
                .multiply(BigInteger.ONE.add(t).modInverse(P)).mod(P);
        BigInteger y = yy.add(xx).multiply(BigInteger.ONE.subtract(t).mod(P).modInverse(P)).mod(P);
        return new BigInteger[] {x, y};
    }

    private static BigInteger[] mul(BigInteger[] pt, BigInteger n) {
        BigInteger[] acc = {BigInteger.ZERO, BigInteger.ONE};
        for (int i = n.bitLength() - 1; i >= 0; i--) {
            acc = add(acc, acc);
            if (n.testBit(i)) {
                acc = add(acc, pt);
            }
        }
        return acc;
    }

    private static BigInteger recoverX(BigInteger y, boolean odd) {
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger x2 = y2.subtract(BigInteger.ONE).multiply(D.multiply(y2).add(BigInteger.ONE).modInverse(P)).mod(P);
        BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        if (!x.multiply(x).subtract(x2).mod(P).equals(BigInteger.ZERO)) {
            x = x.multiply(SQRT_M1).mod(P);
        }
        if (!x.multiply(x).subtract(x2).mod(P).equals(BigInteger.ZERO) || (x.signum() == 0 && odd)) {
            return null;
        }
        return x.testBit(0) == odd ? x : P.subtract(x);
    }

    private static BigInteger[] decodePoint(byte[] enc) {
        BigInteger y = littleEndian(enc, 0, 32).clearBit(255);
        BigInteger x = recoverX(y, (enc[31] & 0x80) != 0);
        return x == null ? null : new BigInteger[] {x, y};
    }

    private static byte[] encodePoint(BigInteger[] pt) {
        byte[] be = pt[1].toByteArray();
        byte[] out = new byte[32];
        for (int i = 0; i < 32 && i < be.length; i++) {
            out[i] = be[be.length - 1 - i];
        }
        if (pt[0].testBit(0)) {
            out[31] |= (byte) 0x80;
        }
        return out;
    }

    private static BigInteger littleEndian(byte[] b, int from, int to) {
        byte[] be = new byte[to - from];
        for (int i = 0; i < be.length; i++) {
            be[i] = b[to - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            for (byte[] part : parts) {
                md.update(part);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 unavailable", e);
        }
    }
}
