package io.vibetensor.attestix;

/**
 * Structured result of verifying a W3C Verifiable Credential.
 *
 * <p>{@link #verify()} is the AND of {@link #signatureValid()},
 * {@link #notExpired()}, {@link #notRevoked()} and {@link #notBefore()} - and
 * additionally requires {@link #structureValid()}.
 */
public final class VerificationResult {

    private final boolean signatureValid;
    private final boolean notExpired;
    private final boolean notRevoked;
    private final boolean structureValid;
    private final boolean notBefore;

    /**
     * Kept for binary compatibility with 0.4.3 callers; {@code notBefore} is
     * true. The verifier itself always uses the five-argument form.
     */
    public VerificationResult(boolean signatureValid, boolean notExpired,
                              boolean notRevoked, boolean structureValid) {
        this(signatureValid, notExpired, notRevoked, structureValid, true);
    }

    public VerificationResult(boolean signatureValid, boolean notExpired,
                              boolean notRevoked, boolean structureValid, boolean notBefore) {
        this.signatureValid = signatureValid;
        this.notExpired = notExpired;
        this.notRevoked = notRevoked;
        this.structureValid = structureValid;
        this.notBefore = notBefore;
    }

    public boolean signatureValid() {
        return signatureValid;
    }

    public boolean notExpired() {
        return notExpired;
    }

    public boolean notRevoked() {
        return notRevoked;
    }

    public boolean structureValid() {
        return structureValid;
    }

    /**
     * True when {@code issuanceDate} and {@code validFrom}, where present, are no
     * more than {@link DelegationVerifier#CLOCK_TOLERANCE_SECONDS} ahead of the
     * verification time.
     */
    public boolean notBefore() {
        return notBefore;
    }

    /** Overall verdict: signature valid AND not expired AND not revoked AND structurally valid AND not before its validity. */
    public boolean verify() {
        return signatureValid && notExpired && notRevoked && structureValid && notBefore;
    }

    @Override
    public String toString() {
        return "VerificationResult{signatureValid=" + signatureValid
                + ", notExpired=" + notExpired
                + ", notRevoked=" + notRevoked
                + ", structureValid=" + structureValid
                + ", notBefore=" + notBefore
                + ", verify=" + verify() + '}';
    }
}
