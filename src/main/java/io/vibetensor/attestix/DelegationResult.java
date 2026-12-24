package io.vibetensor.attestix;

/** Structured result of verifying a UCAN delegation chain. */
public final class DelegationResult {

    private final boolean parentSignatureValid;
    private final boolean childSignatureValid;
    private final boolean attenuationIsSubset;
    private final boolean notExpired;
    private final String brokenLink;

    public DelegationResult(boolean parentSignatureValid, boolean childSignatureValid,
                            boolean attenuationIsSubset, boolean notExpired) {
        this(parentSignatureValid, childSignatureValid, attenuationIsSubset, notExpired, null);
    }

    DelegationResult(boolean parentSignatureValid, boolean childSignatureValid,
                     boolean attenuationIsSubset, boolean notExpired, String brokenLink) {
        this.parentSignatureValid = parentSignatureValid;
        this.childSignatureValid = childSignatureValid;
        this.attenuationIsSubset = attenuationIsSubset;
        this.notExpired = notExpired;
        this.brokenLink = brokenLink;
    }

    public boolean parentSignatureValid() {
        return parentSignatureValid;
    }

    public boolean childSignatureValid() {
        return childSignatureValid;
    }

    public boolean attenuationIsSubset() {
        return attenuationIsSubset;
    }

    public boolean notExpired() {
        return notExpired;
    }

    /** Why a child is not linked to its parent, or {@code null} when every link holds. */
    public String brokenLink() {
        return brokenLink;
    }

    /**
     * Overall verdict: every signature valid AND attenuation is a subset AND not
     * expired AND every child is linked to its parent.
     */
    public boolean verify() {
        return parentSignatureValid && childSignatureValid && attenuationIsSubset && notExpired
                && brokenLink == null;
    }

    @Override
    public String toString() {
        return "DelegationResult{parentSignatureValid=" + parentSignatureValid
                + ", childSignatureValid=" + childSignatureValid
                + ", attenuationIsSubset=" + attenuationIsSubset
                + ", notExpired=" + notExpired
                + ", brokenLink=" + brokenLink
                + ", verify=" + verify() + '}';
    }
}
