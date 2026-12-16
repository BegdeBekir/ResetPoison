package io.github.begdebekir.burp.resetpoison;

import io.github.begdebekir.burp.common.Similarity;

import java.util.Locale;

/** Per-input verdicts and the pure decision logic behind them. */
public enum Verdict {
    /** A Collaborator interaction arrived for this input's unique host: the emailed link was built from it. */
    CONFIRMED("CONFIRMED"),
    /** The Collaborator host appears in the HTTP response, but nothing contacted it. */
    REFLECTED_ONLY("REFLECTED-ONLY"),
    /** Success response, no reflection, no interaction within the poll window. */
    NO_EFFECT("NO EFFECT"),
    /** The variant got a non-success response (no email is expected). */
    REJECTED("REJECTED"),
    /** The control replay did not reproduce the captured success response. */
    UNVERIFIABLE("UNVERIFIABLE"),
    /** Not sent because the per-run cap was reached (or the run was stopped). */
    NOT_SENT("NOT SENT");

    public final String label;

    Verdict(String label) {
        this.label = label;
    }

    public boolean isFinding() {
        return this == CONFIRMED;
    }

    /** 2xx and 3xx count as the "request accepted" response of a reset form. */
    public static boolean success(int status) {
        return status >= 200 && status < 400;
    }

    /**
     * Verdict for one sent variant.
     *
     * @param interaction a Collaborator interaction was received for the variant's own host
     * @param status      the variant's response status (-1 = no response)
     * @param reflected   the variant's host appears in the response
     */
    public static Verdict decide(boolean interaction, int status, boolean reflected) {
        if (interaction) return CONFIRMED;
        if (!success(status)) return REJECTED;
        if (reflected) return REFLECTED_ONLY;
        return NO_EFFECT;
    }

    /**
     * Why the control replay cannot serve as a baseline, or null when it can. The control must succeed and, when the
     * captured request has a response, match it (same status, similar body), otherwise the flow is not reproducible
     * (expired CSRF token, rate limiting, captcha…) and variants would be meaningless.
     */
    public static String controlProblem(int baseStatus, String baseBody, int ctrlStatus, String ctrlBody) {
        if (ctrlStatus < 0) return "the control replay got no response";
        if (!success(ctrlStatus)) return "the control replay was not successful (status " + ctrlStatus + ")";
        if (baseStatus >= 0) {
            if (baseStatus != ctrlStatus)
                return "the control replay returned status " + ctrlStatus + " instead of the captured " + baseStatus;
            if (Similarity.score(baseBody, ctrlBody) < 0.6)
                return "the control replay's response differs from the captured one (token expired, rate limited or captcha?)";
        }
        return null;
    }

    /** True when the tester's host occurs anywhere in the raw response (headers or body), case-insensitively. */
    public static boolean reflected(String rawResponse, String host) {
        if (rawResponse == null || host == null || host.isEmpty()) return false;
        return rawResponse.toLowerCase(Locale.ROOT).contains(host.toLowerCase(Locale.ROOT));
    }

    /** Does the path look like a reset / invite / magic-link / verification endpoint (used only as a hint). */
    public static boolean resetLike(String path) {
        return path != null && path.toLowerCase(Locale.ROOT)
                .matches(".*(reset|forgot|recover|password|passwd|invite|verif|confirm|activat|magic|login-link|signin-link).*");
    }
}
