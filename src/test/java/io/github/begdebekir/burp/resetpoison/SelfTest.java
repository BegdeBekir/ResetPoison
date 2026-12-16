package io.github.begdebekir.burp.resetpoison;

import io.github.begdebekir.burp.test.T;

import java.util.List;

/** Offline unit tests of the pure logic: input parsing, variant values, verdicts, control check, reflection,
 *  interaction bookkeeping. Request-level behaviour (Collaborator, delays, cap) is covered by the end-to-end test. */
public final class SelfTest {

    public static void main(String[] args) {
        // ---- input parsing
        List<Variant> def = Variant.parse(Variant.DEFAULT_INPUTS);
        T.eq("default inputs: nine variants", 9, def.size());
        T.eq("X-Forwarded-Host is tested first", "X-Forwarded-Host", def.get(0).label());
        T.eq("Host token is the HOST kind", Variant.Kind.HOST, def.get(1).kind());
        T.check("absolute-uri token parsed", def.stream().anyMatch(v -> v.kind() == Variant.Kind.ABSOLUTE_URI));
        T.check("absolute-uri+host token parsed", def.stream().anyMatch(v -> v.kind() == Variant.Kind.ABSOLUTE_URI_HOST));

        List<Variant> p = Variant.parse("# comment\n\nX-Forwarded-Host:\nx-forwarded-host\nhost\nHOST\nbad header!\nX-Host\n");
        T.eq("comments, blanks, duplicates and invalid names dropped", 3, p.size());
        T.eq("trailing colon stripped", "X-Forwarded-Host", p.get(0).header());
        T.eq("host token case-insensitive", Variant.Kind.HOST, p.get(1).kind());
        T.eq("order kept", "X-Host", p.get(2).label());
        T.check("null text = no variants", Variant.parse(null).isEmpty());

        // ---- variant values
        Variant fwd = new Variant(Variant.Kind.HEADER, "Forwarded");
        T.eq("Forwarded uses host= parameter", "host=abc.oast.test", fwd.headerValue("abc.oast.test"));
        Variant xfh = new Variant(Variant.Kind.HEADER, "X-Forwarded-Host");
        T.eq("X-Forwarded-Host value is the bare host", "abc.oast.test", xfh.headerValue("abc.oast.test"));
        T.check("describe names the header and host", xfh.describe("h.x").equals("X-Forwarded-Host: h.x"));
        T.eq("HOST label", "Host", new Variant(Variant.Kind.HOST, null).label());

        T.eq("absolute target http", "http://h.x/reset?a=1", Variant.absoluteTarget(false, "h.x", "/reset?a=1"));
        T.eq("absolute target https", "https://h.x:8443/", Variant.absoluteTarget(true, "h.x:8443", ""));
        T.eq("absolute target adds leading slash", "http://h.x/r", Variant.absoluteTarget(false, "h.x", "r"));
        T.eq("absolute target replaces an existing absolute authority", "http://new.x/p",
                Variant.absoluteTarget(false, "new.x", "http://old.x/p"));

        // ---- verdicts
        T.eq("interaction = CONFIRMED", Verdict.CONFIRMED, Verdict.decide(true, 200, false));
        T.eq("interaction wins over an error status", Verdict.CONFIRMED, Verdict.decide(true, 500, false));
        T.eq("non-success = REJECTED", Verdict.REJECTED, Verdict.decide(false, 400, true));
        T.eq("no response = REJECTED", Verdict.REJECTED, Verdict.decide(false, -1, false));
        T.eq("reflection without interaction = REFLECTED-ONLY", Verdict.REFLECTED_ONLY, Verdict.decide(false, 200, true));
        T.eq("nothing = NO EFFECT", Verdict.NO_EFFECT, Verdict.decide(false, 302, false));
        T.eq("2xx without reflection or interaction = NO EFFECT", Verdict.NO_EFFECT, Verdict.decide(false, 200, false));
        T.eq("reflection with an error status = REJECTED", Verdict.REJECTED, Verdict.decide(false, 500, true));
        T.check("only CONFIRMED is a finding", Verdict.CONFIRMED.isFinding() && !Verdict.REFLECTED_ONLY.isFinding()
                && !Verdict.NO_EFFECT.isFinding() && !Verdict.REJECTED.isFinding()
                && !Verdict.UNVERIFIABLE.isFinding() && !Verdict.NOT_SENT.isFinding());
        T.check("3xx counts as success", Verdict.success(302));
        T.check("4xx is not success", !Verdict.success(429));

        // ---- control check
        String ok = "<p>If the account exists, we have sent a reset link.</p>";
        T.check("identical control is fine", Verdict.controlProblem(200, ok, 200, ok) == null);
        T.check("control without a captured response only needs success", Verdict.controlProblem(-1, "", 200, ok) == null);
        T.check("control with a different status is a problem", Verdict.controlProblem(200, ok, 302, ok) != null);
        T.check("control with an error is a problem", Verdict.controlProblem(-1, "", 429, "slow down") != null);
        T.check("control with no response is a problem", Verdict.controlProblem(200, ok, -1, "") != null);
        T.check("control with a different page is a problem",
                Verdict.controlProblem(200, ok, 200, "<h1>Invalid CSRF token, please reload the form and try again later</h1>") != null);
        T.check("volatile tokens do not break the control",
                Verdict.controlProblem(200, ok + " id 1733912345", 200, ok + " id 1733998877") == null);

        // ---- reflection
        T.check("reflection is case-insensitive", Verdict.reflected("HTTP/1.1 200 OK\r\n\r\n<a href=//ABC.Oast.test/x>", "abc.oast.test"));
        T.check("no reflection", !Verdict.reflected("HTTP/1.1 200 OK\r\n\r\nhello", "abc.oast.test"));
        T.check("empty host never reflects", !Verdict.reflected("anything", ""));

        // ---- reset-like hint
        T.check("reset path recognised", Verdict.resetLike("/account/forgot-password"));
        T.check("invite path recognised", Verdict.resetLike("/api/team/invite"));
        T.check("magic link recognised", Verdict.resetLike("/auth/magic"));
        T.check("plain path not reset-like", !Verdict.resetLike("/api/products"));

        // ---- interaction bookkeeping
        Hits h = new Hits();
        T.check("no hit initially", !h.has("abc"));
        T.eq("summary without hits", "—", h.summary("abc"));
        h.add("ABC", "HTTP", "12:00:01");
        h.add("abc", "HTTP", "12:00:05");
        h.add("abc", "DNS", "12:00:00");
        T.check("ids are case-insensitive", h.has("abc") && h.has("AbC"));
        T.eq("first interaction per type kept", "HTTP at 12:00:01, DNS at 12:00:00", h.summary("abc"));
        T.check("all() needs every id", !h.all(List.of("abc", "def")));
        h.add("def", "SMTP", "");
        T.check("all() true when every id hit", h.all(List.of("abc", "def")));
        T.check("all() false for no ids", !h.all(List.of()));
        T.eq("summary without a time", "SMTP", h.summary("def"));

        // ---- settings clamp
        T.eq("clamp parses", 7, ResetPoisonExtension.clamp("7", 5, 0, 600));
        T.eq("clamp default on junk", 5, ResetPoisonExtension.clamp("x", 5, 0, 600));
        T.eq("clamp upper bound", 50, ResetPoisonExtension.clamp("999", 10, 1, 50));

        // ---- input validation (inline error label + skipped rows)
        T.check("default inputs are valid", Variant.validate(Variant.DEFAULT_INPUTS) == null);
        T.eq("invalid lines listed", List.of("bad header!", "X Forwarded"), Variant.invalidLines("X-Host\nbad header!\n# c\nX Forwarded\nabsolute-uri"));
        T.check("validation names the invalid line", String.valueOf(Variant.validate("X-Host\nbad header!")).contains("bad header!"));
        T.check("validation reports an empty list", String.valueOf(Variant.validate("# nothing\n")).startsWith("No host input"));
        T.check("validation shortens long lists", String.valueOf(Variant.validate("a b\nc d\ne f\ng h\ni j")).contains("and 2 more"));
        T.check("special tokens are never invalid", Variant.invalidLines("Host\nabsolute-uri\nabsolute-uri+host\nX-Forwarded-Host:").isEmpty());

        // ---- descriptive name (BApp Store listing)
        T.eq("extension name has a descriptive suffix", "ResetPoison \u2013 Password Reset Poisoning Tester", ResetPoisonExtension.NAME);
        T.eq("tab keeps the short brand", "ResetPoison", ResetPoisonExtension.TAB);
        T.check("clamp handles a missing preference", ResetPoisonExtension.clamp(null, 5, 0, 600) == 5);

        // ---- bounded interaction store of the shared poller
        Hits reg = new Hits(true);
        reg.add("zzz", "DNS", "");
        T.check("registered-only store ignores unknown ids", !reg.has("zzz") && reg.size() == 0);
        T.check("expect registers an id", reg.expect("AbC"));
        reg.add("abc", "HTTP", "");
        T.check("registered id kept (case-insensitive)", reg.has("ABC"));
        reg.forget(List.of("abc"));
        T.check("forget drops the id and its interactions", !reg.has("abc") && reg.size() == 0);
        reg.add("abc", "HTTP", "");
        T.check("forgotten id is no longer recorded", !reg.has("abc"));
        Hits full = new Hits(true);
        for (int i = 0; i < Hits.MAX_IDS; i++) full.expect("id" + i);
        T.check("store refuses ids beyond its cap", !full.expect("one-more"));
        T.check("expect rejects empty ids", !full.expect("") && !full.expect(null));

        // ---- shared poller
        java.util.concurrent.atomic.AtomicInteger fetches = new java.util.concurrent.atomic.AtomicInteger();
        java.util.List<Throwable> errors = new java.util.concurrent.CopyOnWriteArrayList<>();
        boolean[] fail = {false};
        Poller poller = new Poller(() -> {
            fetches.incrementAndGet();
            if (fail[0]) throw new IllegalStateException("collaborator down");
            return List.<String[]>of(new String[]{"id1", "HTTP", "10:00:00"}, new String[]{"other", "DNS", ""});
        }, 10, errors::add);
        T.eq("interval never below 2 s", Poller.MIN_INTERVAL_MS, poller.intervalMs());
        T.eq("production interval is 3 s", 3000L, Poller.INTERVAL_MS);
        poller.hits().expect("id1");
        poller.tick();
        T.eq("no poll while nobody waits", 0, fetches.get());
        poller.acquire();
        poller.tick();
        T.eq("polls while a run waits", 1, fetches.get());
        T.check("registered interaction recorded", poller.hits().has("id1") && poller.hits().summary("id1").equals("HTTP at 10:00:00"));
        T.check("unregistered interaction ignored", !poller.hits().has("other"));
        T.check("completed poll time recorded", poller.lastCompletedPollStart() > 0);
        fail[0] = true;
        poller.tick();
        T.check("poll failure counted and reported", poller.failures() == 1 && errors.size() == 1);
        poller.release();
        poller.release();
        poller.tick();
        T.eq("release pauses polling (and never goes negative)", 2, fetches.get());
        poller.shutdown();
        T.check("shutdown stops the timer and clears ids", poller.isShutdown() && !poller.hits().has("id1"));
        poller.acquire();
        T.check("acquire after shutdown does not restart", poller.isShutdown());

        T.done();
    }
}
