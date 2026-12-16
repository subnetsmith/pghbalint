package pghbalint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import pghbalint.HbaFile.Row;
import pghbalint.HbaFile.Token;

/** The checks. Each one looks at the rules and adds Findings. */
public final class Checks {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(int line, Severity severity, String rule, String message) {}

    private static final Set<String> INCLUDES = Set.of("include", "include_if_exists", "include_dir");

    // With these the client sends the password itself, not a hash or a challenge answer.
    private static final Set<String> CLEARTEXT = Set.of("password", "ldap", "pam", "radius", "bsd");

    private Checks() {}

    public static List<Finding> check(HbaFile file) {
        List<Finding> out = new ArrayList<>();
        List<Rule> rules = new ArrayList<>();
        for (Row row : file.rows) {
            if (INCLUDES.contains(row.fields().get(0).get(0).text())) {
                out.add(new Finding(row.line(), Severity.LOW, "include",
                        "this line pulls in rules from elsewhere that were not checked; run pghbalint on them too"));
                continue;
            }
            try {
                rules.add(Rule.parse(row));
            } catch (Rule.BadLine e) {
                out.add(new Finding(row.line(), Severity.HIGH, "bad-line", e.getMessage()
                        + ". One bad line makes PostgreSQL refuse the whole file: a reload keeps the old rules, a restart fails"));
            }
        }
        if (file.rows.isEmpty()) {
            out.add(new Finding(1, Severity.HIGH, "bad-line", "there are no rules, so PostgreSQL will not start"));
        }
        for (int line : file.swallowed) {
            out.add(new Finding(line, Severity.MEDIUM, "swallowed-line", "the comment above ends in '\\', "
                    + "so PostgreSQL 14 and newer read this line as part of that comment"));
        }

        for (int i = 0; i < rules.size(); i++) {
            Rule rule = rules.get(i);
            names(rule, out);
            // A rule that can never match is not a risk by itself, so report only that it is dead.
            Rule winner = rules.subList(0, i).stream().filter(r -> r.covers(rule)).findFirst().orElse(null);
            if (winner != null) {
                out.add(dead(rule, winner));
            } else if (!rule.method().equals("reject")) {
                access(rule, out);
            }
        }
        out.sort(Comparator.comparingInt(Finding::line).thenComparing(Finding::severity));
        return out;
    }

    /** PostgreSQL uses the first line that matches and never tries a later one. */
    private static Finding dead(Rule rule, Rule winner) {
        String start = "never used: line " + winner.line() + " already matches all of this";
        if (winner.method().equals("reject")) {
            return rule.method().equals("reject")
                    ? new Finding(rule.line(), Severity.LOW, "dead-rule", start)
                    : new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + " and rejects it, so nobody gets in here");
        }
        if (rule.method().equals("reject")) {
            return new Finding(rule.line(), Severity.HIGH, "dead-rule", start + ", so this reject blocks nobody. Move it above");
        }
        if (winner.method().equals("trust") && !rule.method().equals("trust")) {
            return new Finding(rule.line(), Severity.HIGH, "dead-rule", start + " with 'trust', so no password is ever asked for");
        }
        if (winner.allowsUnencrypted() && !rule.allowsUnencrypted() && rule.type().equals("hostssl")) {
            return new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + " and allows connections without TLS");
        }
        return rule.method().equals(winner.method())
                ? new Finding(rule.line(), Severity.LOW, "dead-rule", start)
                : new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + " with '" + winner.method() + "'");
    }

    /** Words that look like a keyword or a range but mean something else. */
    private static void names(Rule rule, List<Finding> out) {
        List<Token> words = new ArrayList<>(rule.databases());
        words.addAll(rule.users());
        if (rule.host() != null) words.add(rule.host());
        for (Token t : words) {
            if (!t.quoted() && t.text().equalsIgnoreCase("all") && !t.is("all")) {
                out.add(new Finding(rule.line(), Severity.MEDIUM, "keyword-case", "'" + t.text()
                        + "' is read as a name, not as everything; the keyword is lowercase 'all'"));
            }
        }
        if (rule.range() != null && rule.range().hasHostBits()) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "wide-mask", "PostgreSQL reads this as all of "
                    + rule.range().network() + ", not one machine; for one machine use "
                    + (rule.range().ip().length == 4 ? "/32" : "/128")));
        }
    }

    /** Who gets in, from where, and how they prove it. */
    private static void access(Rule rule, List<Finding> out) {
        String method = rule.method();
        if (method.equals("trust")) {
            out.add(rule.isLocal()
                    ? new Finding(rule.line(), Severity.MEDIUM, "trust", "no password for " + rule.who()
                        + ": every account and program on this server gets in")
                    : new Finding(rule.line(), Severity.HIGH, "trust", "no password for " + rule.who() + ", from " + rule.where()));
        }
        if (method.equals("md5")) {
            out.add(new Finding(rule.line(), Severity.LOW, "md5", "MD5 passwords are deprecated since PostgreSQL 18; "
                    + "set new passwords with password_encryption = 'scram-sha-256', then use scram-sha-256 here"));
        }
        if (rule.isLocal()) return; // the rest is about what crosses the network

        if (method.equals("ident")) {
            out.add(new Finding(rule.line(), Severity.HIGH, "ident",
                    "ident believes whatever user name the other machine claims, so its owner can be anyone"));
        }
        if (rule.isEveryone() && !method.equals("trust")) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "open-to-all", rule.who() + " can try to log in from any address; "
                    + "list your own network instead"));
        }
        if (rule.allowsUnencrypted()) {
            out.add(CLEARTEXT.contains(method)
                    ? new Finding(rule.line(), Severity.HIGH, "cleartext", "'" + method
                        + "' sends the real password, and this line allows it without TLS; use hostssl")
                    : new Finding(rule.line(), Severity.LOW, "no-tls",
                        "'" + rule.type() + "' also allows connections without TLS, so queries and data can be read on the way; use hostssl"));
        }
    }
}
