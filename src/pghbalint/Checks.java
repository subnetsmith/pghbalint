package pghbalint;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import pghbalint.HbaFile.Row;
import pghbalint.HbaFile.Token;

/** The checks. Each one looks at the rules and adds Findings. */
public final class Checks {

    public enum Severity { HIGH, MEDIUM, LOW }

    public record Finding(int line, Severity severity, String rule, String message, String fix) {}

    private static final Set<String> INCLUDES = Set.of("include", "include_if_exists", "include_dir");
    private static final Set<String> HOST_KEYWORDS = Set.of("all", "samehost", "samenet");

    // With these the client sends the password (or token) itself, not a hash or a challenge answer.
    private static final Set<String> CLEARTEXT = Set.of("password", "ldap", "pam", "radius", "bsd", "oauth");

    private Checks() {}

    /** With exactly two fields these pull in another file; otherwise they are just a bad line. */
    private static boolean isInclude(Row row) {
        return row.fields().size() == 2 && INCLUDES.contains(row.fields().get(0).get(0).text());
    }

    public static List<Finding> check(HbaFile file) {
        List<Finding> out = new ArrayList<>();
        List<Rule> rules = new ArrayList<>();
        for (Row row : file.rows) {
            if (isInclude(row)) continue;
            try {
                rules.add(Rule.parse(row));
            } catch (Rule.BadLine e) {
                out.add(new Finding(row.line(), Severity.HIGH, "bad-line", e.getMessage(), e.fix));
            }
        }
        if (file.rows.isEmpty()) {
            out.add(new Finding(1, Severity.HIGH, "bad-line", "there are no rules, so PostgreSQL will not start",
                    "add at least: local all all peer"));
        }
        for (int line : file.swallowed) {
            out.add(new Finding(line, Severity.MEDIUM, "swallowed-line", "the comment above ends in '\\', "
                    + "so PostgreSQL 14 and newer read this line as part of that comment",
                    "remove the '\\' at the end of the comment"));
        }

        for (int i = 0; i < rules.size(); i++) {
            Rule rule = rules.get(i);
            List<Rule> earlier = rules.subList(0, i);
            names(rule, out);
            if (badHost(rule, out)) continue;
            // A rule that can never match is not a risk by itself, so report only that it is dead.
            Rule winner = earlier.stream().filter(r -> r.covers(rule)).findFirst().orElse(null);
            if (winner != null) {
                out.add(dead(rule, winner));
            } else if (!rule.method().equals("reject")) {
                access(rule, earlier, out);
            }
        }
        out.sort(Comparator.comparingInt(Finding::line).thenComparing(Finding::severity));
        return out;
    }

    /** Things the reader should know that are not problems in the file. */
    public static List<String> notes(HbaFile file, List<Finding> findings) {
        List<String> out = new ArrayList<>();
        for (Row row : file.rows) {
            if (isInclude(row)) {
                out.add("line " + row.line() + " pulls in rules from " + row.fields().get(1).get(0).text()
                        + ", which were not checked; run pghbalint on that too");
            } else if (row.fields().stream().skip(1).limit(2).flatMap(List::stream).anyMatch(t -> !t.quoted() && t.text().startsWith("@"))) {
                out.add("line " + row.line() + " takes names from an @file, which was not read");
            }
        }
        if (findings.stream().anyMatch(f -> f.rule().equals("bad-line"))) {
            out.add("one bad-line makes PostgreSQL refuse the whole file: a reload keeps the old rules, a restart fails");
        }
        if (!findings.isEmpty()) out.add("changes count after a reload: SELECT pg_reload_conf();");
        return out;
    }

    /** PostgreSQL uses the first line that matches and never tries a later one. */
    private static Finding dead(Rule rule, Rule winner) {
        String start = "never used: line " + winner.line() + " already matches all of this";
        String above = "move this line above line " + winner.line();
        boolean losesTls = winner.allowsUnencrypted() && rule.type().equals("hostssl") && !rule.method().equals("reject");
        if (rule.method().equals(winner.method()) && rule.options().equals(winner.options()) && !losesTls) {
            return new Finding(rule.line(), Severity.LOW, "dead-rule", start, "delete this line");
        }
        if (winner.method().equals("reject")) {
            return new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + " and rejects it, so nobody gets in here",
                    above + " if they should get in, or delete it");
        }
        if (rule.method().equals("reject")) {
            return new Finding(rule.line(), Severity.HIGH, "dead-rule", start + ", so this reject blocks nobody", above);
        }
        if (winner.isOpenTrust() && !rule.isOpenTrust()) {
            return new Finding(rule.line(), Severity.HIGH, "dead-rule", start + " with 'trust', so no password is ever asked for",
                    "delete line " + winner.line() + ", or " + above);
        }
        if (losesTls) {
            return new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + " and allows connections without TLS",
                    "write hostssl instead of " + winner.type() + " on line " + winner.line() + ", then delete this line if both say the same");
        }
        return new Finding(rule.line(), Severity.MEDIUM, "dead-rule", start + (rule.method().equals(winner.method())
                ? " with other options" : " with '" + winner.method() + "'"), above + " if it should count, or delete it");
    }

    /** Words that look like a keyword or a range but mean something else. */
    private static void names(Rule rule, List<Finding> out) {
        rule.databases().forEach(t -> keyword(rule, t, Rule.DB_KEYWORDS, out));
        rule.users().forEach(t -> keyword(rule, t, Set.of("all"), out));

        Address range = rule.range();
        if (range == null) return;
        if (range.hasOddMask()) {
            int bits = range.ip().length * 8;
            byte[] flipped = range.mask().clone();
            for (int i = 0; i < flipped.length; i++) flipped[i] = (byte) ~flipped[i];
            boolean upsideDown = !new Address(range.ip(), flipped).hasOddMask();
            out.add(new Finding(rule.line(), Severity.MEDIUM, "odd-mask", "the mask " + Address.text(range.mask())
                    + (upsideDown ? " is upside down" : " has gaps") + ", so this matches addresses all over the internet",
                    "write " + Address.text(range.ip()) + (upsideDown ? "/" + (bits - range.prefix()) : "/ and the number of bits, like /24")));
        } else if (range.hasHostBits() && !rule.isLocal()) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "wide-mask", "PostgreSQL reads this as all of "
                    + range.network() + ", not one machine", "write " + Address.text(range.ip()) + "/" + range.ip().length * 8
                    + " for one machine, or " + range.network() + " if you mean the whole range"));
        }
    }

    /** PostgreSQL takes any address it cannot read as a host name. True if no machine can have that name. */
    private static boolean badHost(Rule rule, List<Finding> out) {
        Token host = rule.host();
        if (host == null || HOST_KEYWORDS.stream().anyMatch(host::is)) return false;
        String lower = host.text().toLowerCase(Locale.ROOT);
        // A real host name has a letter, and nothing but letters, digits, dots, dashes and underscores.
        if (!HOST_KEYWORDS.contains(lower) && lower.matches("(?=.*[a-z])[a-z0-9._-]+")) return false;
        out.add(new Finding(rule.line(), Severity.MEDIUM, "misread-word", "'" + host.text()
                + "' is read as the name of one machine, so this line matches nobody",
                HOST_KEYWORDS.contains(lower) ? "write " + lower + ", without quotes"
                        : "write a range like 192.168.1.0/24, or all for every address"));
        return true;
    }

    private static void keyword(Rule rule, Token t, Set<String> keywords, List<Finding> out) {
        if (t.quoted() || keywords.contains(t.text())) return;
        String lower = t.text().toLowerCase(Locale.ROOT);
        boolean star = t.text().equals("*") || t.text().equals("%");
        if (star || keywords.contains(lower)) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "misread-word", "'" + t.text()
                    + "' is read as a plain name, not as a special word", "write " + (star ? "all" : lower)));
        }
    }

    /** Who gets in, from where, and how they prove it. */
    private static void access(Rule rule, List<Rule> earlier, List<Finding> out) {
        String method = rule.method();
        Map<String, String> options = rule.options();
        if (rule.isOpenTrust()) {
            if (rule.needsCertificate()) {
                out.add(new Finding(rule.line(), Severity.MEDIUM, "trust", "verify-ca accepts any certificate from your CA, so its owner can log in as "
                        + rule.who(), "write clientcert=verify-full"));
            } else if (rule.isLocal()) {
                out.add(new Finding(rule.line(), Severity.MEDIUM, "trust", "no password for " + rule.who()
                        + ": every account and program on this server gets in", rule.type().equals("local")
                        ? "write peer (the Linux account needs the same name as the user), or set passwords and write scram-sha-256"
                        : "set passwords, then write scram-sha-256"));
            } else {
                out.add(new Finding(rule.line(), Severity.HIGH, "trust", "no password for " + rule.who() + ", from " + rule.where(),
                        "set passwords, then write scram-sha-256"));
            }
        }
        if (method.equals("md5")) {
            out.add(new Finding(rule.line(), Severity.LOW, "md5", "MD5 passwords are deprecated since PostgreSQL 18",
                    "set password_encryption = 'scram-sha-256', give every user a new password, then write scram-sha-256"));
        }
        if (method.equals("ldap") && !ldapIsEncrypted(options)) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "ldap-cleartext",
                    "PostgreSQL passes the password on to the LDAP server without encryption", "add ldaptls=1 or ldapscheme=ldaps"));
        }
        if ("0".equals(options.get("include_realm")) && !options.containsKey("krb_realm")) {
            out.add(new Finding(rule.line(), Severity.MEDIUM, "any-realm",
                    "include_realm=0 drops the realm, so the same name from another trusted realm gets in too",
                    "add krb_realm=YOUR.REALM, or remove include_realm=0 and use a map"));
        }
        if (rule.isLocal()) return; // the rest is about what crosses the network

        if (method.equals("ident")) {
            out.add(new Finding(rule.line(), Severity.HIGH, "ident",
                    "ident believes whatever user name the other machine claims, so its owner can be anyone",
                    "set passwords, then write scram-sha-256"));
        }
        if (rule.isEveryone() && !rule.needsCertificate() && !rule.isOpenTrust()) {
            out.add(new Finding(rule.line(), rule.allowsSuperuser() ? Severity.MEDIUM : Severity.LOW, "open-to-all",
                    rule.who() + " can try to log in from any address", "write your own network, like 192.168.1.0/24, or samenet for the networks this server is in"));
        }
        // "hostnossl ... reject" higher up is the usual way to demand TLS, and then a plain host line is fine.
        if (rule.allowsUnencrypted() && earlier.stream().noneMatch(r -> r.coversUnencrypted(rule))) {
            String fix = "write hostssl instead of " + rule.type() + " (it needs ssl = on in postgresql.conf)";
            out.add(CLEARTEXT.contains(method)
                    ? new Finding(rule.line(), Severity.HIGH, "cleartext", "'" + method + "' sends the real "
                        + (method.equals("oauth") ? "login token" : "password") + ", and this line allows it without TLS", fix)
                    : new Finding(rule.line(), Severity.LOW, "no-tls", "'" + rule.type()
                        + "' also allows connections without TLS, so queries and data can be read on the way", fix));
        }
    }

    private static boolean ldapIsEncrypted(Map<String, String> options) {
        String url = options.getOrDefault("ldapurl", "").toLowerCase(Locale.ROOT);
        String server = url.isEmpty() ? options.getOrDefault("ldapserver", "") : url.replaceFirst("^ldap://", "").replaceFirst("[:/].*", "");
        return "1".equals(options.get("ldaptls")) || "ldaps".equals(options.get("ldapscheme")) || url.startsWith("ldaps:")
                || server.equalsIgnoreCase("localhost") || server.equals("127.0.0.1");
    }
}
