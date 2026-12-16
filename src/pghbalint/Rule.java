package pghbalint;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import pghbalint.HbaFile.Row;
import pghbalint.HbaFile.Token;

/**
 * One access rule. range is set when the address is an IP range; otherwise host
 * holds "all", "samenet", "samehost" or a host name (null on "local" lines).
 */
public record Rule(int line, String type, List<Token> databases, List<Token> users,
                   Address range, Token host, String method) {

    /** Thrown for a line PostgreSQL would refuse. */
    public static final class BadLine extends Exception {
        BadLine(String message) {
            super(message);
        }
    }

    // Which kinds of connection each type matches. As sets, "does this rule
    // cover that one" is just containsAll.
    private static final Map<String, Set<String>> KINDS = Map.of(
            "local", Set.of("socket"),
            "host", Set.of("plain", "tls", "gss"),
            "hostssl", Set.of("tls"),
            "hostnossl", Set.of("plain", "gss"),
            "hostgssenc", Set.of("gss"),
            "hostnogssenc", Set.of("plain", "tls"));

    private static final Set<String> METHODS = Set.of("trust", "reject", "scram-sha-256", "md5", "password",
            "gss", "sspi", "ident", "peer", "pam", "ldap", "radius", "cert", "bsd", "oauth");

    private static final Set<String> DB_KEYWORDS = Set.of("all", "sameuser", "samerole", "samegroup", "replication");

    private static final Address LOOPBACK4 = new Address(new byte[] {127, 0, 0, 1}, Address.prefixMask("8", 4));
    private static final Address LOOPBACK6 = new Address(Address.parseIp("::1"), Address.prefixMask("128", 16));

    static Rule parse(Row row) throws BadLine {
        List<List<Token>> f = row.fields();
        String type = single(f, 0, "connection type");
        if (!KINDS.containsKey(type)) throw new BadLine("unknown connection type '" + type + "'");
        if (f.size() < 2) throw new BadLine("no database, user or method");
        if (f.size() < 3) throw new BadLine("no user or method");

        int next = 3;
        Address range = null;
        Token host = null;
        if (!type.equals("local")) {
            single(f, next, "address");
            host = f.get(next++).get(0);
            String[] parts = host.text().split("/", 2);
            byte[] ip = Address.parseIp(parts[0]);
            if (ip != null) {
                byte[] mask;
                if (parts.length == 2) {
                    mask = Address.prefixMask(parts[1], ip.length);
                    if (mask == null) throw new BadLine("bad CIDR mask in '" + host.text() + "'");
                } else {
                    // Old style: the mask is a column of its own.
                    String m = f.size() > next ? single(f, next, "mask") : "";
                    mask = Address.parseIp(m);
                    if (mask == null || mask.length != ip.length) {
                        throw new BadLine("'" + host.text() + "' has no mask; for one machine write "
                                + host.text() + (ip.length == 4 ? "/32" : "/128"));
                    }
                    next++;
                }
                range = new Address(ip, mask);
                host = null;
            } else if (parts.length == 2) {
                throw new BadLine("'" + host.text() + "' is not an IP range (a host name cannot have a /mask)");
            }
        }

        String method = single(f, next++, "method");
        if (!METHODS.contains(method)) throw new BadLine("unknown method '" + method + "'");
        if (method.equals("peer") && !type.equals("local")) throw new BadLine("'peer' only works on 'local' lines");
        if (method.equals("gss") && type.equals("local")) throw new BadLine("'gss' does not work on 'local' lines");
        if (method.equals("cert") && !type.equals("hostssl")) throw new BadLine("'cert' only works on 'hostssl' lines");
        for (List<Token> option : f.subList(next, f.size())) {
            for (Token t : option) {
                // Do not print the text: options can hold an LDAP or RADIUS password.
                if (!t.text().contains("=")) throw new BadLine("an option after the method is not name=value");
            }
        }
        return new Rule(row.line(), type, f.get(1), f.get(2), range, host, method);
    }

    private static String single(List<List<Token>> fields, int i, String what) throws BadLine {
        if (i >= fields.size()) throw new BadLine("no " + what);
        if (fields.get(i).size() > 1) throw new BadLine("only one " + what + " is allowed per line");
        return fields.get(i).get(0).text();
    }

    /** True if every connection that matches other would already have matched this rule. */
    boolean covers(Rule other) {
        return KINDS.get(type).containsAll(KINDS.get(other.type))
                && other.databases.stream().allMatch(d -> databases.stream().anyMatch(mine -> coversDatabase(mine, d)))
                && other.users.stream().allMatch(u -> users.stream().anyMatch(mine -> mine.is("all") || sameName(mine, u)))
                && coversAddress(other);
    }

    private static boolean coversDatabase(Token mine, Token theirs) {
        // Streaming replication is not a database: "all" does not include it.
        if (mine.is("all")) return !theirs.is("replication");
        return sameName(mine, theirs);
    }

    private static boolean sameName(Token a, Token b) {
        return a.text().equals(b.text()) && special(a) == special(b);
    }

    /** Words that mean something else than their own name, unless they are quoted. */
    private static boolean special(Token t) {
        return !t.quoted() && (DB_KEYWORDS.contains(t.text()) || t.text().startsWith("+") || t.text().startsWith("@"));
    }

    private boolean coversAddress(Rule other) {
        if (type.equals("local")) return true;
        if (host != null) return host.is("all") || host.equals(other.host);
        return other.range != null && range.covers(other.range);
    }

    /** Only reachable from the server itself: the socket, 127.0.0.0/8 or ::1. */
    boolean isLocal() {
        if (range != null) return LOOPBACK4.covers(range) || LOOPBACK6.covers(range);
        return type.equals("local") || host.is("samehost") || host.text().equals("localhost");
    }

    /** Open to everyone, or so close to it that the mask hardly matters. */
    boolean isEveryone() {
        return range != null ? range.prefix() < 8 : host != null && host.is("all");
    }

    boolean allowsUnencrypted() {
        return KINDS.get(type).contains("plain");
    }

    String where() {
        if (type.equals("local")) return "the local socket";
        if (isEveryone()) return "any address";
        return range != null ? range.network().toString() : host.text();
    }

    String who() {
        return users.stream().anyMatch(u -> u.is("all")) ? "any user (superusers too)"
                : users.stream().map(Token::text).collect(Collectors.joining(", "));
    }
}
