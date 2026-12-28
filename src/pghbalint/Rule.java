package pghbalint;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import pghbalint.HbaFile.Row;
import pghbalint.HbaFile.Token;

/**
 * One access rule. range is set when the address is an IP range; otherwise host
 * holds "all", "samenet", "samehost" or a host name (null on "local" lines).
 */
public record Rule(int line, String type, List<Token> databases, List<Token> users,
                   Address range, Token host, String method, Map<String, String> options) {

    /** Thrown for a line PostgreSQL would refuse. */
    public static final class BadLine extends Exception {
        final String fix;

        BadLine(String message, String fix) {
            super(message);
            this.fix = fix;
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

    // Which options go with which method, from parse_hba_auth_opt in PostgreSQL's hba.c.
    // clientcert and clientname are not here: they go with hostssl lines of any method.
    private static final Map<String, Set<String>> OPTIONS = Map.of(
            "ident", Set.of("map"),
            "peer", Set.of("map"),
            "cert", Set.of("map"),
            "gss", Set.of("map", "krb_realm", "include_realm"),
            "sspi", Set.of("map", "krb_realm", "include_realm", "compat_realm", "upn_username"),
            "pam", Set.of("pamservice", "pam_use_hostname"),
            "ldap", Set.of("ldapurl", "ldaptls", "ldapscheme", "ldapserver", "ldapport", "ldapbinddn", "ldapbindpasswd",
                    "ldapsearchattribute", "ldapsearchfilter", "ldapbasedn", "ldapprefix", "ldapsuffix"),
            "radius", Set.of("radiusservers", "radiusports", "radiussecrets", "radiusidentifiers"),
            "oauth", Set.of("map", "issuer", "scope", "validator", "delegate_ident_mapping"));

    static final Set<String> DB_KEYWORDS = Set.of("all", "sameuser", "samerole", "samegroup", "replication");

    private static final Address LOOPBACK4 = new Address(new byte[] {127, 0, 0, 1}, Address.prefixMask("8", 4));
    private static final Address LOOPBACK6 = new Address(Address.parseIp("::1"), Address.prefixMask("128", 16));

    private static final String ORDER = "the order is: type, database, user, address (not on 'local' lines), method";

    static Rule parse(Row row) throws BadLine {
        List<List<Token>> f = row.fields();
        String type = single(f, 0, "connection type");
        if (type.startsWith("\ufeff")) {
            throw new BadLine("the file starts with an invisible mark (a BOM) that some Windows editors add",
                    "save the file again as UTF-8 without BOM");
        }
        if (!KINDS.containsKey(type)) {
            throw new BadLine("unknown connection type '" + type + "'",
                    "start the line with local, host, hostssl, hostnossl, hostgssenc or hostnogssenc");
        }
        if (f.size() < 2) throw new BadLine("no database, user or method", ORDER);
        if (f.size() < 3) throw new BadLine("no user or method", ORDER);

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
                String one = parts[0] + (ip.length == 4 ? "/32" : "/128");
                if (parts.length == 2) {
                    mask = Address.prefixMask(parts[1], ip.length);
                    if (mask == null) {
                        throw new BadLine("bad mask in '" + host.text() + "'",
                                "the number after / goes from 0 to " + ip.length * 8 + "; " + one + " is one machine");
                    }
                } else {
                    // Old style: the mask is a column of its own.
                    String m = f.size() > next ? single(f, next, "mask") : "";
                    mask = Address.parseIp(m);
                    if (mask == null || mask.length != ip.length) {
                        throw new BadLine("'" + host.text() + "' has no mask", "for one machine write " + one);
                    }
                    next++;
                }
                range = new Address(ip, mask);
                host = null;
            } else if (parts.length == 2) {
                throw new BadLine("'" + host.text() + "' is not an IP range",
                        "correct the address, or for a host name leave out the /" + parts[1]);
            }
        }

        String method = single(f, next++, "method");
        if (!METHODS.contains(method)) {
            throw new BadLine("unknown method '" + method + "'",
                    METHODS.contains(method.toLowerCase(java.util.Locale.ROOT)) ? "write it in lowercase" : "usually scram-sha-256; " + ORDER);
        }
        if (method.equals("peer") && !type.equals("local")) {
            throw new BadLine("'peer' only works on 'local' lines", "write scram-sha-256 instead of peer");
        }
        if (method.equals("gss") && type.equals("local")) {
            throw new BadLine("'gss' does not work on 'local' lines", "write peer instead of gss");
        }
        if (method.equals("cert") && !type.equals("hostssl")) {
            throw new BadLine("'cert' only works on 'hostssl' lines", "write hostssl instead of " + type);
        }
        return new Rule(row.line(), type, f.get(1), f.get(2), range, host, method,
                options(type, method, f.subList(next, f.size())));
    }

    /** Reads the name=value options. Never puts their text in a message: they can hold a password. */
    private static Map<String, String> options(String type, String method, List<List<Token>> fields) throws BadLine {
        Set<String> known = new TreeSet<>(OPTIONS.getOrDefault(method, Set.of()));
        if (type.equals("hostssl")) known.addAll(List.of("clientcert", "clientname"));
        String fix = (known.isEmpty() ? "a '" + type + "' line with '" + method + "' takes no options"
                : "options here: " + String.join(", ", known)) + ". Put quotes around a value with a space or comma";

        Map<String, String> out = new LinkedHashMap<>();
        for (List<Token> field : fields) {
            for (Token t : field) {
                String[] pair = t.text().split("=", 2);
                if (pair.length < 2) throw new BadLine("something after the method is not name=value", fix);
                if (!known.contains(pair[0])) {
                    boolean elsewhere = pair[0].startsWith("client") || OPTIONS.values().stream().anyMatch(o -> o.contains(pair[0]));
                    throw new BadLine(elsewhere ? "an option after the method does not go with '" + type + "' and '" + method + "'"
                            : "an option after the method has a name PostgreSQL does not know", fix);
                }
                out.put(pair[0], pair[1]);
            }
        }

        String clientcert = out.getOrDefault("clientcert", "verify-full");
        if (!Set.of("verify-ca", "verify-full").contains(clientcert) || method.equals("cert") && clientcert.equals("verify-ca")) {
            throw new BadLine("PostgreSQL 14 and newer do not accept this clientcert value", "write clientcert=verify-full");
        }
        if (!Set.of("CN", "DN").contains(out.getOrDefault("clientname", "CN"))) {
            throw new BadLine("clientname can only be CN or DN", "write clientname=CN");
        }
        if (method.equals("ldap")) {
            boolean simple = out.containsKey("ldapprefix") || out.containsKey("ldapsuffix");
            boolean search = out.keySet().stream().anyMatch(o -> o.startsWith("ldapbind") || o.startsWith("ldapsearch") || o.equals("ldapbasedn") || o.equals("ldapurl"));
            String ways = "use ldapprefix/ldapsuffix, or ldapurl/ldapbasedn with the ldapbind and ldapsearch options";
            if (simple && search) throw new BadLine("'ldap' has options for two ways of logging in at once", ways);
            if (!simple && !out.containsKey("ldapbasedn") && !out.containsKey("ldapurl")) throw new BadLine("'ldap' does not say how to find the user", ways);
            if (out.containsKey("ldapsearchattribute") && out.containsKey("ldapsearchfilter")) {
                throw new BadLine("ldapsearchattribute and ldapsearchfilter cannot go together", "keep one of them");
            }
        }
        require(out, method, "radius", "radiusservers", "radiussecrets");
        require(out, method, "oauth", "issuer", "scope");
        return out;
    }

    private static void require(Map<String, String> options, String method, String forMethod, String... names) throws BadLine {
        if (method.equals(forMethod) && !options.keySet().containsAll(List.of(names))) {
            throw new BadLine("'" + method + "' needs both " + String.join(" and ", names), "add the missing option after the method");
        }
    }

    private static String single(List<List<Token>> fields, int i, String what) throws BadLine {
        if (i >= fields.size()) throw new BadLine("no " + what, ORDER);
        if (fields.get(i).size() > 1) {
            throw new BadLine("only one " + what + " is allowed per line", "write one line for each " + what);
        }
        return fields.get(i).get(0).text();
    }

    /** True if every connection that matches other would already have matched this rule. */
    boolean covers(Rule other) {
        return covers(other, KINDS.get(other.type));
    }

    /** The same, for only the connections of other that use no encryption. */
    boolean coversUnencrypted(Rule other) {
        return covers(other, Set.of("plain"));
    }

    private boolean covers(Rule other, Set<String> kinds) {
        return KINDS.get(type).containsAll(kinds)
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
        return type.equals("local") || host.is("samehost") || host.text().equalsIgnoreCase("localhost");
    }

    /** Open to everyone, or so close to it that the mask hardly matters. */
    boolean isEveryone() {
        return range != null ? range.prefix() < 8 : host != null && host.is("all");
    }

    boolean allowsUnencrypted() {
        return KINDS.get(type).contains("plain");
    }

    /** The client must show a certificate signed by the server's own CA. */
    boolean needsCertificate() {
        return method.equals("cert") || options.containsKey("clientcert");
    }

    /** 'trust' lets anyone in, unless the client certificate has to carry the user's name. */
    boolean isOpenTrust() {
        return method.equals("trust") && !"verify-full".equals(options.get("clientcert"));
    }

    boolean allowsSuperuser() {
        return users.stream().anyMatch(u -> u.is("all") || u.text().equals("postgres"));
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
