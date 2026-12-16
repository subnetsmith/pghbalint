package pghbalint;

import java.util.List;
import java.util.stream.Collectors;

import pghbalint.Checks.Finding;

/** Plain-assert tests, run with "java -ea" so no test library is needed. */
public final class Tests {

    public static void main(String[] args) {
        if (!Tests.class.desiredAssertionStatus()) throw new AssertionError("run with java -ea");
        splitsFieldsLikePostgres();
        backslashJoinsLines();
        addresses();
        stockFileIsClean();
        accessFindings();
        deadRules();
        notDead();
        misreadNames();
        badLines();
        optionsAreNeverPrinted();
        System.out.println("all tests passed");
    }

    static List<Finding> check(String text) {
        return Checks.check(HbaFile.parse(text));
    }

    /** Findings as "line SEVERITY rule", joined with "; ". */
    static String brief(String text) {
        return check(text).stream().map(f -> f.line() + " " + f.severity() + " " + f.rule()).collect(Collectors.joining("; "));
    }

    static void expect(String text, String wanted) {
        String got = brief(text);
        assert got.equals(wanted) : "\nfile:   " + text + "\nwanted: " + wanted + "\ngot:    " + got;
    }

    static String fields(String line) {
        return HbaFile.parse(line).rows.get(0).fields().stream()
                .map(f -> f.stream().map(t -> t.quoted() ? "<" + t.text() + ">" : t.text()).collect(Collectors.joining("+")))
                .collect(Collectors.joining("|"));
    }

    static void splitsFieldsLikePostgres() {
        assert fields("host a,b, c\tall#x").equals("host|a+b+c|all") : fields("host a,b, c\tall#x");
        // A space before the comma ends the field, exactly as in PostgreSQL.
        assert fields("host a ,b").equals("host|a|b") : fields("host a ,b");
        assert fields("local \"my db\" \"a\"\"b\" \"x#y\"").equals("local|<my db>|<a\"b>|<x#y>");
        assert HbaFile.parse("# only\r\n\r\n   \n").rows.isEmpty();
    }

    static void backslashJoinsLines() {
        HbaFile f = HbaFile.parse("local all \\\n  all peer\r\nlocal a b peer");
        assert f.rows.size() == 2 && f.rows.get(0).line() == 1 && f.rows.get(1).line() == 3 : f.rows;
        assert f.swallowed.isEmpty();
        expect("local all all peer\n# C:\\apps\\\nhostssl a b 10.1.1.1/32 reject\n", "3 MEDIUM swallowed-line");
        // Nothing is lost when the next line is also a comment.
        expect("local all all peer\n# one \\\n# two\n", "");
    }

    static void addresses() {
        assert Address.parseIp("10.0.0.256") == null;
        assert Address.parseIp("db.example") == null;
        assert Address.parseIp("10.08.0.1") == null && Address.parseIp("99999999999999999999") == null;
        assert range("192.168.1", "24").network().toString().equals("192.168.0.0/24");
        assert range("10.1.2.3", "32").toString().equals("10.1.2.3/32");
        assert Address.parseIp(":::") == null;
        assert Address.parseIp("::ffff:10.0.0.1").length == 16;
        assert Address.prefixMask("33", 4) == null && Address.prefixMask("x", 4) == null;
        Address lan = range("192.168.50.0", "24");
        assert lan.covers(range("192.168.50.7", "32")) && !lan.covers(range("192.168.51.7", "32"));
        assert !range("192.168.50.7", "32").covers(lan);
        assert !range("0.0.0.0", "0").covers(range("::1", "128"));
        assert range("192.168.50.7", "20").network().toString().equals("192.168.48.0/20");
    }

    static Address range(String ip, String prefix) {
        byte[] b = Address.parseIp(ip);
        return new Address(b, Address.prefixMask(prefix, b.length));
    }

    static void stockFileIsClean() {
        // The rules a Debian or Ubuntu package installs.
        expect("""
                local   all             postgres                                peer
                local   all             all                                     peer
                host    all             all             127.0.0.1/32            scram-sha-256
                host    all             all             ::1/128                 scram-sha-256
                local   replication     all                                     peer
                host    replication     all             127.0.0.1/32            scram-sha-256
                host    replication     all             ::1/128                 scram-sha-256
                """, "");
    }

    static void accessFindings() {
        expect("local all all trust", "1 MEDIUM trust");
        expect("hostssl all all 10.1.0.0/16 trust", "1 HIGH trust");
        expect("hostssl all all all trust", "1 HIGH trust");
        expect("hostssl all all all scram-sha-256", "1 MEDIUM open-to-all");
        expect("host a b 10.1.0.0/16 scram-sha-256", "1 LOW no-tls");
        expect("host a b 10.1.0.0/16 ldap ldapserver=x", "1 HIGH cleartext");
        expect("hostssl a b 10.1.0.0/16 ldap ldapserver=x", "");
        expect("hostssl a b 10.1.0.0 255.255.0.0 md5", "1 LOW md5");
        expect("hostssl a b 10.1.0.0/16 ident", "1 HIGH ident");
        expect("host a b 127.0.0.1/32 ident", "");
        expect("host all all 0.0.0.0/0 reject", "");
        expect("hostssl a b 0.0.0.0/1 cert", "1 MEDIUM open-to-all");
    }

    static void deadRules() {
        String open = "hostssl all all 10.0.0.0/8 scram-sha-256\n";
        expect(open + "hostssl all bob 10.1.1.1/32 reject", "2 HIGH dead-rule");
        expect(open + "hostssl shop,crm bob 10.1.1.1/32 md5", "2 MEDIUM dead-rule");
        expect(open + "hostssl shop bob 10.1.1.1/32 scram-sha-256", "2 LOW dead-rule");
        expect("local all all trust\nlocal all bob scram-sha-256", "1 MEDIUM trust; 2 HIGH dead-rule");
        expect("host all all all reject\nhostssl a b 10.1.1.1/32 cert", "2 MEDIUM dead-rule");
        expect("host a b 10.1.1.1/32 scram-sha-256\nhostssl a b 10.1.1.1/32 scram-sha-256",
                "1 LOW no-tls; 2 MEDIUM dead-rule");
        // Quotes make no difference for a plain name.
        expect("local \"a\" b peer\nlocal a b peer", "2 LOW dead-rule");
    }

    static void notDead() {
        expect("local all all peer\nlocal replication all peer", "");
        expect("local \"all\" all peer\nlocal shop all peer", "");
        expect("local a +staff peer\nlocal a \"+staff\" peer", "");
        expect("local a,b all peer\nlocal b,c all peer", "");
        expect("hostssl a b 0.0.0.0/0 reject\nhostssl a b ::1/128 cert", "");
        expect("hostssl a b db.example reject\nhostssl a b 10.1.1.1/32 cert", "");
        expect("hostssl a b 10.1.1.1/32 cert\nhostnossl a b 10.1.1.1/32 reject", "");
        expect("local a b peer\nhostssl a b 10.1.1.1/32 cert", "");
    }

    static void misreadNames() {
        expect("local ALL bob peer", "1 MEDIUM keyword-case");
        expect("local \"ALL\" bob peer", "");
        expect("hostssl a b 10.1.1.5/24 cert", "1 MEDIUM wide-mask");
        // Looks like 192.168.1.0/24, but the C library reads 192.168.0.1.
        expect("hostssl a b 192.168.1/24 cert", "1 MEDIUM wide-mask");
        expect("hostssl a b 2001:db8::5/64 cert", "1 MEDIUM wide-mask");
    }

    static void badLines() {
        for (String bad : List.of("hots all all 10.1.1.1/32 md5", "local", "local all", "local all all",
                "local all all MD5", "host all all 10.1.1.1 md5", "host all all 10.1.1.1/33 md5",
                "host all all 10.1.1.256/32 md5", "host all all db.example/24 md5", "host all all 10.1.1.1/32",
                "host all all 10.1.1.1/32,10.1.1.2/32 md5", "host all all 127.0.0.1/32 peer",
                "host all all 127.0.0.1/32 cert", "local all all gss", "local all all peer mymap", "", "# nothing")) {
            expect(bad, "1 HIGH bad-line");
        }
        expect("include more.conf\nlocal all all peer", "1 LOW include");
    }

    static void optionsAreNeverPrinted() {
        for (Finding f : check("host a b all ldap ldapbindpasswd=hunter2 hunter2\nhost a b all ldap ldapbindpasswd=hunter2")) {
            assert !f.message().contains("hunter2") : f;
        }
    }
}
