package pghbalint;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import pghbalint.Checks.Finding;
import pghbalint.Checks.Severity;

/** Command line: read pg_hba.conf files (or stdin) and print findings. */
public final class Main {

    // pg_hba.conf files are a few KB. The cap stops a wrong path (a log, a disk
    // image) from being read into memory whole.
    private static final int MAX_BYTES = 5 * 1024 * 1024;

    // One server can run several PostgreSQL versions side by side, so '*' matters.
    private static final List<String> PLACES = List.of(
            "/etc/postgresql/*/*/pg_hba.conf",           // Debian, Ubuntu
            "/var/lib/pgsql/data/pg_hba.conf",           // Fedora, RHEL
            "/var/lib/pgsql/*/data/pg_hba.conf",         // PostgreSQL's own RHEL packages
            "/var/lib/postgresql/data/pg_hba.conf",      // Docker up to 17
            "/var/lib/postgresql/*/docker/pg_hba.conf",  // Docker from 18
            "/var/lib/postgresql/*/data/pg_hba.conf",    // Alpine
            "/var/lib/postgres/data/pg_hba.conf",        // Arch
            "/var/db/postgres/*/pg_hba.conf",            // FreeBSD
            "/opt/homebrew/var/postgres*/pg_hba.conf",   // Homebrew
            "/usr/local/var/postgres*/pg_hba.conf",
            "C:/Program Files/PostgreSQL/*/data/pg_hba.conf");

    private static final String USAGE = """
            usage: java -jar pghbalint.jar [--json] [pg_hba.conf ...]
              Checks PostgreSQL access rules and prints the fix for each problem. It changes nothing.
              No argument: reads the file in $PGDATA and in the usual places on Linux, FreeBSD,
              macOS and Windows, or else pg_hba.conf in the current folder. '-' reads standard input.
              Exit code: 0 nothing found, 1 findings, 2 could not read a file.""";

    private record Result(String file, List<Finding> findings, List<String> notes) {}

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        boolean json = false;
        Set<String> paths = new LinkedHashSet<>();
        for (String arg : args) {
            if (arg.equals("-h") || arg.equals("--help")) {
                System.out.println(USAGE);
                return 0;
            } else if (arg.equals("--json")) {
                json = true;
            } else if (arg.startsWith("--")) {
                return fail("unknown option " + arg + "\n" + USAGE);
            } else {
                paths.add(arg);
            }
        }
        if (paths.isEmpty()) {
            paths = usualFiles();
            if (paths.isEmpty()) {
                return fail("found no pg_hba.conf in the usual places or the current folder"
                        + "\nthe folder may be closed to you: try again with sudo"
                        + "\nor ask PostgreSQL where it is: sudo -u postgres psql -c 'show hba_file'"
                        + "\nthen: java -jar pghbalint.jar path/to/pg_hba.conf");
            }
        }

        List<Result> results = new ArrayList<>();
        for (String path : paths) {
            try {
                HbaFile file = HbaFile.parse(path.equals("-") ? decode(System.in.readNBytes(MAX_BYTES + 1)) : readFile(Path.of(path)));
                List<Finding> findings = Checks.check(file);
                results.add(new Result(path, findings, Checks.notes(file, findings)));
            } catch (IOException | InvalidPathException e) {
                return fail(e.getMessage());
            }
        }
        boolean colour = !json && useColour();
        System.out.print(json ? json(results) : String.join("\n", results.stream().map(r -> text(r, colour)).toList()));
        return results.stream().allMatch(r -> r.findings.isEmpty()) ? 0 : 1;
    }

    private static int fail(String message) {
        System.err.println("pghbalint: " + message);
        return 2;
    }

    // ---- finding and reading ----

    private static Set<String> usualFiles() {
        Set<String> found = new LinkedHashSet<>();
        String pgdata = System.getenv("PGDATA");
        if (pgdata != null && !pgdata.isEmpty()) found.addAll(expand(pgdata + "/pg_hba.conf"));
        for (String place : PLACES) found.addAll(expand(place));
        return found.isEmpty() ? new LinkedHashSet<>(expand("pg_hba.conf")) : found;
    }

    /** The files a path with '*' folders stands for. Folders that cannot be opened are skipped. */
    static List<String> expand(String pattern) {
        // Windows does not allow '*' in a Path, so only the part before it becomes one.
        int star = pattern.indexOf('*');
        if (star < 0) return Files.isRegularFile(Path.of(pattern)) ? List.of(pattern) : List.of();
        int cut = pattern.lastIndexOf('/', star);
        List<Path> level = List.of(Path.of(pattern.substring(0, cut)));
        for (String name : pattern.substring(cut + 1).split("/")) {
            List<Path> next = new ArrayList<>();
            for (Path folder : level) {
                try (var entries = Files.newDirectoryStream(folder, name)) {
                    entries.forEach(next::add);
                } catch (IOException | DirectoryIteratorException e) {
                    // not there, or closed to this user
                }
            }
            level = next;
        }
        return level.stream().filter(Files::isRegularFile).map(Path::toString).sorted().toList();
    }

    private static String readFile(Path p) throws IOException {
        if (!Files.isRegularFile(p)) throw new IOException("not a file: " + p);
        if (!Files.isReadable(p)) throw new IOException("no permission to read " + p + " (try sudo)");
        try (var in = Files.newInputStream(p)) {
            return decode(in.readNBytes(MAX_BYTES + 1));
        }
    }

    // Old files can hold Latin-1 letters in a comment. Those become '?' marks instead of an error.
    private static String decode(byte[] data) throws IOException {
        if (data.length > MAX_BYTES) throw new IOException("over 5 MB, not a pg_hba.conf?");
        return new String(data, StandardCharsets.UTF_8);
    }

    // ---- printing ----

    private static String text(Result r, boolean colour) {
        StringBuilder b = new StringBuilder();
        for (Finding f : r.findings) {
            String sev = String.format("%-6s", f.severity());
            b.append(String.format("%5d  %s  %s [%s]\n", f.line(), colour ? paint(f.severity(), sev) : sev,
                    clean(f.message()), f.rule()));
            b.append("               fix: ").append(clean(f.fix())).append('\n');
        }
        if (!r.findings.isEmpty()) b.append('\n');
        for (String n : r.notes) b.append("note: ").append(clean(n)).append('\n');
        b.append("read ").append(r.file.equals("-") ? "standard input" : clean(r.file)).append('\n');
        b.append(String.format("%d finding(s): %d high, %d medium, %d low\n", r.findings.size(),
                count(r.findings, Severity.HIGH), count(r.findings, Severity.MEDIUM), count(r.findings, Severity.LOW)));
        return b.toString();
    }

    private static long count(List<Finding> findings, Severity s) {
        return findings.stream().filter(f -> f.severity() == s).count();
    }

    private static String paint(Severity s, String text) {
        String code = switch (s) {
            case HIGH -> "1;31";
            case MEDIUM -> "1;33";
            case LOW -> "1;34";
        };
        return "\u001b[" + code + "m" + text + "\u001b[0m";
    }

    /** Colour only when a person is looking, never in a pipe or with NO_COLOR set. */
    private static boolean useColour() {
        String no = System.getenv("NO_COLOR");
        Console c = System.console();
        if (c == null || (no != null && !no.isEmpty())) return false;
        try {
            // Since Java 22 a console exists even in a pipe, and isTerminal() tells them apart.
            // Older versions do not have the method: there, having a console is the answer.
            return (Boolean) Console.class.getMethod("isTerminal").invoke(c);
        } catch (ReflectiveOperationException e) {
            return true;
        }
    }

    /** Text from the file without control codes that could change the terminal. */
    static String clean(String s) {
        return s.replaceAll("\\p{Cntrl}", "?");
    }

    private static String json(List<Result> results) {
        List<String> files = results.stream().map(r -> "{\"file\":" + quote(r.file) + ",\"findings\":["
                + String.join(",", r.findings.stream().map(f -> "{\"line\":" + f.line()
                    + ",\"severity\":" + quote(f.severity().name().toLowerCase(Locale.ROOT)) + ",\"rule\":" + quote(f.rule())
                    + ",\"message\":" + quote(f.message()) + ",\"fix\":" + quote(f.fix()) + "}").toList())
                + "],\"notes\":[" + String.join(",", r.notes.stream().map(Main::quote).toList()) + "]}").toList();
        return "{\"files\":[" + String.join(",", files) + "]}\n";
    }

    static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
}
