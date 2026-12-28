package pghbalint;

import java.util.ArrayList;
import java.util.List;

/**
 * Splits a pg_hba.conf into rows of fields the way PostgreSQL's own tokenizer
 * (next_token and next_field_expand in src/backend/libpq/hba.c) does.
 */
public final class HbaFile {

    /** One word. Quotes matter: "all" in quotes is a name, all without is a keyword. */
    public record Token(String text, boolean quoted) {
        boolean is(String keyword) {
            return !quoted && text.equals(keyword);
        }
    }

    /** One non-empty line. A field is a list because "alice,bob" is one field with two words. */
    public record Row(int line, List<List<Token>> fields) {}

    public final List<Row> rows = new ArrayList<>();

    /** Lines with real text that a comment ending in a backslash swallowed. */
    public final List<Integer> swallowed = new ArrayList<>();

    public static HbaFile parse(String text) {
        HbaFile file = new HbaFile();
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            int first = i;
            StringBuilder joined = new StringBuilder(lines[i]);
            List<Integer> joinedAt = new ArrayList<>();
            int before = 0; // a backslash left over from the last join does not count again
            // Since PostgreSQL 14 a backslash at the very end of a line joins the next one on.
            while (joined.length() > before && joined.charAt(joined.length() - 1) == '\\' && i + 1 < lines.length) {
                joined.setLength(joined.length() - 1);
                before = joined.length();
                joinedAt.add(before);
                joined.append(lines[++i]);
            }

            Reader in = new Reader(joined.toString());
            List<List<Token>> fields = new ArrayList<>();
            for (List<Token> f = in.field(); !f.isEmpty(); f = in.field()) fields.add(f);
            if (!fields.isEmpty()) file.rows.add(new Row(first + 1, fields));

            // Joining happens before comments are removed, so "# note \" hides the next line.
            for (int n = 0; n < joinedAt.size(); n++) {
                String next = lines[first + n + 1].strip();
                if (in.commentAt >= 0 && in.commentAt < joinedAt.get(n) && !next.isEmpty() && !next.startsWith("#")) {
                    file.swallowed.add(first + n + 2);
                }
            }
        }
        return file;
    }

    /** Walks along one line, character by character. */
    private static final class Reader {
        private final String s;
        private int pos = 0;
        private boolean commaEnded;
        int commentAt = -1;

        Reader(String s) {
            this.s = s;
        }

        /** The next field; empty at the end of the line. A comma straight after a word continues it. */
        List<Token> field() {
            List<Token> words = new ArrayList<>();
            do {
                Token t = token();
                if (t == null) break;
                words.add(t);
            } while (commaEnded);
            return words;
        }

        private Token token() {
            commaEnded = false;
            while (pos < s.length() && (blank(s.charAt(pos)) || s.charAt(pos) == ',')) pos++;

            StringBuilder word = new StringBuilder();
            boolean inQuote = false, wasQuote = false, sawQuote = false, startsQuoted = false;
            while (pos < s.length() && (inQuote || !blank(s.charAt(pos)))) {
                char c = s.charAt(pos);
                if (c == '#' && !inQuote) {
                    commentAt = pos;
                    pos = s.length();
                    break;
                }
                pos++;
                if (c == ',' && !inQuote) {
                    commaEnded = true;
                    break;
                }
                // Two quotes in a row inside quotes stand for one quote character.
                if (c != '"' || wasQuote) word.append(c);
                wasQuote = inQuote && c == '"' && !wasQuote;
                if (c == '"') {
                    inQuote = !inQuote;
                    sawQuote = true;
                    if (word.length() == 0) startsQuoted = true;
                }
            }
            return sawQuote || word.length() > 0 ? new Token(word.toString(), startsQuoted) : null;
        }

        private static boolean blank(char c) {
            return c == ' ' || c == '\t' || c == '\r';
        }
    }
}
