package pghbalint;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/** An IP range: an address and a mask of the same length (4 bytes for IPv4, 16 for IPv6). */
public record Address(byte[] ip, byte[] mask) {

    /** Reads an IP, or returns null. Never does a DNS lookup. */
    static byte[] parseIp(String s) {
        if (s.matches("(0[xX][0-9a-fA-F]+|\\d+)(\\.(0[xX][0-9a-fA-F]+|\\d+)){0,3}")) return parseIpv4(s.split("\\."));
        // With a ':' and only these characters Java treats the text as an IPv6 literal, not a host name.
        // PostgreSQL does not compare the zone in fe80::1%eth0, so it can go.
        if (s.contains(":")) s = s.replaceFirst("%.*", "");
        if (!s.contains(":") || !s.matches("[0-9a-fA-F:.]+")) return null;
        try {
            byte[] b = InetAddress.getByName(s).getAddress();
            if (b.length == 16) return b;
            // Java turns ::ffff:1.2.3.4 into IPv4; PostgreSQL keeps it IPv6, so put the prefix back.
            byte[] full = new byte[16];
            full[10] = full[11] = (byte) 0xff;
            System.arraycopy(b, 0, full, 12, 4);
            return full;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /**
     * Follows the C library PostgreSQL asks: the last number fills all the bytes that are left, so
     * "192.168.1" means 192.168.0.1 and not 192.168.1.0. A leading 0 means octal, 0x hex.
     */
    private static byte[] parseIpv4(String[] parts) {
        byte[] out = new byte[4];
        try {
            for (int i = 0; i < parts.length; i++) {
                boolean last = i == parts.length - 1;
                long n = Long.decode(parts[i]);
                if (n >= (last ? 1L << (8 * (4 - i)) : 256)) return null;
                for (int b = last ? 3 : i; b >= i; b--) {
                    out[b] = (byte) n;
                    n >>= 8;
                }
            }
        } catch (NumberFormatException e) {
            return null;
        }
        return out;
    }

    /** /24 as a mask of the given byte length, or null if the prefix is not valid. */
    static byte[] prefixMask(String prefix, int bytes) {
        if (!prefix.matches("\\d{1,3}") || Integer.parseInt(prefix) > bytes * 8) return null;
        int bits = Integer.parseInt(prefix);
        byte[] mask = new byte[bytes];
        for (int i = 0; i < bits; i++) mask[i / 8] |= (byte) (0x80 >> (i % 8));
        return mask;
    }

    /** True if every address in other is also in this range. */
    boolean covers(Address other) {
        if (ip.length != other.ip.length) return false;
        for (int i = 0; i < ip.length; i++) {
            boolean maskIsLooser = (mask[i] & other.mask[i]) == mask[i];
            if (!maskIsLooser || ((ip[i] ^ other.ip[i]) & mask[i]) != 0) return false;
        }
        return true;
    }

    /** How many bits must match: the 24 in /24. */
    int prefix() {
        int bits = 0;
        for (byte b : mask) bits += Integer.bitCount(b & 0xff);
        return bits;
    }

    /** True for a mask like 0.0.0.255, which no /prefix can describe. PostgreSQL accepts it. */
    boolean hasOddMask() {
        return !Arrays.equals(mask, prefixMask(String.valueOf(prefix()), mask.length));
    }

    /** The first address of the range: 192.168.1.50/24 gives 192.168.1.0. */
    Address network() {
        byte[] net = ip.clone();
        for (int i = 0; i < net.length; i++) net[i] &= mask[i];
        return new Address(net, mask);
    }

    /** Address bits set outside the mask, which PostgreSQL ignores without a word. */
    boolean hasHostBits() {
        return !Arrays.equals(ip, network().ip);
    }

    @Override
    public String toString() {
        return text(ip) + (hasOddMask() ? " mask " + text(mask) : "/" + prefix());
    }

    static String text(byte[] address) {
        try {
            return InetAddress.getByAddress(address).getHostAddress();
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e); // only for a wrong length, which the parsers rule out
        }
    }
}
