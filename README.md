# pghbalint

[![tests](https://github.com/subnetsmith/pghbalint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/pghbalint/actions/workflows/ci.yml)

Reads PostgreSQL's `pg_hba.conf` and flags rules that let too many people in, rules that never run, and lines that make PostgreSQL refuse the file.

```
$ printf 'host all all 0.0.0.0/0 scram-sha-256\nhost all bob 0.0.0.0/0 reject\n' | java -jar pghbalint.jar -
    1  MEDIUM  open-to-all     any user (superusers too) can try to log in from any address; list your own network instead
    1  LOW     no-tls          'host' also allows connections without TLS, so queries and data can be read on the way; use hostssl
    2  HIGH    dead-rule       never used: line 1 already matches all of this, so this reject blocks nobody. Move it above

3 findings: 1 high, 1 medium, 1 low
```

## Install

```
curl -LO https://github.com/subnetsmith/pghbalint/releases/latest/download/pghbalint.jar
```

Run it with `java -jar pghbalint.jar` (Java 17 or newer). No other dependencies.

## Use

Check a file. This sample is `sample/pg_hba.conf`, with made-up names and addresses.

```
$ java -jar pghbalint.jar sample/pg_hba.conf
    2  MEDIUM  trust           no password for any user (superusers too): every account and program on this server gets in
    6  MEDIUM  wide-mask       PostgreSQL reads this as all of 192.168.50.0/24, not one machine; for one machine use /32
    9  MEDIUM  swallowed-line  the comment above ends in '\', so PostgreSQL 14 and newer read this line as part of that comment
   11  HIGH    cleartext       'password' sends the real password, and this line allows it without TLS; use hostssl
   12  MEDIUM  keyword-case    'ALL' is read as a name, not as everything; the keyword is lowercase 'all'
   13  MEDIUM  open-to-all     any user (superusers too) can try to log in from any address; list your own network instead
   13  LOW     md5             MD5 passwords are deprecated since PostgreSQL 18; set new passwords with password_encryption = 'scram-sha-256', then use scram-sha-256 here
   13  LOW     no-tls          'host' also allows connections without TLS, so queries and data can be read on the way; use hostssl
   14  HIGH    dead-rule       never used: line 13 already matches all of this, so this reject blocks nobody. Move it above

9 findings: 2 high, 5 medium, 2 low
```

The first column is the line number. Exit code 1 means something was found, 2 means the file could not be read. A clean file gives exit code 0:

```
$ java -jar pghbalint.jar sample/good.conf

0 findings: 0 high, 0 medium, 0 low
```

Check the file your own server uses (`-` reads from a pipe):

```
sudo cat "$(sudo -u postgres psql -XAtc 'show hba_file')" | java -jar pghbalint.jar -
```

## What it checks

| Rule | Why it matters |
|------|----------------|
| `dead-rule` | PostgreSQL uses the first line that matches and stops. A `reject` below a wider allow blocks nobody. |
| `trust` | No password at all. High from the network, medium on the server itself. |
| `cleartext` | `password`, `ldap`, `pam`, `radius` and `bsd` send the real password, here without TLS. |
| `ident` | Believes the user name the other machine claims. |
| `open-to-all` | Any address can try to log in. |
| `wide-mask` | `192.168.50.20/24` is the whole network, not one machine. |
| `swallowed-line` | A comment ending in `\` hides the next line (PostgreSQL 14 and newer). |
| `keyword-case` | `ALL` is a database or user called ALL, not everything. |
| `bad-line` | One bad line and PostgreSQL refuses the whole file. |
| `md5`, `no-tls` | Old password hashes, and data that can be read on the way. |
| `include` | Rules in another file that were not checked. |

## Why it's useful

PostgreSQL tells you if the file can be read, not if it does what you meant.
The order of lines decides who gets in, and nothing warns you when a rule can never match.
This shows those rules, with the line that beats them.

## How it works

- It splits lines the way PostgreSQL does: commas make lists, quotes turn keywords into plain names, and `\` joins lines before comments are removed.
- Each rule becomes four sets: connection kinds (socket, plain, TLS, GSS), databases, users and addresses.
- A rule is dead when one earlier rule contains all four of its sets. For addresses that is a bit comparison of the two masks.
- `all` does not include `replication`, and IPv4 ranges never contain IPv6 ones, as in PostgreSQL.
- The tests on GitHub put the samples into a real PostgreSQL and check that it refuses the same lines, and that a late `reject` really does nothing.

## Limits

- It reads one file. It does not follow `include` lines or `@file` lists.
- A rule covered only by several earlier rules together is not reported.
- It does not know who is in a `+role`, what a `/regex` matches or where a host name points.
- It does not check the options after the method, or whether `listen_addresses` or a firewall already blocks the port.
- IPv6 addresses with a zone (`fe80::1%eth0`) are not understood.

It only reads the file you give it and never connects to anything. Only use it on systems you own or have permission to check.

Build from source with `sh build.sh` (runs the tests, then makes `pghbalint.jar`).
