# pghbalint

[![tests](https://github.com/subnetsmith/pghbalint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/pghbalint/actions/workflows/ci.yml)

Finds the lines in PostgreSQL's `pg_hba.conf` that let too many people in, never run, or make PostgreSQL refuse the file.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: pghbalint on sample/pg_hba.conf, with its real output: a trust line, a mask that covers a whole network, a line hidden by the comment above it, a password sent without TLS, ALL read as a name, logins from any address and a reject that blocks nobody, each with the fix" src="docs/demo-light.svg">
</picture>

Every finding ends with the fix: what to write instead, or where to move the line.

## Install

```
curl -LO https://github.com/subnetsmith/pghbalint/releases/latest/download/pghbalint.jar
```

It needs Java 17 or newer and nothing else.

## Use

On the server. With nothing after it, it looks in `$PGDATA` and the usual places on Linux, FreeBSD, macOS and Windows, then for `pg_hba.conf` in the current folder. It reads every one it finds and changes nothing. The folder is often closed to normal users, so it may need `sudo`:

```
sudo java -jar pghbalint.jar
```

No Java on the server, or PostgreSQL in Docker? `-` reads from a pipe:

```
ssh user@server "sudo cat /etc/postgresql/17/main/pg_hba.conf" | java -jar pghbalint.jar -
docker exec my-db sh -c 'cat "$PGDATA/pg_hba.conf"' | java -jar pghbalint.jar -
```

This sample is set up well:

```
$ java -jar pghbalint.jar sample/good.conf
read sample/good.conf
0 finding(s): 0 high, 0 medium, 0 low
```

`--json` prints the same for scripts. Exit code is 0 when nothing is found, 1 when something is, 2 on an error. Colour is used only on a terminal, and never when `NO_COLOR` is set.

## What it checks

| Rule | Why it matters |
|------|----------------|
| `dead-rule` | PostgreSQL uses the first line that matches and stops. A `reject` below a wider allow blocks nobody. |
| `trust` | No password at all. High from the network, medium on the server itself. |
| `cleartext` | `password`, `ldap`, `pam`, `radius`, `bsd` and `oauth` send the real password or token, here without TLS. |
| `ldap-cleartext` | PostgreSQL passes the password on to the LDAP server without encryption. |
| `ident` | Believes the user name the other machine claims. |
| `any-realm` | `include_realm=0` lets in the same name from another Kerberos realm. |
| `open-to-all` | Any address can try to log in. Low when the line is only for named users. |
| `wide-mask`, `odd-mask` | `192.168.50.20/24` is the whole network, and a mask of `0.0.0.255` is upside down. |
| `misread-word` | `ALL`, `*`, `%` and `10.0.0.*` are read as plain names, so the line does not do what it seems to. |
| `swallowed-line` | A comment ending in `\` hides the next line (PostgreSQL 14 and newer). |
| `bad-line` | One bad line or option, and PostgreSQL refuses the whole file. |
| `md5`, `no-tls` | Old password hashes, and data that can be read on the way. |

## Why it's useful

PostgreSQL tells you if the file can be read, not if it does what you meant.
The order of lines decides who gets in, and nothing warns you when a rule can never match.
A few mistakes, such as the old `clientcert=1`, stop the file from loading while the `pg_hba_file_rules` view shows no error.

## How it works

- It splits lines the way PostgreSQL does: commas make lists, quotes turn keywords into plain names, and `\` joins lines before comments are removed.
- Each rule becomes four sets: connection kinds (socket, plain, TLS, GSS), databases, users and addresses.
- A rule is dead when one earlier rule contains all four of its sets. For addresses that is a bit comparison of the two masks.
- The same comparison shows when an earlier `hostnossl ... reject` already keeps plain connections out. Then a `host` line gets no TLS warning.
- `test/real-postgres.sh` checks this on every push. It gives the files to a real PostgreSQL, compares which lines it refuses, and logs in to see who really gets through.

## Limits

- It does not follow `include` lines or `@file` lists. It prints a note when it sees them.
- A rule covered only by several earlier rules together is not reported.
- It does not know who is in a `+role`, what a `/regex` matches or where a host name points.
- It does not see `postgresql.conf` or a firewall. `hostssl` lines need `ssl = on`, and `listen_addresses` may already keep the network out.
- It follows PostgreSQL 14 to 18. Methods your build was made without (`bsd` or `sspi` on most Linux systems) are not reported, and of the option values only a few are checked.
- The Docker image and `initdb` start with `trust` for local connections. That is reported too. It matters less when nothing else runs in the container.

It only reads files and never connects to anything. Only use it on systems you own or have permission to check.

Build from source with `sh build.sh` (runs the tests, then makes `pghbalint.jar`).
