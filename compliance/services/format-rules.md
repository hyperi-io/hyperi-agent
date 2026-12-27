# What each file format adds

These come on top of [the rules for settings, lists and includes](README.md).

## nginx

- A relative path starts at the config's folder.
- A backslash stays unless a quote, another backslash, `t`, `r` or `n` follows it. A closing quote ends the word, and a `)` right after it starts another. Other text there is `error`, but for white space, `;` and `{`.
- A key of two or three words matches the start of the value. Any use of the first word replaces all those round it.
- `443`, `*:443` and `0.0.0.0:443` are one address for `listener`. An address alone has port 80, and `8443-8445` is three.
- An address with a word of `datagram` is for UDP and shares none with TCP. A server that listens for TLS on UDP alone counts TLS 1.3 only, and is `error` with none in its list.
- With `ssl on` a server turns TLS on at each address whose default server it is, for every server there.
- The checks in `listener.checks` are those of the listener's default server before the version in `before`, and each server's own from then on. With no version both count.
- nginx gives a connection the groups of the listener's default server. Each server's own are judged too.
- A server with `ssl_reject_handshake on` shows no certificate, so none is read there. Where every server has it, `tls.certificate` is `off`.

## Apache

- A relative path starts at `ServerRoot`, or at the config's folder with none.
- An include of a folder takes every file under it, one that starts with a dot too.
- A line that ends in a backslash goes on in the next, a comment as well.
- `${NAME}` is a variable. `$NAME` with no braces stays as it is.
- The lines of a `Macro` block are text, so nothing in one is a setting. A `Use` puts them in the config and may fill in names, so each check has an `error`. One in a block that never holds adds none.
- A directive's name with a quote in front is `error`.
- A value in any `If` block but those below, or in a block for a folder, a path or a file, counts beside the one it would replace.
- What stands outside every host is a host too where `SSLEngine` or `Protocol https` turns TLS on there. A certificate there with neither may be for the hosts alone, so it doesn't count.
- A host with no `SSLProtocol`, and none outside the hosts, has that of the first host at its address, and the default only where that one has none. So one that may not hold counts beside the outer one, else beside the first host's.
- Before 2.4.42, or with an OpenSSL before 1.1.1, every host at the address has the first one's `SSLProtocol` whatever it sets. Where neither is known to be that old and one of the two isn't known, both count.
- An address is `*` as `0.0.0.0`, `[::]` or `_default_` too, and an IPv6 one is the same in any spelling. A host's name is never looked up, so it's an address of its own. Where the first host may not hold, the next may be the first as well. Each first host a host may take counts once for each address, and past 100,000 in all each check is `too_large` beside what was read.
- A host's first `SSLCertificateFile` replaces the first of the server round it, and so do its second and third. The server's fourth stays.
- `curve_in`: the first certificate file of a host sets its one group where it holds `EC PARAMETERS`. With no other setting for groups, the check is `error`.
- No `.htaccess` is read.

### Blocks that may not apply

- `IfModule` for `mod_ssl` holds. Its opposite never does.
- Apache reads blocks in order, so a `LoadModule` for `mod_ssl` inside the opposite adds `error` to each check. So does one after an `IfModule` block for it that has an include, a `Define`, an `UnDefine`, a `ServerRoot` or any TLS setting but `SSLRandomSeed`.
- `flags` finds the names Apache starts with. With no such file any `IfDefine` may apply, `!NAME` too, and counts beside the rest.
- With the file, an `IfDefine` for one of its names holds and one for the opposite never does. Any other name may be on the command line, so its block counts beside the rest and `!NAME` holds.
- An `IfDefine` may go either way for a name the config takes away, or one it defines that isn't in that file.
- What a block that never holds includes, defines or sets as `ServerRoot` changes nothing for a TLS check.
- A `Define` in a block that may not apply leaves its name with no known value, unless it has that value already.

## PostgreSQL

- A relative include starts at the folder of the file that names it. `include_dir` takes the files that end in `.conf` and don't start with a dot.
- `postgresql.auto.conf` is read last, from the data folder. A `folder` without the file `version` names is passed over.
- Where the data folder has neither `postgresql.auto.conf` nor `PG_VERSION`, each check says `not_found`.
- A `data_directory` that isn't a whole path is `error`. So is a line PostgreSQL can't read.
- With no maximum the newest version is the library's.
- A switch whose last value is in neither `is` nor `is_off` stops PostgreSQL's start, so it is `error`.
