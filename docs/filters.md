# Filters

Drop records at the host, before they cost bandwidth or ingest. A filter is a [CEL](https://cel.dev/overview/cel-overview) expression, and a record it matches is dropped. The [CEL language definition](https://github.com/cel-expr/cel-spec/blob/master/doc/langdef.md) lists its operators and functions.

```yaml
sources:
  - type: windows_event_log
    name: default
    query_list: 'C:\ProgramData\HyperI\Agent\queries.xml'
    filters:
      - expression: event.system.event_id == 5158
sink:
  type: http
  endpoints: [ { url: "https://ingest.example.com/v1/logs" } ]
  filters:
    - expression: 'source.name == "app" && event.level == "debug"'
```

A filter on a source runs before the agent adds tags and fields, so it sees the record as read. A filter on the sink runs after them, so one rule covers every source. A service definition's log part takes filters too, and `discover.overrides.<id>.filters` changes a found service's rules without editing its definition. The action is `drop`, the default, `mask`, `keep`, `scrub` or `label`.

The top-level `filters` run on every source, joined after the source's own. Each kind of rule runs across both lists, so a top-level `mask` comes before a source's own `drop`:

```yaml
filters:
  - expression: 'has(event.level) && event.level == "debug"'
```

A `label` rule adds [ATT&CK techniques](attack-labels.md#your-own-rules) to a record. It goes on a source or at the top level, never on a sink.

A rule reads `source.type`, `source.name`, `host` and everything under `event`. A sink's rule reads `tags` and `fields` too. With `attack_labels` on, either reads [`threat`](attack-labels.md). A Windows event has `event.system.event_id`, `event.system.provider` and `event.event_data.<Name>`. A file line has `event.message` and `event.path`, plus `event.fields.<name>` when the source has a `format`. Journal entries keep journald's field names, such as `event.MESSAGE` and `event._SYSTEMD_UNIT`. A field name an event repeats has an array, and an event Windows couldn't decode has its error in `event.processing_error_data`.

Plain comparisons and the operators `&&`, `||` and `!` work as they are. Regular expressions, iteration and time functions need `pipeline.allow_complex_filters: true`. `hyperi-agent validate` rejects a rule in the config that doesn't compile, or one that needs those functions without the setting, and names the rule by its index. The agent checks service definition rules and profiles against the setting when it runs them, and `validate` doesn't check them. With the setting off, a found service whose rules need those functions isn't read, and the log says why at every rescan.

A dropped record's position still moves on, so a restart doesn't read it again. A rule that can't judge a record, such as one comparing a number to text, keeps it. The heartbeat counts a source's drops in that source's `dropped`, and the sink's in `filtered`.

## Masking

A `mask` rule rewrites one field and sends the record on. Where its expression matches, each match of `pattern` in `field` is replaced with `replace`, `***` when left out, and `$1` names a group. `pattern` is a Rust regular expression, which runs in time linear in the text.

```yaml
filters:
  - expression: 'source.name == "app"'
    action: mask
    field: event.message
    pattern: '(api_key=)\S+'
    replace: '${1}***'
```

Label rules read the record as its source emits it. Mask rules run next, in order, so a drop rule sees the masked text. `field` must sit under `event`. Where it holds a list, each string in the list is masked.

A `keep` rule cuts a record the drops let through to the `fields` it lists, each a path under `event`, and removes everything else under `event`. Drop rules and scrub rules read the record as it was before the cut.

A rule that compares a missing field doesn't match, `!=` included. To take in records without the field, test for it: `!has(event.dns.type) || event.dns.type != "query"`.

## Masks on the Windows default

A `windows_event_log` source you list yourself, as in the example above, has the scrub alone. The Windows default selection, the one that runs with no `sources`, also masks passwords and tokens in these events:

- process command lines: Security 4688, and Sysmon 1 in both `CommandLine` and `ParentCommandLine`
- PowerShell script blocks (4104) and pipeline output (4103)
- the Windows PowerShell log's 400, 403, 600 and 800, whose unnamed `data` holds the host's command line and the pipeline's

It masks these values:

- the value after a flag such as `-Password`, `-pw` or `/token:`, the flag quoted or not, and after `password=` as `sc.exe` takes it
- the value after `ConvertTo-SecureString`, and a quoted one piped into it
- the password in a URL's `user:password@`, an empty user included (`redis://:password@`)
- the password `net use` and `net user` take
- in a script, a `$...password =` assignment
- in 4103 and 800, a parameter named like a password, and the text given to `ConvertTo-SecureString`

Each becomes `[CREDENTIAL_FIELD_REDACTED]`, except the `net use` and `net user` password, which the scrub's own rules for it turn into `[WINDOWS_NET_USE_PASSWORD_REDACTED]` or `[WINDOWS_NET_USER_PASSWORD_REDACTED]`. A quoted value goes whole, through escapes and casts, and so does one that starts with `/` or `-`. Short flags such as `-p` and `-u` mean too many other things to mask.

The same masks cover each of these events' rendered `message`, which repeats the command line or script. They cover 4103's `ContextInfo`, which holds its host's command line, and the raw `xml` of an event that did not parse. `collection.keep_credentials: true` turns these masks off, though the scrub still masks the credentials it finds. `scrub.mode` doesn't turn them off. These masks are source rules, so `hyperi-agent tap --before-filter` shows the masked text. It shows records after the source's rules and before the sink's.

## Masks on the macOS default

macOS logs a `sudo` that was turned down with its whole command. Where that command runs an Apple tool that takes a password as an argument, everything after the tool's name becomes `[CREDENTIAL_FIELD_REDACTED]`. The mask is on the default `unified_log` source. One you list yourself and the macOS endpoint integration's spool get the scrub alone. The tools are `bputil`, `diskutil`, `dscl`, `dsconfigad`, `dseditgroup`, `dsenableroot`, `dsimport`, `networksetup`, `pwpolicy`, `security` and `sysadminctl`. `collection.keep_credentials: true` turns this off too.

## Known noise

The agent's own Windows and macOS selections can leave out events known to be noise. Each drop is a rule in [rules/noise/](../rules/README.md), with what it hides and the share it saves, and a file with no rules there leaves out nothing. The Event Log or macOS drops the event, so the agent never reads it. Linux has none.

- `noise_filter: false` turns it off, and `noise_filter_except` lists the ids of single drops to turn off. An id this version doesn't have is a warning.
- A source with a `channel`, `query_list` or `predicate` of your own isn't filtered. One that names a query list the MSI installed is, until you change what that list selects. Events other hosts forward to this one are never filtered.
- Where Windows or macOS refuses the query or predicate with the drops in it, the agent logs that once and reads on from the same place without them.
- Nobody can count what the OS left out. The heartbeat's `rules` names the drops the OS is running ([events.md](events.md)).
- The agent drops no noise from the macOS endpoint integration's spool, as the integration has a noise setting and exceptions of its own. The agent's own records and what your filters drop are still left out.

## Scrubbing

Every record a source reads is scrubbed before it's sent, by grippo's scrubber. It finds credentials by gitleaks' rules and grippo's own, under a field name such as `db_password`, and after `password=` or `Authorization:` in free text. The agent adds grippo's `windows-net-use-password` and `windows-net-user-password` rules, for the password `net use` and `net user` take. It finds personal data each confirmed by its own check, such as a Luhn-valid card number or an IBAN. What it finds becomes a token such as `[GITHUB_PAT_REDACTED]` or `[EMAIL_REDACTED]`. It's best effort: what no rule knows goes as written. The rules are in [scrub.md](https://github.com/hyperi-io/grippo-rs/blob/main/docs/scrub.md).

auditd writes a whole command line as hex in `PROCTITLE`, and any argument with a space or a quote in `EXECVE`. The scrub reads that hex and writes it back with the secret masked. A one-letter flag such as `-p` can mean anything, so a password after it goes as written. The exception is `curl -u user:password`, which has its password masked.

```yaml
scrub:
  mode: enforce        # observe counts and changes nothing, off scrubs nothing
  secrets: true
  pii: true
  redaction: mask      # hash writes [<RULE>_<32 hex>], one token for one value
  exclude_rules: [generic-api-key]
  allow_values:
    - stopwords: [example]
      rules: [aws-access-token]
```

`observe` counts what `enforce` would replace and sends every secret it finds as written. To check one new source, set it there with a `scrub` rule. `secrets: false` or `pii: false` turns one family off.

A `scrub` rule decides for the records it matches, the first that matches deciding, with `mode` `enforce` (the default), `observe` or `off`. In a source's filters it takes the place of `scrub.mode` for that source:

```yaml
filters:
  - expression: 'true'
    action: scrub
    mode: off
```

Filters on a sink inside `routes` run on what that route sends. One that doesn't compile is left out with a warning. The scrub runs last at each source, on a record its drops let through, after the Windows masks. A scrub rule in `sink.filters` scrubs a record once more before it's sent, so it adds scrubbing, as where `scrub.mode` is `off`, and `mode: off` there is rejected. The agent's own records, such as the heartbeat, see only the sink's rules.

## Exceptions and hashing

`except_fields` leaves field paths alone, dotted under `event`, exact or ending `.*`. The default is the Windows logon ids, GUIDs and SIDs, Sysmon's process GUIDs and hashes, and harmless fields that sound secret, such as `ElevatedToken`. Setting it replaces that list. `allow_values` leaves a value alone where a regex matches it or a stopword is in it. With no `rules` it covers a secret or personal data, and with `rules` what those gitleaks or grippo rules or personal data checks find. `exclude_rules` takes gitleaks and grippo rule ids, personal data checks such as `email`, or `credential-field` for field names and pairs in text, and those never run.

`redaction: hash` writes a keyed HMAC-SHA384 of the value, so hosts sharing `hash_key_file`, which only the agent's account may read, write one token for one value. The key is at least 16 bytes, and a shorter one stops the agent loading. Without it each install generates its own key into `scrub-hash-key` under `state_dir`. The Group Policy template and the Jamf schema carry `mode`, `redaction` and `hash_key_file`.

The heartbeat's `scrub` totals what was found, and `agent_scrub_findings_total` in [metrics.md](metrics.md) has it by rule, layer and kind. A rule that can't run on log text, such as one gated on a file path, counts as `skipped_rule`.
