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

A filter on a source runs before the agent adds tags and fields, so it sees the record as read. A filter on the sink runs after them, so one rule covers every source. A service definition's log part takes filters too, and `discover.overrides.<id>.filters` changes a found service's rules without editing its definition. The action is `drop`, the default, `mask` or `keep`.

A rule reads `source.type`, `source.name` and everything under `event`. A Windows event has `event.system.event_id`, `event.system.provider` and `event.event_data.<Name>`. A file line has `event.message` and `event.path`, plus `event.fields.<name>` when the source has a `format`. Journal entries keep journald's field names, such as `event.MESSAGE` and `event._SYSTEMD_UNIT`.

Plain comparisons and the operators `&&`, `||` and `!` work as they are. Regular expressions, iteration and time functions need `pipeline.allow_complex_filters: true`. `hyperi-agent validate` refuses a rule in the config that doesn't compile, or one that needs those functions without the setting, and names the rule by its index. The agent checks service definition rules and profiles against the setting when it runs them, and `validate` doesn't check them. With the setting off, a found service whose rules need those functions isn't read, and the log says why at every rescan.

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

Mask rules run first, in order, so a drop rule sees the masked text. `field` must sit under `event`. Where it holds a list, each string in the list is masked.

A `keep` rule cuts a record the drops let through to the `fields` it lists, each a path under `event`, and removes everything else under `event`. It runs last, so drop rules still read the whole record. A missing field compares as null, so `event.dns.type != ""` is true where `dns` is absent: test for the values you expect instead.

The Windows default selection masks passwords and tokens in process command lines (Security 4688, and Sysmon 1 in both `CommandLine` and `ParentCommandLine`), PowerShell script blocks (4104), pipeline output (4103), and the Windows PowerShell log's 400, 403, 600 and 800, whose unnamed `data` holds the host's command line and the pipeline's: the value after a flag such as `-Password`, `-pw` or `/token:`, after `password=` as `sc.exe` takes it, after `net user <name>`, after the share or `/user:<name>` of `net use`, after `ConvertTo-SecureString`, the password in a URL's `user:password@`, in a script a `$...password = ` assignment, and in 4103 and 800 a parameter named like a password. Short flags such as `-p` and `-u` mean too many other things to mask. The same masks cover each of these events' rendered `message`, which repeats the command line or script, 4103's `ContextInfo`, which holds its host's command line, and the raw `xml` of an event that did not parse. `collection.keep_credentials: true` sends them as written. These masks are source rules, so `hyperi-agent tap --before-filter` shows the masked text: it shows records after the source's rules and before the sink's.
