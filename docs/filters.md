# Filters

Drop records at the host, before they cost bandwidth or ingest. A filter is a CEL expression, and a record it matches is dropped.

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

A filter on a source (`file`, `windows_event_log`, `journald`) runs before the agent adds tags and fields, so it sees the record as read. A filter on the sink runs after them, so one rule covers every source. A service definition's log part takes filters too, and `discover.overrides.<id>.filters` changes a found service's rules without editing its definition. The action is `drop`, the default.

A rule reads `source.type`, `source.name` and everything under `event`. A Windows event has `event.system.event_id`, `event.system.provider` and `event.event_data.<Name>`. A file line has `event.message` and `event.path`, plus `event.fields.<name>` when the source has a `format`.

Plain comparisons and the operators `&&`, `||` and `!` work as they are. Regular expressions, iteration and time functions need `pipeline.allow_complex_filters: true`. `hyperi-agent validate` refuses a rule that doesn't compile, or one that needs those functions without the setting, and names the rule by its index.

A dropped record's position still moves on, so a restart doesn't read it again. A rule that can't judge a record, such as one comparing a number to text, keeps it. The heartbeat counts a source's drops in that source's `dropped`, and the sink's in `filtered`.
