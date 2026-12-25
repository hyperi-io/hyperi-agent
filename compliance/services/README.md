# Service settings

A file in `services/` tells any reader how one service is set, for TLS or for a rule of another kind. The reader knows the file formats. The file says which key holds what, how its value splits and what the service does when nothing sets it.

- Each block of the kind `each` names is judged alone where `when` holds. It has its own setting, or the nearest one round it, or the default. Blocks with the same values give one fact.
- The last value of a key wins, unless `repeat` says each one counts. A key of two words matches the start of the value, and in nginx any use of the first word replaces all those round it.
- The parts of a check are one list. A part with `suites` counts when a version it is for is on, or when the versions aren't known.
- A default is the first row that fits. With no version, one that has a `from` anywhere is `not_set`, and so is a `library` row when the library's own isn't known. The parts that are known still count beside it.
- An include is followed where it stands, up to 2,000 files, 16 MiB and 16 deep. A file, a folder or a pattern that can't be read adds its reason to each check, beside what was found. A pattern that matches nothing isn't a fault, and a plain path that isn't there is.
- In Apache's format, `IfModule`, `IfDefine` and `IfVersion` count as if they held. PostgreSQL's `postgresql.auto.conf` is read last, from the data folder.
- A value goes to the judge as it was written, so a keyword such as `HIGH` comes out as not recognised, and never as a pass.

A site's own check can name a service in place of a file and a format:

```yaml
- id: site.pg-log-connections
  title: PostgreSQL logs connections
  target: PostgreSQL
  read: { setting: { service: postgresql, key: log_connections, default: "off" } }
  want: { one_of: ["on", "true"] }
```
