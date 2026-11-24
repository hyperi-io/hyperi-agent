# Default collection

With no `sources` in the config, the agent picks what to read from the host. Service discovery adds the services it finds on top ([services.md](services.md)).

| OS | Reads |
|---|---|
| Linux | `auth.log` or `secure`, else the journal's auth and authpriv entries through `journalctl` |
| Windows | The Event Log selection for the `collection` level, plus an overlay per detected role |
| macOS | Nothing. The config lists its sources |

A journal read turns journald's `Suppressed N messages` and `Missed N kernel messages`, and the kernel's `audit_lost` total, into gap records sent ahead of the entry that reported them.

## Windows levels, overlays and the load budget

The MSI installs one query list per level: `low`, `medium` and `high`, each holding the level below. An overlay adds the rules for a role the host has, such as `dc` on a domain controller. They're the query lists WEF uses in edge-integration-windows, merged into one, and every channel but Security, System and Application is optional.

CAPI2/Operational and SMBClient/Operational grant read to Administrators alone, and a domain controller has no local Event Log Readers group for Security. So the MSI adds a read entry for the agent's own account to each, and puts the original back on uninstall.

File tail keys Windows files by a hash of their first 1024 bytes, so a file under 1024 bytes isn't read until it grows past that.

`collection.budget.eps` sets a budget for the default selection, measured over 5 minutes. Over it for 10 minutes, an `auto` level steps down one level, never below `low`. It steps back up after an hour under half the budget, never above `medium`. A pinned level (`collection.level: low`, `medium` or `high`) never steps.

Each step resumes every channel from its last position and is logged with its reason. A channel the higher level adds catches up from where it last stopped, and the two hold times damp a catch-up that goes back over budget. Linux and macOS read the same sources at every level, so there the budget only reports.

The heartbeat's `collection` field has the level, whether it's pinned, the budget, the measured rate, the 10 busiest streams and the last step.
