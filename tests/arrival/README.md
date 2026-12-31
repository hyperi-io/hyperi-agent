# The arrival test

A forwarder can load its config, report healthy and send nothing. This test makes real events on a host and checks that each one reached a real receiver.

hyperi-agent and the Linux, Windows and macOS endpoint integrations share the cases and the checker in this folder. Each integration keeps a pinned copy, so its own test runs without this repo.

## Run it

Use a throwaway host, because the cases add an account and a startup entry before they take them off. The checker is one Python file with no packages to install.

1. Start [dfe-receiver](https://github.com/hyperi-io/dfe-receiver) and its broker. Syslog over TCP is on 12201 and 12205, over UDP on 1514, and HTTP senders use 8080. A sender that takes only an `https://` address needs `server.tls` set in `receiver.yaml`, with a P-384 certificate where its profile is `cnsa2`.

   ```bash
   docker compose -f tests/arrival/compose.yaml up -d
   ```

2. Point the forwarder at that host. Then print the commands with a new marker each run, and run them as root or in an elevated PowerShell.

   ```bash
   python3 arrived.py plan --os linux --level low --have audit --marker run4821 --lines 200
   ```

3. Read what arrived and check it.

   ```bash
   docker compose -f tests/arrival/compose.yaml exec -T kafka /opt/kafka/bin/kafka-console-consumer.sh \
     --bootstrap-server localhost:9092 --topic main_land --from-beginning --timeout-ms 5000 > arrived.ndjson
   python3 arrived.py check --os linux --level low --have audit --marker run4821 --lines 200 arrived.ndjson
   ```

   It prints `4 events and 200 lines arrived` and exits 0, or names each event that is missing and exits 1.

4. Take it down with `docker compose -f tests/arrival/compose.yaml down -v`.

## What has to hold

- With the receiver up, each numbered line and each audit record arrives once.
- After an outage nothing is missing and a record may come twice. Stop the receiver, run the commands, start it and check with `--outage`.
- Plain syslog has no acknowledgement. There a line counts as lost only when it was sent after the listener was back.
- No level collects a program's own line on a Mac. There, make the numbered lines from an event the forwarder does collect: `check` looks for `<marker> line 00001 end` in any record.
- A case is checked by its fields and never by its rendered message, which changes with the OS's language and version.

## The native receiver

The same commands and the same `check` also cover the receiver each OS ships: an rsyslog server for Linux and macOS, and a Windows Event Collector for Windows. `check` reads plain text as well as JSON, one record a line.

## Add a case

[cases.json](cases.json) has one entry an event, with a part for each OS that can show it:

- `do` and `undo` are the commands, with `{marker}` where the run's marker goes.
- `by` is the lowest level that collects it, and `none` leaves it out.
- `needs` names what the host must have first: `audit` for auditd's rules, `integration` for the macOS integration.
- `has` lists the patterns the record must match. Windows also gives the `log` and event `ids`.
- `goal` is the row of [goals.json](../../rules/profiles/goals.json) the event stands for, and `scripts/test_arrived.py` checks the level against it.
