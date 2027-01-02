# The arrival test

A healthy forwarder can still send nothing. This test makes real events on a host and checks that each one reached a real receiver.

hyperi-agent and the endpoint integrations share the cases and the checker in this folder. The Linux and macOS integrations each keep a pinned copy so their tests run without hyperi-agent.

## Run it

Use a throwaway host, because the cases change accounts, startup entries and other security settings before they undo them. Run the commands below in the folder above `tests`. The checker is one file with no packages to install, and runs on RHEL 9's own python3 and later ones.

1. Start [dfe-receiver](https://github.com/hyperi-io/dfe-receiver) and its broker. Syslog over TCP is on 12201 and 12205, over UDP on 1514, and HTTP senders use 8080. `SYSLOG_AUDIT_PORT`, `SYSLOG_PORT`, `SYSLOG_UDP_PORT` and `HTTP_PORT` move them. It listens on 127.0.0.1 alone: for a forwarder on another host, set `RECEIVER_ADDRESS` to the IP address of this host that the forwarder can reach. A sender that takes only an `https://` address needs `server.tls` set in `receiver.yaml`, with a P-384 certificate where its profile is `cnsa2`.

   ```bash
   docker compose -f tests/arrival/compose.yaml up -d
   ```

2. Point the forwarder at that host. hyperi-agent's HTTP sink needs `delivered_status: [200, 202]` there. Then print the commands with a new marker each run, and run them as root or in an elevated PowerShell.

   ```bash
   python3 tests/arrival/arrived.py plan --os linux --level low --have audit --marker run4821 --lines 200
   ```

3. Read what arrived and check it.

   ```bash
   docker compose -f tests/arrival/compose.yaml exec -T kafka /opt/kafka/bin/kafka-console-consumer.sh \
     --bootstrap-server localhost:9092 --topic main_land --from-beginning --timeout-ms 5000 > arrived.ndjson
   python3 tests/arrival/arrived.py check --os linux --level low --have audit --marker run4821 --lines 200 arrived.ndjson
   ```

   It prints `4 events and 200 lines arrived` and exits 0, or names each event that is missing and exits 1.

4. Take it down with `docker compose -f tests/arrival/compose.yaml down -v`.

## What has to hold

- With the receiver up, each numbered line and each audit record arrives once.
- After an outage nothing is missing and a record may come twice. Stop the receiver, run the commands, start it and check with `--outage`.
- Plain syslog has no acknowledgement. There a line counts as lost only when it was sent after the listener was back, so give `check` that line's number with `--first`.
- No level collects a program's own line on a Mac. There, make the numbered lines from an event the forwarder does collect: `check` looks for `<marker> line 00001 end` in any field but a program's arguments.
- An audit record or a Windows event is checked by its fields, because its rendered message changes with the OS's language and version. The program's line and the new account on Linux are checked by the text of the line.

## The native receiver

The same commands and the same `check` also cover the receiver each OS ships: an rsyslog server for Linux and macOS, and a Windows Event Collector for Windows. `check` reads JSON or plain text, one record a line. A Windows event has to be JSON, with the name of its log in one field and its id in a field named `EventID` or `event_id`.

For hyperi-agent on a collector, the `collector` stage of [test-msi.ps1](../../installer/test-msi.ps1) makes the events on a host that subscribes to itself, which needs no domain.

## Add a case

[cases.json](cases.json) has one entry an event, with a part for each OS that can show it:

- `do` and `undo` are the commands, with `{marker}` where the run's marker goes.
- `by` is the lowest level that collects it, and `none` leaves it out.
- `needs` names what the host must have first: `audit` for auditd's rules, `integration` for the macOS integration.
- `has` lists the patterns the record must match. Windows also gives the `log` and event `ids`.
- `logged` leaves out the arguments of the program that wrote the line, which have its text too.
- `goal` is the row of [goals.json](../../rules/profiles/goals.json) the event stands for, and `scripts/test_arrived.py` checks the level against it.
