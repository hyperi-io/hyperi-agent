# One-way UDP

`sink.type: udp` sends records over a network with no path back, such as a data diode. Nothing confirms a record, so one the link loses is gone. Where the receiver can answer, use OTLP, HTTPS or gRPC ([delivery](delivery.md)).

```yaml
sink:
  type: udp
  address: 192.0.2.10:7400
  delivery: none                  # required: a record can be lost
  allow_insecure_transport: true  # required for another host: nothing is signed or encrypted
```

The receiver is scalo's one-way UDP listener: <https://github.com/hyperi-io/scalo-rs/blob/main/docs/transport/udp.md>

## What gets through

Each batch goes as one message, or several over `max_message_bytes`. Repair packets follow in two halves, and any packets of a message, as many as it has data packets, make it whole. The defaults are sized for 5% of packets lost at random together with one gap of 100 packets.

- A batch counts as delivered once the OS has its packets. Its cursors move then, and the heartbeat's `delivered` counts records sent.
- A send the OS refuses is tried again with backoff, and the address is looked up again.
- A record that is over `max_message_bytes` with its headers goes to the reject file.
- The receiver counts what never came. A stopping agent sends its repair packets and a last count, for 5 seconds at most, so losses at the end are counted too. When the last count is lost or the agent was killed, the receiver counts the sender under `udp_sessions_ended_total{tail="unknown"}`.
- A short record alone takes 6 packets, so small batches cost the most.

A route can't take this sink, as nothing on the far side can prove it's there.

## The rate

Set `rate_bytes_per_sec` so that all the agents together stay under what the slowest hop takes. Above that every extra packet is lost. At the default 10 Mbit/s each, a backlog on 1,000 agents offers 10 Gbit/s.

- The agent rejects a rate too low to send a full batch within one attempt. For a slow link lower `max_message_bytes` and `pipeline.max_bytes`, or raise `pipeline.attempt_timeout_ms`. On the defaults the least is about 245,000 bytes a second, and `hyperi-agent validate` gives yours.
- At 495,000 bytes a second or less, or with a higher `burst_packets`, you may have to raise the receiver's `message_idle_ms` (3000 by default) to over 5 times what repair packets wait. The agent logs a warning with the wait.

## Settings

Every key is under `sink`:

| Key | Default | What it does |
|---|---|---|
| `address` | required | `host:port` |
| `delivery` | required | `none` |
| `allow_insecure_transport` | `false` | sends to another host |
| `sender` | the host name | the name records arrive under |
| `rate_bytes_per_sec` | 1250000 | the most sent, repair packets and packet headers included |
| `datagram_bytes` | 1400 | largest datagram, 576 to 8972 |
| `max_message_bytes` | 1048576 | largest message, 2048 to 64 MiB |
| `repair_percent` | 20 | repair packets for each 100 of data, plus 3 and a gap's |
| `burst_packets` | 100 | longest gap in the link, in packets |
| `filters` | - | rules run before a record is sent |

A datagram has to fit the path, as none is fragmented. When the host's own link is too small, the agent logs an error and holds its place in every log. A smaller link further on loses each full one, and only the receiver's count shows it. A receiver's own `max_message_bytes` must be at least the agents'.

Each record is the JSON the other sinks send. Its host's name, [dataset](routing-tags.md) and time go beside it in the headers `host.name`, `dataset` and `time_unix_nano`.
