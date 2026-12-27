# Delivery

The agent sends every record to one receiver at least once, within the limits below. It moves a log's cursor only after the receiver has the record or rejected it. With the [disk queue](#disk-queue) on, it also moves once the queue has synced the record to disk. Rejected records go to a bounded file. Without the queue a log that rotates while the sink is down can lose unread lines.

A record can arrive twice with the same `id`: after a kill, or when a source fails and restarts while its last batch is being sent. Drop the second by `id`.

## Receivers

`sink.type` picks the receiver.

| Type | Receiver gets |
|---|---|
| `http` | JSON batches over HTTPS |
| `syslog` | RFC 5424 messages over TCP or TLS |
| `grpc` | Each batch as one Vector `PushEvents` call |
| `otlp` | OTLP logs, one export per batch |
| `file` | NDJSON at a local path, for tests and air gaps |

- `http` gzips each request unless `gzip: false`, and sends `{"events":[...]}` unless `body` sets another layout. 200, 201 and 204 mean stored by default.
- `syslog` uses octet framing (RFC 6587), with the record as the JSON message body. A record over `max_message_bytes` (64 KiB by default) goes to the reject file.
- `grpc` uses TLS at an `https://` address, or plain at a loopback `http://` one.
- `otlp` goes to an OpenTelemetry collector over gRPC or HTTP/protobuf.
- `file` under systemd writes only to `/var/lib/hyperi-agent` and `/var/log/hyperi-agent`. A path under `/tmp` is a private folder's, removed when the service stops.

A line from a file source arrives as:

```json
{
  "id": "7b5d22ed9c315a90eb02cc1dd9326736",
  "time": null,
  "collected": "2026-12-25T00:40:26.714679889Z",
  "host": { "id": "c8930fd379464f7180f7cf13bed9e4e4", "name": "web1.example", "os": "linux" },
  "agent": { "id": "c8930fd379464f7180f7cf13bed9e4e4", "version": "<version>" },
  "source": { "type": "file", "name": "app" },
  "tags": ["web"],
  "_tags": { "hyperi": { "product": "hyperi-agent", "dataset": "custom.file" } },
  "fields": { "site": "sydney" },
  "stream": "file:app:66305-3780921891",
  "seq": 1,
  "event": { "message": "started", "path": "/var/log/app.log", "offset": 0 }
}
```

`time` is the event's own time where the source knows it, and `event` follows the source's own layout.

A plain `http://` endpoint is rejected unless its host is `localhost` or a loopback address. Syslog on `transport: tcp` is rejected too, unless the sink sets `allow_insecure_transport: true` for a network that protects the traffic. Syslog has no acknowledgement, so a batch counts as delivered once it is written and flushed. A receiver that fails after that loses it.

A status in `delivered_status` counts as delivered. The rest go by these rules:

- 400, 413 and 422 reject the batch.
- A redirect, or any other 4xx but 408 and 429, holds it at the longest backoff. So does a TLS certificate the sink can't trust.
- Anything else is retried with backoff. A `Retry-After` in seconds or as a date holds for up to an hour, with up to a quarter more so a fleet doesn't return together.

202 Accepted is one of those. Add it only for a receiver that stores a record before it answers, as dfe-receiver's `/ingest` does: `delivered_status: [200, 202]`.

A batch the receiver rejects is split in halves until the one rejected record is left, and that record goes to the reject file, `rejects.ndjson` under `state_dir`. It holds 10 MB plus 2 rotated files, 30 MB at most, the oldest dropped first.

A log renamed in its folder is read to its end. With `start: now` that holds across a stop too, except on Windows, on network mounts and for a log with no text yet. One rewritten in place repeatedly is read less often, so lines can be missed.

The start record goes alone first after every start, so a receiver that rejects the agent's envelope is found before a real record could be rejected.

## Disk queue

Without the queue, a failing sink holds the cursors and the sources stop reading. That's safe while the lines wait in their log, but a log rotated away meanwhile takes its unread lines with it. `spool.enabled: true` keeps the sources reading: while the sink fails, batches go to a queue in `spool` under `state_dir`, and drain to the sink oldest first once it answers. A healthy sink never writes to it.

- A batch's cursors move once the sink has it or the queue's sync covers it, every `spool.sync_interval_ms` (500 by default). So a kill or a power cut loses no line its cursor passed.
- The start record goes first, then batches in the order they came, so each stream stays in order.
- At `spool.max_mb` (1024 by default) the queue takes no more. The sources stop and nothing is dropped. It also stops taking batches once its volume is 98% full.
- Turned off with records in it, the queue is still sent, and those records can arrive after newer ones.
- A batch the queue could not keep, such as one a failed sync covered, sends every source back to its stored cursors to read it again.
- A record the receiver rejects on the way out of the queue goes to `rejects.ndjson` under `state_dir`.
- A queue that won't open, such as one whose folder can't be created, leaves the agent running without it. Cursors hold while the sink fails. The log has one error naming the cause, and the heartbeat's `spool.available` is false.
- The heartbeat's `spool` has `available`, the records waiting, their `bytes` on disk and `oldest_age_secs`.

## TLS

Trust comes from the OS certificate store, so an enterprise's roots and intermediates work with no config. `tls.extra_ca` adds PEM roots, and `tls.exclusive` trusts those and nothing else. There's no way to turn verification off: a self-signed receiver needs its certificate in `tls.extra_ca`.

`tls.profile` picks the TLS profile:

- `cnsa2`, the default, takes TLS 1.3 on AES-256-GCM alone. It asks for ML-KEM-1024, then SecP384r1MLKEM1024, then P-384. Certificates are ECDSA P-384 or ML-DSA-87.
- `cnsa2-strict` takes ML-KEM-1024 and ML-DSA-87 certificates alone.
- `public-web`, for a public site, adds TLS 1.2, AES-128-GCM, X25519MLKEM768, X25519, P-256 and the RSA and ECDSA chains public CAs issue.

A receiver that can't meet the profile gets a `tls.exception` on its sink. It needs a `name`, which labels the sink's handshakes in `tls_client_handshakes_total`, and a `reason`, which the agent logs when it first builds the connection. It adds `versions`, `ciphers`, `groups` or `signatures` after the profile's own. `extends` adds a published list, such as `mozilla-intermediate`. For a REST receiver on the public internet, `exception: public-rest` alone adds X25519 and the certificates public CAs issue. For an EdgeStream Hub intake that answers TLS 1.2 only:

```yaml
sink:
  type: http
  endpoints:
    - url: https://intake.example.com/v1/events
  tls:
    exception:
      name: esh-intake
      reason: EdgeStream Hub intake, TLS 1.2 only
      versions: tls12
```

A receiver on a P-256 or RSA certificate, a self-signed one included, takes `signatures: public_pki`. `cnsa2-strict` takes no exception. The profiles and the names an exception takes are scalo's: <https://github.com/hyperi-io/scalo-rs/blob/main/docs/tls-profiles.md>

`cargo build --features fips` runs TLS for every sink on AWS-LC's FIPS 140-3 module, from its 4.x branch. This build is not itself a validated module. The certificates name one 4.x version, tested on Amazon Linux, and the build uses a later 4.x release, which AWS treats as a security update ([FIPS.md](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md)). The agent logs `crypto: FIPS 140-3 module` at start, and exits if the provider isn't in FIPS mode. The Windows module is a DLL (`aws_lc_fips_<version>_crypto.dll`, from the `aws-lc-fips-sys` build output) that sits beside `hyperi-agent.exe`, and the MSI doesn't carry it. No release artefact uses the feature.

The FIPS module is AWS-LC, which is C, because no pure-Rust library holds a FIPS 140-3 certificate. Building it needs CMake and Go, which the default build doesn't, and on Windows Perl, NASM and libclang.

## OTLP

`sink.type: otlp` sends each batch as one OTLP logs export. `protocol: grpc` (the default) calls `LogsService/Export`, and `protocol: http` posts protobuf to `/v1/logs`. `endpoint` is `https://`, or `http://` to a loopback host. `headers` go on every request, as gRPC metadata or HTTP headers. Group Policy and managed preferences reject header values, so set them in the config file. `gzip` is off until asked for, because a collector that doesn't take gzip rejects every request. With `metrics.enabled: true`, the agent's metrics go on the same connection, with the same headers, to `MetricsService/Export` or `/v1/metrics`, unless `metrics.otlp` names another collector ([metrics](metrics.md)).

| Agent record | OTLP |
|---|---|
| `event.message` or `event.MESSAGE`, else the event as JSON | body |
| `event.level`, journal `PRIORITY`, Windows `system.level` | severity number and text |
| `time`, else `collected` | time, to the millisecond |
| `id` | `log.record.uid` |
| `collected` | `hyperi.collected` |
| `agent.version`, where another version wrote the record | `hyperi.agent.version` |
| `source.type`, `source.name` | `hyperi.source.type`, `hyperi.source.name` |
| `stream`, `seq` | `hyperi.stream`, `hyperi.seq` |
| `tags` | `hyperi.tags`, comma separated |
| `_tags.hyperi.<name>` ([routing tags](routing-tags.md)) | `hyperi_<name>`, lists comma separated |
| `fields.<name>`, and the rest of `event` | `fields.<name>`, `event.<path>`, objects as dotted names |
| `host` of a forwarded event | `host.name`, `host.id`, `os.type`, `hyperi.host.via` |
| the agent's own host and identity | resource attributes |

`event.MESSAGE` is the journal's message field. The resource attributes are `service.name` (hyperi-agent), `service.version`, `service.instance.id`, `host.name`, `host.id` and `os.type`.

The collector's OK means it took every record. A partial success that rejects some records fails the batch, which is resent in halves until the rejected records are alone in the reject file. The records the collector took in that batch arrive again. Narrowing assumes the collector rejects the same records each time, so one that decides by load or batch size can send different records to the reject file.

429, 502, 503 and 504 retry. So do gRPC `UNAVAILABLE`, `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`, `OUT_OF_RANGE` and `DATA_LOSS`, and a `RESOURCE_EXHAUSTED` that carries `RetryInfo`. HTTP 401, 403, 404, 405, 407, 410, 421, a 1xx or an unfollowed 3xx holds the batch, as do gRPC `UNAUTHENTICATED`, `PERMISSION_DENIED`, `NOT_FOUND` and `UNIMPLEMENTED`. Every other status rejects it, as the OTLP specification has it.

`tls.extra_ca` takes one file here, and an otlp sink can't sit in `routes`, because the transport can't be held to a proven address. Both protocols trust through the OS verifier.

## Routes and DNS

`sink.type: routes` lists ways to reach the one receiver in order, such as an internal collector and an external one. Records go through the first route whose proof holds.

| Proof | Holds when |
|---|---|
| `verified` | TLS trusting only the route's pinned CA files succeeds |
| `checked` | Default gateway MAC and subnet match, TCP connect accepted |
| `static` | Always. It's never probed |

A proven route connects only to the address its proof checked, and keeps the name for TLS, so an http sink there takes one host and no proxy. An address that stops accepting connections drops the route until a proof passes again. With no route proven the agent holds every cursor where it is. It proves the routes again after 30 seconds, doubling to 5 minutes, and sooner on a network change or a wake from sleep.

A route's name is looked up through the OS, or through the servers in its `dns.servers`. When TCP connects but the TLS proof fails, and no route is `verified`, the agent asks DNS over HTTPS resolvers named by IP. They're Cloudflare, Quad9 and Google by default (`dns.fallback`, `[]` turns it off). It trusts nothing but its built-in roots for them. A different address that passes the proof is used, and the log and the heartbeat's `sink.dns_findings` name the hijack. The same address means the path is intercepted, and no answer means a captive portal. Either way the route holds. While the OS reports a portal the agent asks nothing and waits for the change.

On a network the OS reports as metered, bulk records wait for one that isn't, unless `metered: send`. Gap records and the agent's own records still go. Linux reads metered and portal from NetworkManager and Windows from its connectivity hint. macOS reads metered from the network path and reports no portal.
