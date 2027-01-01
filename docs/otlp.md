# OTLP

`sink.type: otlp` sends each batch as one OTLP logs export, or several once the collector has found one too big. `protocol: grpc` (the default) calls `LogsService/Export`, and `protocol: http` posts protobuf to `/v1/logs`. `endpoint` is `https://`, or `http://` to a loopback host. `headers` go on every request, as gRPC metadata or HTTP headers. Group Policy and managed preferences reject header values, so set them in the config file. `gzip` is off until asked for, because a collector that doesn't take gzip rejects every request. With `metrics.enabled: true`, the agent's metrics go on the same connection, with the same headers, to `MetricsService/Export` or `/v1/metrics`, unless `metrics.otlp` names another collector ([metrics](metrics.md)).

## How a record maps

Each field of a [record](delivery.md#the-record) becomes this part of an OTLP log record, or an attribute with this name:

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
| `threat` ([ATT&CK labels](attack-labels.md)) | `threat.framework`, `threat.technique.*`, `threat.tactic.*` |
| the agent's own host and identity | resource attributes |

`event.MESSAGE` is the journal's message field. The resource attributes are `service.name` (hyperi-agent), `service.version`, `service.instance.id`, `host.name`, `host.id`, `host.arch`, `os.type`, `deployment.environment.name`, `k8s.pod.name` in a Kubernetes pod, and what `OTEL_RESOURCE_ATTRIBUTES` sets.

## What each answer does

The collector's OK means it took every record. A partial success that rejects some records fails the batch, unless `stored_count` is set, which is resent in halves until the rejected records are alone in the reject file. The records the collector took in that batch arrive again. Narrowing assumes the collector rejects the same records each time, so one that decides by load or batch size can send different records to the reject file.

429, 502, 503 and 504 retry. So do gRPC `UNAVAILABLE`, `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`, `OUT_OF_RANGE` and `DATA_LOSS`, and a `RESOURCE_EXHAUSTED` that carries `RetryInfo`. HTTP 401, 403, 404, 405, 407, 410, 421, a 1xx or an unfollowed 3xx holds the batch, as do gRPC `UNAUTHENTICATED`, `PERMISSION_DENIED`, `NOT_FOUND` and `UNIMPLEMENTED`. Every other status rejects it, as the OTLP specification has it.

## Trust and tokens

Both protocols trust through the OS verifier, or your CA file alone with `tls.exclusive`. A CA file that changes is used by the first send 30 seconds after the last look, and a client certificate at the next reload.

`header_files` takes a header's value from a file, such as a token a secret store renews. It has to be a real file that root or the agent owns and nobody else can read, mode 0600 on Unix ([security](security.md#files-that-steer-the-agent)). The agent looks at it again at the first send 30 seconds after the last look, and at once when the collector turns the old value down. Give each collector a file of its own, as the agent can send the new token to the old collector until a reload:

```yaml
sink:
  type: otlp
  endpoint: https://collector.example.com:4317
  header_files:
    authorization: { path: /etc/hyperi-agent/token, prefix: "Bearer " }
```

## A counted answer

A collector's success can mean no more than "in memory", and a proxy can answer it by itself. With `stored_count: { sent_header: x-sent, stored_header: x-stored }` the request says how many records it has, and only an answer that says as many are stored is a delivery. Over HTTP it has to be a 200. The agent keeps its records and sends them again until then.

Set it only for a receiver that answers with the count, as any other would hold everything at the first batch. A batch such a receiver refuses for good is held too, with everything behind it, so watch for a delivery that stops. Only a record too big by itself goes to the reject file. In `routes` it holds for its own route alone, so set it on each one.

TLS profiles, certificates and `routes` work as for the `http` sink ([delivery](delivery.md#tls)).
