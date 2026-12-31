// Project:   hyperi-agent
// File:      crates/agent-core/src/file_tail/container.rs
// Purpose:   CRI and Docker json-file lines, and the pod a CRI log path names
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Container log lines: the CRI text format, Docker's json-file format, and the pod a
//! kubelet log path names.

use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Which stream a container wrote a line to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// Both streams, in the order of their [`slot`](Self::slot).
    pub(super) const ALL: [Self; 2] = [Self::Stdout, Self::Stderr];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }

    /// Where the stream's run of pieces is kept: the two streams interleave in one file.
    pub(super) const fn slot(self) -> usize {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
        }
    }

    fn parse(text: &[u8]) -> Result<Self, String> {
        match text {
            b"stdout" => Ok(Self::Stdout),
            b"stderr" => Ok(Self::Stderr),
            _ => Err("the stream is neither stdout nor stderr".to_owned()),
        }
    }
}

/// One line of a container log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Piece {
    /// The time as the runtime wrote it.
    pub time: String,
    /// `time`, parsed.
    pub at: OffsetDateTime,
    pub stream: Stream,
    /// The bytes as written: a multi-byte character may be split between two pieces, so they
    /// are read as text only once joined.
    pub content: Vec<u8>,
    /// Whether the line ends here. A piece that does not is joined to the next of its stream.
    pub last: bool,
}

/// What a container log line said of itself, carried with the line it makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Origin {
    Parsed {
        /// The time as the runtime wrote it.
        time: String,
        /// `time`, parsed.
        at: OffsetDateTime,
        stream: Stream,
    },
    /// The line was not in the format, and the reason.
    Unparsed(String),
}

/// A CRI line: `<time> <stream> <P|F>[:<more>] <content>`. The kubelet keeps tags after the
/// first `:` for forward compatibility, and they are ignored here.
pub(super) fn parse_cri(line: &[u8]) -> Result<Piece, String> {
    let (time, rest) = split_at_space(line).ok_or("no stream follows the time")?;
    let (stream, rest) = split_at_space(rest).ok_or("no tag follows the stream")?;
    let (tag, content) = split_at_space(rest).unwrap_or((rest, &[]));
    let (time, at) = parse_time(time)?;
    let last = match tag.split(|&b| b == b':').next() {
        Some(b"F") => true,
        Some(b"P") => false,
        _ => return Err("the tag is neither P nor F".to_owned()),
    };
    Ok(Piece {
        time: time.to_owned(),
        at,
        stream: Stream::parse(stream)?,
        content: content.to_vec(),
        last,
    })
}

fn split_at_space(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&b| b == b' ')?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

#[derive(Deserialize)]
struct DockerLine {
    log: String,
    stream: String,
    time: String,
}

/// A Docker json-file line. A `log` with no trailing newline is a piece of a longer line, and
/// the newline of one that has it is dropped, with any carriage return before it.
pub(super) fn parse_docker(line: &[u8]) -> Result<Piece, String> {
    let DockerLine {
        mut log,
        stream,
        time,
    } = serde_json::from_slice(line).map_err(|e| format!("not a json-file line: {e}"))?;
    let (_, at) = parse_time(time.as_bytes())?;
    let stream = Stream::parse(stream.as_bytes())?;
    let last = log.ends_with('\n');
    if last {
        log.pop();
        while log.ends_with('\r') {
            log.pop();
        }
    }
    Ok(Piece {
        time,
        at,
        stream,
        content: log.into_bytes(),
        last,
    })
}

fn parse_time(time: &[u8]) -> Result<(&str, OffsetDateTime), String> {
    std::str::from_utf8(time)
        .ok()
        .and_then(|text| Some((text, OffsetDateTime::parse(text, &Rfc3339).ok()?)))
        .ok_or_else(|| "the time is not RFC 3339".to_owned())
}

/// The pod, container and restart a kubelet log path names.
///
/// The path is `.../pods/<namespace>_<pod>_<uid>/<container>/<n>.log`, with a rotation suffix
/// after `.log` allowed. Neither a pod name nor a uid holds `_`, so the folder splits from the
/// right into uid and pod, and what is left is the namespace. A static pod's folder holds a
/// config hash where the uid would be.
#[must_use]
pub fn pod_fields(path: &Path) -> Option<Map<String, Value>> {
    let name = path.file_name()?.to_str()?;
    let (restart, suffix) = name.split_once(".log")?;
    if !(suffix.is_empty() || suffix.starts_with('.'))
        || !restart.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let restart: u64 = restart.parse().ok()?;
    let container_dir = path.parent()?;
    let container = container_dir.file_name()?.to_str()?;
    let pod_dir = container_dir.parent()?;
    if pod_dir.parent()?.file_name()? != "pods" {
        return None;
    }
    let mut names = pod_dir.file_name()?.to_str()?.rsplitn(3, '_');
    let (uid, pod, namespace) = (names.next()?, names.next()?, names.next()?);
    if [uid, pod, namespace, container]
        .iter()
        .any(|s| s.is_empty())
    {
        return None;
    }
    let mut fields = Map::new();
    fields.insert("namespace".to_owned(), namespace.into());
    fields.insert("pod".to_owned(), pod.into());
    fields.insert("pod_uid".to_owned(), uid.into());
    fields.insert("container".to_owned(), container.into());
    fields.insert("restart".to_owned(), restart.into());
    Some(fields)
}

/// Docker's `config.v2.json` is a few KB. Past this it is not read.
const MAX_DOCKER_CONFIG: u64 = 1 << 20;

/// The container a Docker json-file log path names, with its name and image.
///
/// The path is `.../containers/<id>/<id>-json.log`, with a rotation suffix allowed, and the name
/// and image are from the `config.v2.json` beside it. That file goes through the file trust
/// check, and one that fails it or doesn't parse leaves the id alone.
#[must_use]
pub fn docker_fields(path: &Path) -> Option<Map<String, Value>> {
    let dir = path.parent()?;
    let id = dir.file_name()?.to_str()?;
    let rest = path.file_name()?.to_str()?.strip_prefix(id)?;
    if id.is_empty() || !rest.starts_with("-json.log") || dir.parent()?.file_name()? != "containers"
    {
        return None;
    }
    let mut fields = Map::new();
    fields.insert("container_id".to_owned(), id.into());
    match docker_config(&dir.join("config.v2.json")) {
        Ok(config) => {
            if let Some(name) = config.name {
                fields.insert("container".to_owned(), name.trim_start_matches('/').into());
            }
            if let Some(image) = config.config.and_then(|c| c.image) {
                fields.insert("image".to_owned(), image.into());
            }
        }
        Err(why) => {
            tracing::warn!(path = %dir.display(), %why, "container name and image not read");
        }
    }
    Some(fields)
}

#[derive(Deserialize)]
struct DockerConfig {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Config")]
    config: Option<DockerImage>,
}

#[derive(Deserialize)]
struct DockerImage {
    #[serde(rename = "Image")]
    image: Option<String>,
}

fn docker_config(path: &Path) -> Result<DockerConfig, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_DOCKER_CONFIG {
        return Err(format!("{size} bytes, over {MAX_DOCKER_CONFIG}"));
    }
    let bytes = crate::secret::read_trusted_file(path, crate::secret::Readers::Anyone)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "2016-10-06T00:17:09.669794202Z";

    fn piece(time: &str, stream: Stream, content: &str, last: bool) -> Piece {
        Piece {
            time: time.to_owned(),
            at: OffsetDateTime::parse(time, &Rfc3339).unwrap(),
            stream,
            content: content.as_bytes().to_vec(),
            last,
        }
    }

    #[test]
    fn cri_lines_split_into_time_stream_tag_and_content() {
        let out = Stream::Stdout;
        let cases: &[(&str, Result<Piece, &str>)] = &[
            (
                "2016-10-06T00:17:09.669794202Z stdout F The content of 1",
                Ok(piece(T, out, "The content of 1", true)),
            ),
            (
                "2016-10-06T00:17:09.669794202Z stderr P half a li",
                Ok(piece(T, Stream::Stderr, "half a li", false)),
            ),
            (
                "2016-10-06T00:17:09.669794202Z stdout P:TAG1:TAG2 x",
                Ok(piece(T, out, "x", false)),
            ),
            (
                "2016-10-06T00:17:09.669794202Z stdout F  two  spaces ",
                Ok(piece(T, out, " two  spaces ", true)),
            ),
            (
                "2016-10-06T00:17:09.669794202Z stdout F ",
                Ok(piece(T, out, "", true)),
            ),
            (
                "2016-10-06T00:17:09.669794202Z stdout F",
                Ok(piece(T, out, "", true)),
            ),
            (
                "2016-10-06T00:17:09.669794202+00:00 stdout F x",
                Ok(piece("2016-10-06T00:17:09.669794202+00:00", out, "x", true)),
            ),
            (
                "2016-10-06T00:17:09Z stdout F x",
                Ok(piece("2016-10-06T00:17:09Z", out, "x", true)),
            ),
            ("hello", Err("no stream follows the time")),
            (
                "2016-10-06T00:17:09Z stdout",
                Err("no tag follows the stream"),
            ),
            ("yesterday stdout F x", Err("the time is not RFC 3339")),
            (
                "2016-10-06T00:17:09Z stdin F x",
                Err("the stream is neither stdout nor stderr"),
            ),
            (
                "2016-10-06T00:17:09Z stdout hello world",
                Err("the tag is neither P nor F"),
            ),
            (
                "2016-10-06T00:17:09Z stdout X: x",
                Err("the tag is neither P nor F"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(
                parse_cri(text.as_bytes()),
                want.clone().map_err(str::to_owned),
                "{text}"
            );
        }
        let split = parse_cri(b"2016-10-06T00:17:09Z stdout P price \xe2\x82").unwrap();
        assert_eq!(
            split.content, b"price \xe2\x82",
            "bytes are kept as written"
        );
    }

    #[test]
    fn docker_lines_end_at_a_newline_in_the_log_and_the_newline_is_dropped() {
        let line = |log: &str, stream: &str, time: &str| {
            serde_json::json!({"log": log, "stream": stream, "time": time}).to_string()
        };
        let out = Stream::Stdout;
        let cases: &[(String, Result<Piece, &str>)] = &[
            (
                line("hello\n", "stdout", T),
                Ok(piece(T, out, "hello", true)),
            ),
            (
                line("half a li", "stderr", T),
                Ok(piece(T, Stream::Stderr, "half a li", false)),
            ),
            (line("\n", "stdout", T), Ok(piece(T, out, "", true))),
            (line("a\r\n", "stdout", T), Ok(piece(T, out, "a", true))),
            (line("a\r", "stdout", T), Ok(piece(T, out, "a\r", false))),
            (
                line("tab\t \"q\" \u{e9}\n", "stdout", T),
                Ok(piece(T, out, "tab\t \"q\" \u{e9}", true)),
            ),
            (
                format!(r#"{{"log":"x\n","stream":"stdout","time":"{T}","attrs":{{"a":1}}}}"#),
                Ok(piece(T, out, "x", true)),
            ),
            (
                line("x\n", "stdin", T),
                Err("the stream is neither stdout nor stderr"),
            ),
            (
                line("x\n", "stdout", "later"),
                Err("the time is not RFC 3339"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(
                parse_docker(text.as_bytes()),
                want.clone().map_err(str::to_owned),
                "{text}"
            );
        }
        let bad = [
            "not json",
            r#"{"log":"x\n""#,
            "{}",
            "[]",
            r#"{"log":1,"stream":"stdout","time":"2026-01-02T03:04:05Z"}"#,
        ];
        for text in bad {
            let reason = parse_docker(text.as_bytes()).unwrap_err();
            assert!(
                reason.starts_with("not a json-file line"),
                "{text}: {reason}"
            );
        }
    }

    #[test]
    fn a_pod_log_path_names_the_pod_container_and_restart() {
        let pod_id = "0a1b2c3d-1111-2222-3333-444455556666";
        let named = |namespace: &str, pod: &str, pod_uid: &str, container: &str, n: u64| {
            Some(serde_json::json!({
                "namespace": namespace,
                "pod": pod,
                "pod_uid": pod_uid,
                "container": container,
                "restart": n,
            }))
        };
        let cases = [
            (
                format!(
                    "/var/log/pods/kube-system_coredns-5d78c9869d-x7k2p_{pod_id}/coredns/0.log"
                ),
                named(
                    "kube-system",
                    "coredns-5d78c9869d-x7k2p",
                    pod_id,
                    "coredns",
                    0,
                ),
            ),
            (
                format!(
                    "/host/var/log/pods/cattle-system_rancher-0_{pod_id}/rancher/12.log.20260101-120000"
                ),
                named("cattle-system", "rancher-0", pod_id, "rancher", 12),
            ),
            (
                "/var/log/pods/kube-system_kube-apiserver-node1_9f8e7d6c5b4a/kube-apiserver/3.log"
                    .to_owned(),
                named(
                    "kube-system",
                    "kube-apiserver-node1",
                    "9f8e7d6c5b4a",
                    "kube-apiserver",
                    3,
                ),
            ),
            // The namespace is the rest of the folder, so an `_` in it is kept.
            (
                format!("/var/log/pods/odd_ns_pod_{pod_id}/c/1.log.gz"),
                named("odd_ns", "pod", pod_id, "c", 1),
            ),
            ("/var/log/pods/ns_pod/c/0.log".to_owned(), None),
            (format!("/var/log/other/ns_pod_{pod_id}/c/0.log"), None),
            (format!("/var/log/pods/ns_pod_{pod_id}/c/x.log"), None),
            (format!("/var/log/pods/ns_pod_{pod_id}/c/0.logs"), None),
            (format!("/var/log/pods/ns_pod_{pod_id}/c/0.txt"), None),
            (format!("/var/log/pods/_pod_{pod_id}/c/0.log"), None),
            (format!("/var/log/pods/ns_pod_{pod_id}/0.log"), None),
            ("0.log".to_owned(), None),
        ];
        for (path, want) in cases {
            let got = pod_fields(Path::new(&path)).map(Value::Object);
            assert_eq!(got, want, "{path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_docker_log_path_names_the_container_and_its_config_adds_name_and_image() {
        use std::os::unix::fs::PermissionsExt;

        // (case, config text and mode or none, log file name, fields wanted)
        type Case<'a> = (&'a str, Option<(&'a str, u32)>, &'a str, Option<Value>);

        let good = r#"{"Name":"/web","Config":{"Image":"nginx:1.27"},"State":{}}"#;
        let cases: [Case<'_>; 7] = [
            (
                "name and image",
                Some((good, 0o600)),
                "ID-json.log",
                Some(
                    serde_json::json!({"container_id": "ID", "container": "web", "image": "nginx:1.27"}),
                ),
            ),
            (
                "a rotated file",
                Some((good, 0o644)),
                "ID-json.log.3",
                Some(
                    serde_json::json!({"container_id": "ID", "container": "web", "image": "nginx:1.27"}),
                ),
            ),
            (
                "a name alone",
                Some((r#"{"Name":"/db"}"#, 0o600)),
                "ID-json.log",
                Some(serde_json::json!({"container_id": "ID", "container": "db"})),
            ),
            (
                "a config others can change",
                Some((good, 0o666)),
                "ID-json.log",
                Some(serde_json::json!({"container_id": "ID"})),
            ),
            (
                "a config that isn't JSON",
                Some(("{", 0o600)),
                "ID-json.log",
                Some(serde_json::json!({"container_id": "ID"})),
            ),
            (
                "no config",
                None,
                "ID-json.log",
                Some(serde_json::json!({"container_id": "ID"})),
            ),
            (
                "another container's log",
                Some((good, 0o600)),
                "OTHER-json.log",
                None,
            ),
        ];
        for (case, config, log, want) in cases {
            let root = tempfile::tempdir().unwrap();
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let dir = root.path().join("containers").join("ID");
            std::fs::create_dir_all(&dir).unwrap();
            if let Some((text, mode)) = config {
                let file = dir.join("config.v2.json");
                std::fs::write(&file, text).unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            let got = docker_fields(&dir.join(log)).map(Value::Object);
            assert_eq!(got, want, "{case}");
        }
        assert_eq!(
            docker_fields(Path::new("/var/lib/docker/other/ID/ID-json.log")),
            None
        );
    }
}
