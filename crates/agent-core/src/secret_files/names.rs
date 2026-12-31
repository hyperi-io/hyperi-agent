// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/names.rs
// Purpose:   The files under a home that tools, shells and projects keep logins in
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The files under a home that tools, shells and projects keep logins in.

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use super::Place;

/// What is done with a file.
#[derive(Debug, Clone, Copy)]
pub(super) enum Look {
    /// It holds a login and nothing else, so its being there counts, under this name.
    Named(&'static str),
    /// It may be a private key.
    Key,
    /// Its start is searched for tokens.
    Start,
    /// Its end is searched for tokens.
    End,
}

/// A file a tool or a shell keeps at one path below the home.
pub(super) struct Known {
    pub(super) path: &'static str,
    pub(super) look: Look,
    pub(super) place: Place,
}

const fn login(path: &'static str, name: &'static str) -> Known {
    Known {
        path,
        look: Look::Named(name),
        place: Place::Login,
    }
}

const fn settings(path: &'static str) -> Known {
    Known {
        path,
        look: Look::Start,
        place: Place::Login,
    }
}

const fn shell(path: &'static str, look: Look) -> Known {
    Known {
        path,
        look,
        place: Place::Shell,
    }
}

/// Every one of them. docs/secret-files.md lists the same paths.
pub(super) const KNOWN: &[Known] = &[
    login(".aws/credentials", "aws-login"),
    login(".cache/huggingface/token", "huggingface-login"),
    login(".cargo/credentials.toml", "cargo-login"),
    login(".claude/.credentials.json", "claude-login"),
    login(".codex/auth.json", "codex-login"),
    login(
        ".config/gcloud/application_default_credentials.json",
        "gcloud-login",
    ),
    login(".config/gcloud/credentials.db", "gcloud-login"),
    login(".config/git/credentials", "git-login"),
    login(".databrickscfg", "databricks-login"),
    login(".git-credentials", "git-login"),
    login(".kube/config", "kubernetes-login"),
    login(".netrc", "netrc-login"),
    login(".pgpass", "postgresql-login"),
    login(".pypirc", "pypi-login"),
    login(".terraform.d/credentials.tfrc.json", "opentofu-login"),
    login(".vault-token", "vault-login"),
    settings(".aws/config"),
    settings(".claude.json"),
    settings(".claude/mcp.json"),
    settings(".config/gh/hosts.yml"),
    settings(".copilot/config.json"),
    settings(".cursor/mcp.json"),
    settings(".docker/config.json"),
    settings(".gemini/.env"),
    settings(".gradle/gradle.properties"),
    settings(".kiro/settings/mcp.json"),
    settings(".m2/settings.xml"),
    settings(".npmrc"),
    settings(".nuget/NuGet/NuGet.Config"),
    shell(".bash_history", Look::End),
    shell(".zsh_history", Look::End),
    shell(".bash_profile", Look::Start),
    shell(".bashrc", Look::Start),
    shell(".envrc", Look::Start),
    shell(".profile", Look::Start),
    shell(".zshenv", Look::Start),
    shell(".zshrc", Look::Start),
];

/// Whether projects keep logins in a file called `name`.
pub(super) fn is_project_file(name: &str) -> bool {
    let starts = |start: &str| {
        let part = name.get(..start.len());
        part.is_some_and(|part| part.eq_ignore_ascii_case(start))
    };
    let has_end = |end: &&str| {
        let at = name.len().checked_sub(end.len());
        let part = at.and_then(|at| name.get(at..));
        part.is_some_and(|part| part.eq_ignore_ascii_case(end))
    };
    let ends = |ends: &[&str]| ends.iter().any(has_end);
    let is_sample = ends(&[".example", ".sample", ".template", ".dist"]);
    let is_compose = (starts("docker-compose") || starts("compose")) && ends(&[".yml", ".yaml"]);
    let is_settings = starts("appsettings.") && ends(&[".json"]);
    let is_secrets = starts("secrets.") && ends(&[".yml", ".yaml", ".toml", ".json"]);
    let is_env = name.eq_ignore_ascii_case(".env") || starts(".env.");
    let is_one = is_in(name, &["local.settings.json", ".mcp.json"]);
    !is_sample
        && (is_env || is_one || is_compose || is_settings || is_secrets || ends(&[".tfvars"]))
}

/// Whether `name` is one of `list`, in either case.
fn is_in(name: &str, list: &[&str]) -> bool {
    list.iter().any(|one| name.eq_ignore_ascii_case(one))
}

/// Whether the walk leaves out the folder `name`, `depth` folders below the home.
pub(super) fn is_skipped(name: &str, depth: usize) -> bool {
    const BUILT: [&str; 5] = ["node_modules", "target", "vendor", "build", "dist"];
    // macOS asks the person before a program looks in most of these.
    const PRIVATE: [&str; 7] = [
        "library",
        "desktop",
        "documents",
        "downloads",
        "pictures",
        "movies",
        "music",
    ];
    let is_private = cfg!(target_os = "macos") && depth == 0 && is_in(name, &PRIVATE);
    is_private || is_in(name, &BUILT)
}

/// Takes padding or none, as the tools write either.
const LOOSE: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Adds what Docker and npm keep as base64 to the `text` of the file `name`, decoded.
pub(super) fn add_decoded(name: &[u8], text: &mut Vec<u8>) {
    // JSON may put the value on the next line, which in npm's file is another setting.
    let (key, gap, ends): (&str, &[char], &[char]) = match name {
        b"config.json" => ("\"auth\"", &[' ', '\t', '\n', '\r', ':', '"'], &['"']),
        b".npmrc" => ("_auth", &[' ', '\t', '=', '"'], &['\n', '\r', '"']),
        _ => return,
    };
    let shown = String::from_utf8_lossy(text).into_owned();
    let mut rest = &*shown;
    // On from the end of each value, so no text is read twice.
    while let Some((_, after)) = rest.split_once(key) {
        let value = after.trim_start_matches(gap);
        let end = value.find(ends).unwrap_or(value.len());
        let (value, after) = value.split_at(end);
        rest = after;
        if let Ok(decoded) = LOOSE.decode(value.trim()) {
            text.push(b'\n');
            text.extend(decoded);
        }
    }
}

/// Whether `text` has a private key that opens with no passphrase.
///
/// A key that lives on a hardware token is only a handle, so it doesn't count.
pub(super) fn is_open_key(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    text.split("-----BEGIN ").skip(1).any(is_open_block)
}

/// Whether `block`, from the name in its first line on, is such a key.
fn is_open_block(block: &str) -> bool {
    let mut parts = block.split("-----");
    let (Some(kind), Some(body), Some(end)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if end.strip_prefix("END ") != Some(kind) {
        return false;
    }
    // The headers of a locked key aren't base64.
    let body: String = body.split_whitespace().collect();
    let Ok(key) = LOOSE.decode(body) else {
        return false;
    };
    match kind {
        "OPENSSH PRIVATE KEY" => is_open_openssh(&key),
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" | "PRIVATE KEY" => {
            // Each is an ASN.1 sequence.
            key.starts_with(&[0x30])
        }
        _ => false,
    }
}

/// Reads the head of OpenSSH's own form: a cipher, a key derivation and its options, the number
/// of keys, then the first public key, which opens with its type.
fn is_open_openssh(key: &[u8]) -> bool {
    fn field(rest: &mut &[u8]) -> Option<Vec<u8>> {
        let (size, after) = rest.split_first_chunk::<4>()?;
        let size = usize::try_from(u32::from_be_bytes(*size)).ok()?;
        let (value, after) = after.split_at_checked(size)?;
        *rest = after;
        Some(value.to_vec())
    }
    let kind = || {
        let mut rest = key.strip_prefix(b"openssh-key-v1\0")?;
        let cipher = field(&mut rest)?;
        let _derivation = field(&mut rest)?;
        let _options = field(&mut rest)?;
        let (_count, mut rest) = rest.split_first_chunk::<4>()?;
        let public = field(&mut rest)?;
        let kind = field(&mut public.as_slice())?;
        Some((cipher, kind))
    };
    kind().is_some_and(|(cipher, kind)| cipher == b"none" && !kind.starts_with(b"sk-"))
}
