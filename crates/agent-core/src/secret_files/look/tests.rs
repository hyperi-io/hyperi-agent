// Project:   hyperi-agent
// File:      crates/agent-core/src/secret_files/look/tests.rs
// Purpose:   Tests of the look through one home
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::sync::{LazyLock, Mutex};

use base64::Engine as _;

use super::super::way::System;
use super::*;

const PAT: &str = concat!("ghp_", "R2b9Kq7LmX4vT8zW1nY6pC3sD5fG0hJ2kQ9w");

type Row = (String, Place, &'static str, Readers);

struct Fixture {
    dir: tempfile::TempDir,
    accounts: Vec<Account>,
    listed: BTreeSet<u32>,
    closed: BTreeMap<PathBuf, &'static str>,
    limits: Limits,
    until: Option<Instant>,
}

impl Fixture {
    /// An empty home every account can get to.
    fn new() -> Self {
        // macOS keeps an account's usual temp folder closed to every other.
        rustix::process::umask(Mode::from_raw_mode(0o022));
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::create_dir_all(dir.path().join("home/ann")).unwrap();
        let own = dir.path().join("home/ann").metadata().unwrap();
        let mut ids = (4242..).filter(|id| ![own.uid(), own.gid()].contains(id));
        let other = ids.next().unwrap();
        let me = Self {
            accounts: vec![Account {
                uid: other,
                groups: vec![other],
            }],
            listed: [other, own.gid()].into(),
            closed: BTreeMap::new(),
            limits: Limits::default(),
            until: None,
            dir,
        };
        me.mode("../", 0o755);
        me.mode("", 0o755);
        me
    }

    fn home(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap().join("home/ann")
    }

    fn mode(&self, name: &str, mode: u32) {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(self.home().join(name), mode).unwrap();
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>, mode: u32) {
        let path = self.home().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        self.mode(name, mode);
    }

    fn way(&self) -> Way {
        let system = System {
            root: self.dir.path().canonicalize().unwrap(),
            mounts: Vec::new(),
        };
        system.open("/home/ann".as_ref()).unwrap().unwrap()
    }

    /// What `part` gives, each by its path in the home, and what was left out.
    fn look(&self, part: Part, grants: &dyn Fn(BorrowedFd<'_>, Right) -> bool) -> (Vec<Row>, Left) {
        self.look_at(self.way(), false, part, grants)
    }

    fn look_at(
        &self,
        way: Way,
        is_shared: bool,
        part: Part,
        grants: &dyn Fn(BorrowedFd<'_>, Right) -> bool,
    ) -> (Vec<Row>, Left) {
        let mut looker = Looker {
            finder: &mut TokenFinder::new().unwrap(),
            accounts: &self.accounts,
            listed: &self.listed,
            grants,
            closed: &self.closed,
            limits: self.limits,
            until: self.until,
            counted: &mut BTreeSet::new(),
        };
        let home = self.home();
        let owner = home.metadata().unwrap().uid();
        let mut rows = Vec::new();
        let left = looker.look(way, is_shared, part, &mut |found| {
            assert_eq!(found.owner, owner);
            let path = found.path.strip_prefix(&home).unwrap();
            let path = path.to_str().unwrap().to_owned();
            rows.push((path, found.place, found.rule, found.readers));
            Ok(())
        });
        let left = left.unwrap();
        rows.sort_by(|one, other| (&one.0, one.2).cmp(&(&other.0, other.2)));
        (rows, left)
    }
}

fn row(path: &str, place: Place, rule: &'static str, readers: Readers) -> Row {
    (path.to_owned(), place, rule, readers)
}

fn passed(rows: &[(&str, u64)]) -> BTreeMap<String, u64> {
    let rows = rows.iter().map(|(why, count)| ((*why).to_owned(), *count));
    rows.collect()
}

/// An OpenSSH key file whose key is locked with `cipher` and is of the type `kind`.
fn openssh(cipher: &str, kind: &str) -> String {
    let field = |value: &[u8]| {
        let size = u32::try_from(value.len()).unwrap();
        [&size.to_be_bytes()[..], value].concat()
    };
    let mut key = b"openssh-key-v1\0".to_vec();
    for value in [cipher, "none", ""] {
        key.extend(field(value.as_bytes()));
    }
    key.extend(1_u32.to_be_bytes());
    key.extend(field(&field(kind.as_bytes())));
    let body = base64::prelude::BASE64_STANDARD.encode(key);
    let name = concat!("OPENSSH PRIVATE", " KEY");
    format!("-----BEGIN {name}-----\n{body}\n-----END {name}-----\n")
}

#[test]
fn a_private_key_counts_when_it_is_whole_and_opens_with_no_passphrase() {
    let pem = |kind: &str, head: &str, body: &[u8]| {
        let kind = format!("{kind}PRIVATE{}", " KEY");
        let body = base64::prelude::BASE64_STANDARD.encode(body);
        format!("-----BEGIN {kind}-----\n{head}{body}\n-----END {kind}-----\n")
    };
    let der = b"\x30\x03\x02\x01\x00";
    let locked = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n";
    let whole = pem("RSA ", "", der);
    let ssh = openssh("none", "ssh-ed25519");
    for (text, is) in [
        (pem("", "", der), true),
        (pem("EC ", "", der), true),
        (whole.replace('\n', "\r\n"), true),
        (format!("a note\n{whole}"), true),
        (pem("RSA ", locked, der), false),
        (pem("ENCRYPTED ", "", der), false),
        (pem("RSA ", "", b""), false),
        (pem("RSA ", "", b"some words"), false),
        (whole.replace("END RSA", "END EC"), false),
        (whole.split("-----END").next().unwrap().to_owned(), false),
        (ssh.split("-----END").next().unwrap().to_owned(), false),
        (ssh, true),
        (openssh("aes256-ctr", "ssh-ed25519"), false),
        (openssh("none", "sk-ssh-ed25519@openssh.com"), false),
        (whole, true),
    ] {
        assert_eq!(names::is_open_key(text.as_bytes()), is, "{text}");
    }
}

#[test]
fn a_login_kept_as_base64_is_decoded() {
    let auth = base64::prelude::BASE64_STANDARD.encode(PAT);
    let bare = auth.trim_end_matches('=');
    for (name, text, is) in [
        ("config.json", format!(r#"{{"auth": "{auth}"}}"#), true),
        (
            "config.json",
            format!("{{\"auth\":\r\n\t\"{bare}\"}}"),
            true,
        ),
        ("config.json", format!(r#"{{"author": "{auth}"}}"#), false),
        (".npmrc", format!("//r.example/:_auth = \"{auth}\"\n"), true),
        (".npmrc", format!("_auth={bare}\r\nx=y\n"), true),
        (".npmrc", format!("_auth=\n{auth}\n"), false),
        ("other", format!("_auth={auth}\n"), false),
    ] {
        let mut text = text.into_bytes();
        names::add_decoded(name.as_bytes(), &mut text);
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.contains(PAT), is, "{name}: {text}");
    }
}

#[test]
fn a_file_of_another_account_counts_only_in_a_shared_folder() {
    let me = Fixture::new();
    me.write(".npmrc", format!("_authToken={PAT}\n"), 0o600);
    me.write("app/.env", format!("T={PAT}\n"), 0o600);
    for part in [Part::Known, Part::Projects] {
        for (is_shared, want, others) in [(false, 0, 1), (true, 1, 0)] {
            let mut way = me.way();
            way.end.stat.st_uid = me.accounts[0].uid;
            let (rows, left) = me.look_at(way, is_shared, part, &|_, _| false);
            let passed = left.passed.get("other_owner").copied();
            assert_eq!((rows.len(), passed.unwrap_or_default()), (want, others));
        }
    }
}

#[test]
fn a_look_that_runs_out_of_time_says_so() {
    let mut me = Fixture::new();
    let is_cut = |me: &Fixture, part| me.look(part, &|_, _| false).1.is_cut;
    for part in [Part::Known, Part::Projects] {
        me.limits = Limits::default();
        me.until = None;
        assert!(!is_cut(&me, part), "{part:?}");
        me.until = Some(Instant::now());
        assert!(is_cut(&me, part), "{part:?} at the scan's end");
        me.until = None;
        me.limits.time = Duration::ZERO;
        assert!(is_cut(&me, part), "{part:?} at its own");
    }
}

#[test]
fn the_files_at_known_paths_are_told_by_what_is_in_them() {
    let me = Fixture::new();
    let auth = base64::prelude::BASE64_STANDARD.encode(format!("ann:{PAT}"));
    let docker = format!(r#"{{"auths":{{"ghcr.io":{{"auth": "{auth}"}}}}}}"#);
    me.write(".aws/credentials", "[default]\n", 0o600);
    me.write(".aws/config", "[default]\nregion = x\n", 0o644);
    me.write(".vault-token", "", 0o600);
    me.write(".docker/config.json", docker, 0o600);
    me.write(".npmrc", "registry=https://registry.example/\n", 0o644);
    me.write(
        ".config/gh/hosts.yml",
        "github.com:\n    user: ann\n",
        0o600,
    );
    me.write(".bash_history", format!("ls\nexport T={PAT}\n"), 0o644);
    me.write(".ssh/id_open", openssh("none", "ssh-ed25519"), 0o600);
    me.write(
        ".ssh/id_locked",
        openssh("aes256-ctr", "ssh-ed25519"),
        0o600,
    );
    me.write(
        ".ssh/id_stick",
        openssh("none", "sk-ssh-ed25519@openssh.com"),
        0o600,
    );
    me.write(".ssh/known_hosts", "host ssh-ed25519 AAAA\n", 0o644);
    std::fs::create_dir(me.home().join(".kube")).unwrap();
    symlink("/etc/passwd", me.home().join(".kube/config")).unwrap();
    symlink("/etc", me.home().join(".gradle")).unwrap();
    me.mode(".ssh", 0o700);
    let (rows, left) = me.look(Part::Known, &|_, _| false);
    let (login, owner) = (Place::Login, Readers::Owner);
    assert_eq!(
        rows,
        [
            row(".aws/credentials", login, "aws-login", owner),
            row(".bash_history", Place::Shell, "github-pat", Readers::Others),
            row(".docker/config.json", login, "github-pat", owner),
            row(".ssh/id_open", login, "ssh-key-no-passphrase", owner),
        ]
    );
    assert_eq!(left.passed, passed(&[("link", 2)]));

    // One that `gh` keeps in the file, not in a keychain.
    let token = PAT.replace("ghp_", "gho_");
    let hosts = format!("github.com:\n    oauth_token: {token}\n    user: ann\n");
    me.write(".config/gh/hosts.yml", hosts, 0o600);
    let (rows, _) = me.look(Part::Known, &|_, _| false);
    let gh = row(".config/gh/hosts.yml", login, "github-oauth", owner);
    assert!(rows.contains(&gh), "{rows:?}");
}

#[test]
fn project_files_are_found_below_the_home_and_nowhere_else() {
    let mut me = Fixture::new();
    let token = format!("GITHUB_TOKEN={PAT}\n");
    me.write("app/.env", &token, 0o644);
    me.write("app/deep/prod.tfvars", &token, 0o600);
    std::fs::create_dir(me.home().join("app/.git")).unwrap();
    me.write("notes/.env.local", &token, 0o640);
    me.write("notes/.env", "DB_PASSWORD=hunter2\n", 0o644);
    me.write("notes/.env.example", &token, 0o644);
    me.write("notes/readme.md", &token, 0o644);
    me.write("app/node_modules/x/.env", &token, 0o644);
    me.write("shut/.env", &token, 0o644);
    me.mode("shut", 0o700);
    me.write(".cache/x/.env", &token, 0o644);
    me.write("1/2/3/4/5/6/7/.env", &token, 0o644);
    me.write("1/2/3/4/5/6/.env", &token, 0o644);
    me.write("mount/.env", &token, 0o644);
    me.closed.insert(me.home().join("mount"), "other_disk");
    me.write("two/.env", &token, 0o644);
    std::fs::hard_link(me.home().join("two/.env"), me.home().join("two/copy")).unwrap();
    std::fs::create_dir(me.home().join("links")).unwrap();
    symlink(me.home().join("app/.env"), me.home().join("links/.env")).unwrap();
    symlink(me.home().join("app"), me.home().join("links/app")).unwrap();
    let expected = |shut: Readers| {
        let (repo, folder) = (Place::Repo, Place::Folder);
        let pat = "github-pat";
        vec![
            row("1/2/3/4/5/6/.env", folder, pat, Readers::Others),
            row("app/.env", repo, pat, Readers::Others),
            row("app/deep/prod.tfvars", repo, pat, Readers::Owner),
            row("notes/.env.local", folder, pat, Readers::Owner),
            row("shut/.env", folder, pat, shut),
        ]
    };
    let (rows, left) = me.look(Part::Projects, &|_, _| false);
    assert_eq!(rows, expected(Readers::Owner));
    let why = [
        ("hidden", 2),
        ("link", 1),
        ("many_links", 1),
        ("other_disk", 1),
        ("too_deep", 1),
    ];
    assert_eq!(left.passed, passed(&why));
    assert!(!left.is_cut);

    // An access list on the closed folder leaves open who else gets in.
    let shut = me.home().join("shut").metadata().unwrap().ino();
    let has_list = |fd: BorrowedFd<'_>, right| {
        right == Right::Search
            && fstat(fd).is_ok_and(|stat| u128::from(stat.st_ino) == u128::from(shut))
    };
    let (rows, _) = me.look(Part::Projects, &has_list);
    assert_eq!(rows, expected(Readers::Unknown));

    // Who is in a group that nothing lists isn't known.
    let listed = std::mem::take(&mut me.listed);
    let (rows, _) = me.look(Part::Projects, &|_, _| false);
    let readers: Vec<_> = rows.iter().map(|row| row.3).collect();
    let (owner, others) = (Readers::Owner, Readers::Others);
    assert_eq!(readers, [others, others, owner, Readers::Unknown, owner]);
    me.listed = listed;

    // A member of the file's group reads what the group can.
    let group = me.home().join("notes/.env.local").metadata().unwrap().gid();
    me.accounts[0].groups.push(group);
    let (rows, _) = me.look(Part::Projects, &|_, _| false);
    assert_eq!(rows[3].3, Readers::Others);

    // A list on a folder above may keep that one account out.
    let (rows, _) = me.look(Part::Projects, &|_, right| right == Right::Search);
    assert_eq!(rows[3].3, Readers::Unknown);

    // What everybody may do holds beside a list on Linux, for an account it doesn't name.
    let (rows, _) = me.look(Part::Projects, &|_, right| right == Right::Read);
    let is_linux = cfg!(target_os = "linux");
    let by_all = if is_linux {
        Readers::Others
    } else {
        Readers::Unknown
    };
    assert_eq!((rows[0].3, rows[3].3), (by_all, Readers::Unknown));

    me.limits.entries = 3;
    assert!(me.look(Part::Projects, &|_, _| false).1.is_cut);
}

#[test]
fn a_long_file_is_read_from_the_end_its_kind_grows_at() {
    let me = Fixture::new();
    let filler = "a line of history\n".repeat(80_000);
    let last = format!("{filler}export T={PAT}\n");
    me.write(".zsh_history", &last, 0o600);
    me.write(".zshrc", &last, 0o600);
    me.write("app/.env", format!("T={PAT}\n{filler}"), 0o600);
    let names = |part| -> Vec<String> {
        let (rows, _) = me.look(part, &|_, _| false);
        rows.into_iter().map(|row| row.0).collect()
    };
    assert_eq!(names(Part::Known), [".zsh_history"]);
    assert_eq!(names(Part::Projects), ["app/.env"]);
}

#[test]
fn project_names_are_the_ones_that_hold_logins() {
    for (name, is) in [
        (".env", true),
        (".ENV", true),
        (".env.production", true),
        (".env.sample", false),
        ("env", false),
        (".envrc", false),
        ("terraform.tfvars", true),
        ("terraform.tfvars.example", false),
        ("docker-compose.override.yml", true),
        ("compose.yaml", true),
        ("compose.txt", false),
        ("appsettings.json", true),
        ("appsettings.Development.json", true),
        ("local.settings.json", true),
        ("secrets.yaml", true),
        ("secrets.md", false),
        (".mcp.json", true),
    ] {
        assert_eq!(names::is_project_file(name), is, "{name}");
    }
}

/// Built once, as building it takes far longer than a case.
static FINDER: LazyLock<Mutex<TokenFinder>> =
    LazyLock::new(|| Mutex::new(TokenFinder::new().unwrap()));

proptest::proptest! {
    /// A home's owner writes these bytes, so no text may stop the look.
    #[test]
    fn no_bytes_stop_a_look(
        head in proptest::sample::select(vec!["", "-----BEGIN ", "{\"auth\": \"", "_auth="]),
        rest in proptest::collection::vec(proptest::num::u8::ANY, 0..200),
    ) {
        let bytes = [head.as_bytes(), &rest].concat();
        let _ = names::is_open_key(&bytes);
        let body = base64::prelude::BASE64_STANDARD.encode([b"openssh-key-v1\0", &*rest].concat());
        let kind = concat!("OPENSSH PRIVATE", " KEY");
        let text = format!("-----BEGIN {kind}-----{body}-----END {kind}-----");
        let _ = names::is_open_key(text.as_bytes());
        for name in [&b"config.json"[..], b".npmrc"] {
            names::add_decoded(name, &mut bytes.clone());
        }
        FINDER.lock().unwrap().rules(&bytes);
    }
}
