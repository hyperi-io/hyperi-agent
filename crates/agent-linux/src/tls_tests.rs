// Project:   hyperi-agent
// File:      crates/agent-linux/src/tls_tests.rs
// Purpose:   Tests of the OpenSSL and GnuTLS config readers
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

use std::fs;

use agent_core::checks::Shared;
use agent_core::checks::service::Package;
use serde_json::{Value, json};

use super::*;

const CHAIN: &str = "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = sys\n";

fn rows(defaults: &Defaults) -> Rows<'_> {
    Rows {
        defaults,
        os: "rocky".to_owned(),
        version: "9.9".to_owned(),
    }
}

/// One row for each of `configs`, whose values are the number of the row.
fn table(target: &str, configs: &[&[&str]]) -> Defaults {
    let row = |(at, config): (usize, &&[&str])| {
        let name = [format!("row {at}")];
        json!({
            "os": ["rocky"], "version": "9", "library": "3.5", "config": config,
            "versions": name, "ciphers": name, "groups": name, "signatures": name,
        })
    };
    let rows: Vec<Value> = configs.iter().enumerate().map(row).collect();
    let table = json!({"linux": {"targets": {target: {"by": "host", "rows": rows}}}});
    serde_json::from_value(table).unwrap()
}

/// A target whose library fits the rows of [`table`].
fn target(id: &str) -> Target {
    let mut target = os_target(id, &Shared::built_in().unwrap().os_targets).unwrap();
    target.version = "3.5.10".to_owned();
    target
}

/// The facts by the rows of `table` on a config whose text is `main`, with `DIR` for the folder
/// of `others`.
fn facts_by(table: &Defaults, main: &str, others: &[(&str, &str)]) -> Vec<(String, Found)> {
    let dir = tempfile::tempdir().unwrap();
    // OpenSSL takes a backslash as an escape.
    let base = dir.path().to_str().unwrap().replace('\\', "/");
    for (name, text) in others.iter().chain(&[("openssl.cnf", main)]) {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text.replace("DIR", &base)).unwrap();
    }
    let read = |path: &Path| {
        if path.ends_with("loose.cnf") {
            return Err(Unreadable::Untrusted);
        }
        fs::read(path).map_err(|_| Unreadable::NotFound)
    };
    let main = dir.path().join("openssl.cnf");
    let shared = Shared::built_in().unwrap();
    let target = target("os-openssl");
    openssl(&target, main.to_str(), &rows(table), &shared, &read)
        .into_iter()
        .map(|fact| (fact.check, fact.found))
        .collect()
}

fn facts(main: &str, others: &[(&str, &str)]) -> Vec<(String, Found)> {
    facts_by(&Defaults::default(), main, others)
}

/// A value as a test writes it, `-` standing for one that is not set.
fn said(found: &Found) -> String {
    match found {
        Found::Values(values) => values.join(" "),
        Found::Unreadable(Unreadable::NotSet) => "-".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The facts by the shared rows on a stock Ubuntu 26.04 whose `system_default` has `lines`, less
/// the names its versions leave unused.
fn on_ubuntu(shared: &Shared, lines: &str) -> Vec<(String, Found)> {
    let rows = Rows {
        defaults: &shared.defaults,
        os: "ubuntu".to_owned(),
        version: "26.04".to_owned(),
    };
    let main = format!("{CHAIN}[sys]\n{lines}\n");
    let read = |_: &Path| Ok(main.clone().into_bytes());
    let mut facts = openssl(&target("os-openssl"), Some("/x"), &rows, shared, &read);
    shared.drop_unused(&mut facts);
    let facts = facts.into_iter();
    facts.map(|fact| (fact.check, fact.found)).collect()
}

/// What each fact on `check` says.
fn on(facts: &[(String, Found)], check: &str) -> Vec<String> {
    let of_check = facts.iter().filter(|(id, _)| id == check);
    of_check.map(|(_, found)| said(found)).collect()
}

#[test]
fn a_red_hat_policy_is_read_through_its_includes() {
    let main = "openssl_conf = init\n[ CA ]\ndir = ./demoCA # made up\ncerts = $dir/certs\n\
        [init]\nssl_conf = ssl_module\n.include DIR/none.d\n.include DIR/openssl.d\n\
        [ ssl_module ]\nsystem_default = crypto_policy\n[ crypto_policy ]\n\
        .include = DIR/policy.config\n";
    let policy = "CipherString = @SECLEVEL=2:kEECDH:kRSA:-aDSS:!DES\n\
        Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_CCM_SHA256\n\
        TLS.MinProtocol = TLSv1.2\nTLS.MaxProtocol = TLSv1.3\n\
        DTLS.MinProtocol = DTLSv1.2\nDTLS.MaxProtocol = DTLSv1.2\n\
        SignatureAlgorithms = ECDSA+SHA256:?mldsa87\n\
        Groups = *?X25519MLKEM768:?SecP384r1MLKEM1024/*?X25519:secp256r1\n";
    let others = [
        ("policy.config", policy),
        ("openssl.d/a.cnf", "[other]\nx = 1\n"),
    ];
    let facts = facts(main, &others);
    assert_eq!(on(&facts, "tls.versions"), ["TLSv1.3 TLSv1.2"]);
    assert_eq!(
        on(&facts, "tls.ciphers"),
        ["TLS_AES_256_GCM_SHA384 TLS_AES_128_CCM_SHA256 kEECDH kRSA"]
    );
    assert_eq!(
        on(&facts, "tls.groups"),
        ["X25519MLKEM768 SecP384r1MLKEM1024 X25519 secp256r1", "-"]
    );
    assert_eq!(on(&facts, "tls.signatures"), ["ECDSA+SHA256 mldsa87", "-"]);
}

#[test]
fn a_setting_is_the_last_one_openssl_would_take() {
    const UNKNOWN: &[&str] = &["Unreadable(Error)"];
    let (versions, ciphers, groups) = ("tls.versions", "tls.ciphers", "tls.groups");
    let signatures = "tls.signatures";
    // (what follows `[sys]`, check, facts).
    for (lines, check, expected) in [
        ("MinProtocol = TLSv1.2", versions, &["TLSv1.3 TLSv1.2"][..]),
        (
            "TLS.MinProtocol = TLSv1.3\nMinProtocol = DTLSv1.2",
            versions,
            &["TLSv1.3"],
        ),
        // The second takes the first one's place, so TLS has no bound.
        (
            "MinProtocol = TLSv1.3\nMinProtocol = DTLSv1.2",
            versions,
            &["-"],
        ),
        // A list of protocols can name both, and a version of DTLS it doesn't know is refused.
        (
            "MinProtocol = TLSv1.3\nProtocol = DTLSv1.2,-TLSv1.3",
            versions,
            UNKNOWN,
        ),
        (
            "MinProtocol = TLSv1.3\nDTLS.MaxProtocol = DTLSv9",
            versions,
            UNKNOWN,
        ),
        ("MinProtocol = TLSv1.3", ciphers, &["-"]),
        (
            "MinProtocol = TLSv1.2\nCiphersuites = TLS_AES_256_GCM_SHA384\n\
             CipherString = AES128-SHA:!AES128-SHA",
            ciphers,
            &["TLS_AES_256_GCM_SHA384", "Unreadable(Error)"],
        ),
        (
            "MinProtocol = TLSv1.3\nCipherSuites = TLS_AES_256_GCM_SHA384\nCipherString = ALL",
            ciphers,
            &["TLS_AES_256_GCM_SHA384"],
        ),
        (
            "MinProtocol = TLSv1\nMaxProtocol = TLSv1.2\nCipherString = AES128-SHA",
            ciphers,
            &["AES128-SHA"],
        ),
        ("CipherString = DEFAULT@SECLEVEL=2", ciphers, &["-"]),
        ("CipherString = DEFAULT:@SECLEVEL=2", ciphers, &["-"]),
        ("CipherString = AES128-SHA", ciphers, &["AES128-SHA", "-"]),
        ("MaxProtocol = TLSv1.2", versions, &["TLSv1.2", "-"]),
        ("MaxProtocol = TLSv1.3", versions, &["-"]),
        (
            "MaxProtocol = TLSv1.2\nCipherSuites = TLS_AES_128_GCM_SHA256\nCipherString = AES128-SHA",
            ciphers,
            &["AES128-SHA"],
        ),
        ("MinProtocol = None", versions, &["-"]),
        (
            "MinProtocol = TLSv1.2\nTLS.MinProtocol = TLSv1.3",
            versions,
            &["TLSv1.3"],
        ),
        (
            "TLS.MinProtocol = TLSv1.3\nMinProtocol = TLSv1.2",
            versions,
            &["TLSv1.3 TLSv1.2"],
        ),
        (
            "MinProtocol = TLSv1\nMinProtocol = \\\nTLSv1.3",
            versions,
            &["TLSv1.3"],
        ),
        (
            "x=1\n[z]\nsys::minprotocol = TLSv1.3",
            versions,
            &["TLSv1.3"],
        ),
        (
            "Groups = P-521\nCurves = P-256:P-384 # ours",
            groups,
            &["P-256 P-384"],
        ),
        ("Groups = DEFAULT:-X25519:P-384", groups, &["P-384", "-"]),
        ("Groups = MLKEM1024:P-384:-MLKEM1024", groups, &["P-384"]),
        // Nobody knows which of the others that name is.
        ("Groups = P-521:P-384:-odd", groups, &["P-521 P-384", "-"]),
        ("Groups = ?P-384 / *P-521", groups, &["P-384 P-521"]),
        ("Groups = P-384:", groups, UNKNOWN),
        ("Groups = P-384 P-521", groups, UNKNOWN),
        ("SignatureAlgorithms = -mldsa87", signatures, UNKNOWN),
        (
            "CipherString = AES128-SHA:AES256-SHA:!AES128-SHA:-AES256-SHA:AES128-SHA:AES256-SHA",
            ciphers,
            &["AES256-SHA", "-"],
        ),
        // Only the suites that an algorithm of the list can sign for are offered.
        (
            "MinProtocol = TLSv1.2\nCipherSuites = TLS_AES_256_GCM_SHA384\nCipherString = \
             ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:AES256-SHA\nSignatureAlgorithms = \
             rsa_pss_rsae_sha256",
            ciphers,
            &["TLS_AES_256_GCM_SHA384 ECDHE-RSA-AES256-SHA AES256-SHA"],
        ),
        (
            "MaxProtocol = TLSv1.2\nCipherString = ECDHE-ECDSA-AES256-SHA:DHE-RSA-AES256-SHA\n\
             SignatureAlgorithms = ECDSA+SHA384",
            ciphers,
            &["ECDHE-ECDSA-AES256-SHA"],
        ),
        // A list the library may drop for its own takes out none.
        (
            "MaxProtocol = TLSv1.2\nCipherString = ECDHE-ECDSA-AES256-SHA:DHE-RSA-AES256-SHA\n\
             SignatureAlgorithms = ECDSA+SHA384:odd",
            ciphers,
            &["ECDHE-ECDSA-AES256-SHA DHE-RSA-AES256-SHA"],
        ),
        ("Options = ServerPreference", groups, &["-"]),
        // A value that could mean something else is told as unknown.
        ("MinProtocol = TLSv9", versions, UNKNOWN),
        (
            "MinProtocol = TLSv1.3\nMaxProtocol = TLSv1",
            versions,
            UNKNOWN,
        ),
        (
            "MinProtocol = TLSv1.3\nMaxProtocol = TLSv1.2",
            versions,
            UNKNOWN,
        ),
        ("Protocol = -ALL, TLSv1.2", versions, UNKNOWN),
        ("Groups = $mine", groups, UNKNOWN),
        ("Groups = \"P-384\"", groups, UNKNOWN),
    ] {
        let facts = facts(&format!("{CHAIN}[sys]\n{lines}\n"), &[]);
        assert_eq!(on(&facts, check), expected, "{lines}");
    }
}

#[test]
fn a_list_has_what_the_hosts_own_openssl_takes_from_it() {
    const UNKNOWN: &str = "Unreadable(Error)";
    let shared = Shared::built_in().unwrap();
    // (command, its list, then what an OpenSSL 3.0, a 3.3, a 3.5 and one not known give).
    for (command, list, expected) in [
        (
            "Groups",
            "MLKEM1024",
            [UNKNOWN, UNKNOWN, "MLKEM1024", "MLKEM1024,-"],
        ),
        (
            "Groups",
            "?MLKEM1024:P-384",
            ["P-384,-", "P-384", "MLKEM1024 P-384,-", "MLKEM1024 P-384,-"],
        ),
        (
            "Groups",
            "?X25519:P-384",
            [
                "X25519 P-384,-",
                "X25519 P-384",
                "X25519 P-384",
                "X25519 P-384,-",
            ],
        ),
        ("Groups", "p-384", [UNKNOWN, UNKNOWN, "p-384", UNKNOWN]),
        (
            "Groups",
            "?p-384:P-521",
            ["P-521,-", "P-521", "p-384 P-521", "P-521,-"],
        ),
        ("Groups", "**P-384:P-521", [UNKNOWN; 4]),
        (
            "Groups",
            "DEFAULT:P-384",
            [UNKNOWN, UNKNOWN, "P-384,-", "P-384,Unreadable(Error),-"],
        ),
        ("Groups", "?DEFAULT:P-384", [UNKNOWN; 4]),
        ("SignatureAlgorithms", "DEFAULT:ECDSA+SHA384", [UNKNOWN; 4]),
        ("Groups", "P-384:P-521:-CurveP384", [UNKNOWN; 4]),
        (
            "Groups",
            "P-384:P-521:?-CurveP384",
            [UNKNOWN, UNKNOWN, "P-384 P-521", "P-384 P-521,-"],
        ),
        (
            "SignatureAlgorithms",
            "ECDSA+SHA384:ecdsa_secp384r1_sha384",
            [
                UNKNOWN,
                "ECDSA+SHA384 ecdsa_secp384r1_sha384",
                "ECDSA+SHA384 ecdsa_secp384r1_sha384",
                UNKNOWN,
            ],
        ),
        (
            "Groups",
            "secp384r1:P-384",
            [UNKNOWN, "secp384r1 P-384", "secp384r1 P-384", UNKNOWN],
        ),
        (
            "Ciphersuites",
            "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
            ["TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256,-"; 4],
        ),
        (
            "Ciphersuites",
            "TLS_AES_256_GCM_SHA384:tls_aes_128_gcm_sha256",
            ["TLS_AES_256_GCM_SHA384,Unreadable(Error),-"; 4],
        ),
        (
            "Ciphersuites",
            "TLS_AES_256_GCM_SHA384:!TLS_AES_256_GCM_SHA384",
            ["TLS_AES_256_GCM_SHA384,Unreadable(Error),-"; 4],
        ),
        (
            "CipherString",
            "TLS_RSA_WITH_AES_256_CBC_SHA:AES128-SHA",
            [
                "AES128-SHA,-",
                "TLS_RSA_WITH_AES_256_CBC_SHA AES128-SHA,-",
                "TLS_RSA_WITH_AES_256_CBC_SHA AES128-SHA,-",
                "TLS_RSA_WITH_AES_256_CBC_SHA AES128-SHA,Unreadable(Error),-",
            ],
        ),
        (
            "CipherString",
            "AES128-SHA:DES-CBC3-SHA:!MEDIUM",
            [
                "AES128-SHA,-",
                "AES128-SHA,-",
                "AES128-SHA,-",
                "AES128-SHA DES-CBC3-SHA,Unreadable(Error),-",
            ],
        ),
        (
            "Groups",
            "*P-384/P-521",
            [UNKNOWN, UNKNOWN, "P-384 P-521", "P-384 P-521,-"],
        ),
        (
            "SignatureAlgorithms",
            "mldsa87",
            [UNKNOWN, UNKNOWN, "mldsa87", "mldsa87,-"],
        ),
        (
            "SignatureAlgorithms",
            "ECDSA+SHA384:?mldsa87",
            [
                "ECDSA+SHA384,-",
                "ECDSA+SHA384",
                "ECDSA+SHA384 mldsa87,-",
                "ECDSA+SHA384 mldsa87,-",
            ],
        ),
    ] {
        let main = format!("{CHAIN}[sys]\n{command} = {list}\n");
        let read = |_: &Path| Ok(main.clone().into_bytes());
        let given = ["3.0.13", "3.3.2", "3.5.0", ""].map(|version| {
            let mut target = target("os-openssl");
            version.clone_into(&mut target.version);
            let table = Defaults::default();
            let facts = openssl(&target, Some("/x"), &rows(&table), &shared, &read);
            let check = match command {
                "Groups" => "tls.groups",
                "SignatureAlgorithms" => "tls.signatures",
                _ => "tls.ciphers",
            };
            let of_check = facts.iter().filter(|fact| fact.check == check);
            of_check
                .map(|fact| said(&fact.found))
                .collect::<Vec<_>>()
                .join(",")
        });
        assert_eq!(given, expected, "{command} = {list}");
    }
}

#[test]
fn a_version_with_a_patch_letter_counts_as_its_numbers() {
    let shared = Shared::built_in().unwrap();
    let main = format!("{CHAIN}[sys]\nGroups = secp256r1\n");
    let read = |_: &Path| Ok(main.clone().into_bytes());
    // OpenSSL took this spelling from 3.0 on.
    for (version, expected) in [
        ("1.1.1k", Found::Unreadable(Unreadable::Error)),
        ("3.5.0", Found::Values(vec!["secp256r1".to_owned()])),
    ] {
        let mut target = target("os-openssl");
        version.clone_into(&mut target.version);
        let table = Defaults::default();
        let facts = openssl(&target, Some("/x"), &rows(&table), &shared, &read);
        let groups = facts.iter().find(|fact| fact.check == "tls.groups");
        assert_eq!(groups.unwrap().found, expected, "{version}");
    }
}

#[test]
fn files_that_differ_leave_a_value_unsure_in_every_order() {
    let texts = ["x = 1", "x = 2", "x = 1\nx = 2", "y = 1\nx = 2"];
    let read = |path: &Path| Ok(texts[path.to_str().unwrap().parse::<usize>().unwrap()].into());
    for (files, x) in [
        ([0, 1, 2], UNSURE),
        ([0, 2, 1], UNSURE),
        ([1, 0, 2], UNSURE),
        ([1, 2, 0], UNSURE),
        ([2, 0, 1], UNSURE),
        ([2, 1, 0], UNSURE),
        ([1, 2, 3], "2"),
        ([3, 2, 1], "2"),
    ] {
        let mut conf = Conf::default();
        conf.section = Some(conf.number("default"));
        let paths = files.map(|n| PathBuf::from(n.to_string()));
        conf.add_folder(&paths, &read).unwrap();
        assert_eq!(conf.lines[&(0, "x".to_owned())].1, x, "{files:?}");
    }
}

#[test]
fn a_folder_counts_where_the_order_of_its_files_does_not() {
    const UNKNOWN: &str = "Unreadable(Error)";
    let main = format!("{CHAIN}[sys]\nMinProtocol = TLSv1.3\n.include DIR/d\n[z]\nx = 1\n");
    // (the folder's files, what tls.versions then says).
    for (files, expected) in [
        (
            &[("d/local.CONF", "MinProtocol = TLSv1.2\n")][..],
            "TLSv1.3 TLSv1.2",
        ),
        (&[("d/local.txt", "MinProtocol = TLSv1.2\n")], "TLSv1.3"),
        (
            &[
                ("d/a.cnf", "MinProtocol = TLSv1.2\n"),
                ("d/b.cnf", "MinProtocol = TLSv1.2\n"),
            ],
            "TLSv1.3 TLSv1.2",
        ),
        (
            &[
                ("d/a.cnf", "MinProtocol = TLSv1.2\n"),
                ("d/b.cnf", "MinProtocol = TLSv1.3\n"),
                ("d/c.cnf", "MinProtocol = TLSv1.2\nMinProtocol = TLSv1.3\n"),
            ],
            UNKNOWN,
        ),
        // Two spellings of one command.
        (
            &[
                ("d/a.cnf", "MinProtocol = TLSv1.2\n"),
                ("d/b.cnf", "TLS.minprotocol = TLSv1.3\n"),
            ],
            UNKNOWN,
        ),
        (
            &[
                ("d/a.cnf", "MinProtocol = TLSv1.2\n"),
                (
                    "d/b.cnf",
                    "MinProtocol = TLSv1.2\nTLS.MinProtocol = TLSv1.3\n",
                ),
            ],
            UNKNOWN,
        ),
        (
            &[
                ("d/a.cnf", "MinProtocol = TLSv1.2\n"),
                (
                    "d/b.cnf",
                    "TLS.MinProtocol = TLSv1\nMinProtocol = TLSv1.3\n",
                ),
            ],
            UNKNOWN,
        ),
        // A bound for DTLS changes none for TLS, until its line takes the place of one.
        (
            &[
                (
                    "d/a.cnf",
                    "TLS.MinProtocol = TLSv1.2\nx.MinProtocol = DTLSv1.2\n",
                ),
                (
                    "d/b.cnf",
                    "TLS.MinProtocol = TLSv1.3\nx.MinProtocol = DTLSv1.2\n",
                ),
            ],
            UNKNOWN,
        ),
        (
            &[
                ("d/a.cnf", "x.MinProtocol = DTLSv1.2\n"),
                ("d/b.cnf", "x.MinProtocol = DTLSv1\n"),
            ],
            "TLSv1.3",
        ),
        (
            &[
                ("d/a.cnf", "x.MinProtocol = DTLSv1.2\n"),
                ("d/b.cnf", "x.MinProtocol = TLSv1.2\n"),
            ],
            UNKNOWN,
        ),
        // The line for DTLS takes `y` away, so the first file ends at TLS 1.2.
        (
            &[
                (
                    "d/a.cnf",
                    "x.MinProtocol = TLSv1.2\ny.MinProtocol = TLSv1.3\n\
                     y.MinProtocol = DTLSv1.2\n",
                ),
                ("d/b.cnf", "z.MinProtocol = TLSv1.3\n"),
            ],
            UNKNOWN,
        ),
        (
            &[
                (
                    "d/a.cnf",
                    "y.MinProtocol = TLSv1.2\ny.MinProtocol = DTLSv1.2\n",
                ),
                ("d/b.cnf", "z.MinProtocol = TLSv1.3\n"),
            ],
            "TLSv1.3",
        ),
        // OpenSSL drops the name's first part, so this `None` is for TLS too.
        (
            &[
                ("d/a.cnf", "DTLS.MinProtocol = None\n"),
                ("d/b.cnf", "TLS.MinProtocol = TLSv1.3\n"),
            ],
            UNKNOWN,
        ),
        // One that differs on another key costs that key alone.
        (
            &[("d/a.cnf", "[z]\nx = 1\n"), ("d/b.cnf", "[z]\nx = 2\n")],
            "TLSv1.3",
        ),
        // Each file names its own section, so the one carried in counts for none.
        (
            &[("d/a.cnf", "[y]\nx = 1\n"), ("d/b.cnf", "[w]\nx = 2\n")],
            "TLSv1.3",
        ),
        // The second value is in `z` where that file is read after the first.
        (
            &[
                ("d/a.cnf", "[z]\nx = 1\n"),
                ("d/b.cnf", "MinProtocol = TLSv1.2\n"),
            ],
            UNKNOWN,
        ),
        // OpenSSL reads no folder from inside another.
        (
            &[
                ("d/a.cnf", ".include DIR/e\n"),
                ("e/b.cnf", "MinProtocol = TLSv1.2\n"),
            ],
            "TLSv1.3",
        ),
    ] {
        assert_eq!(
            on(&facts(&main, files), "tls.versions"),
            [expected],
            "{files:?}"
        );
    }
    let main = main.replace("[z]\n", "");
    let moving = [("d/a.cnf", "[y]\nx = 1\n"), ("d/b.cnf", "[z]\nx = 2\n")];
    assert_eq!(on(&facts(&main, &moving), "tls.versions"), [UNKNOWN]);
}

#[test]
fn a_config_not_read_whole_gives_no_value() {
    let policy = |text: &str| format!("{CHAIN}[sys]\nMinProtocol = TLSv1.3\n{text}\n");
    // (config, what each check says).
    for (main, expected) in [
        (policy(".include DIR/loose.cnf"), "Unreadable(Untrusted)"),
        (policy(".include DIR/again.cnf"), "Unreadable(Error)"),
        (policy(".include relative.cnf"), "Unreadable(Error)"),
        (policy(".include DIR/../x.cnf"), "Unreadable(Error)"),
        (policy("no value"), "Unreadable(Error)"),
        (policy("[open"), "Unreadable(Error)"),
        (policy("\u{feff}x = 1"), "Unreadable(Error)"),
        (policy(&"# note\n".repeat(150_000)), "Unreadable(TooLarge)"),
        (policy("").trim_end().to_owned() + "\\", "Unreadable(Error)"),
        // A property that leaves algorithms out.
        (
            "openssl_conf = init\n[init]\nalg_section = algs\n[algs]\n\
             default_properties = fips=yes\n"
                .to_owned(),
            "Unreadable(Error)",
        ),
        (CHAIN.to_owned(), "Unreadable(Error)"),
        ("[sys]\nMinProtocol = TLSv1.3".to_owned(), "-"),
        (String::new(), "-"),
    ] {
        let facts = facts(&main, &[("again.cnf", ".include DIR/again.cnf\n")]);
        for (_, check) in OS_CHECKS {
            assert_eq!(on(&facts, check), [expected], "{main:.200}");
        }
    }
    let marked = facts(&format!("\u{feff}{}", policy("")), &[]);
    assert_eq!(on(&marked, "tls.versions"), ["TLSv1.3"]);
}

#[test]
fn a_row_stands_for_the_commands_it_was_measured_with() {
    let policy = [
        "CipherString = kEECDH:kRSA",
        "TLS.MinProtocol = TLSv1.2",
        "Curves = X25519",
    ];
    let table = table("os-openssl", &[&policy, &[]]);
    // (what follows `[sys]`, then versions, ciphers, groups and signatures).
    for (lines, expected) in [
        (
            "CipherString=kEECDH:kRSA\nminprotocol = TLSv1.2\nGroups = X25519\n\
             DTLS.MinProtocol = DTLSv1.2",
            ["row 0"; 4],
        ),
        ("Options = ServerPreference", ["row 1"; 4]),
        // A changed command costs the axes it counts for their row, and no other.
        (
            "CipherString = kEECDH:kRSA\nMinProtocol = TLSv1.2\nGroups = P-384",
            ["row 0", "row 0", "P-384", "row 0"],
        ),
        (
            "CipherString = kEECDH\nMinProtocol = TLSv1.2\nGroups = X25519",
            ["TLSv1.3 TLSv1.2", "kEECDH,-", "X25519", "-"],
        ),
        ("Protocol = ALL", ["Unreadable(Error)", "-", "-", "-"]),
        // The security level counts for the versions, and the signatures for the suites.
        ("CipherString = DEFAULT:@SECLEVEL=0", ["-"; 4]),
        (
            "SignatureAlgorithms = rsa_pss_rsae_sha256",
            ["row 1", "-", "row 1", "rsa_pss_rsae_sha256"],
        ),
    ] {
        let facts = facts_by(&table, &format!("{CHAIN}[sys]\n{lines}\n"), &[]);
        let found = OS_CHECKS.map(|(_, check)| on(&facts, check).join(","));
        assert_eq!(found, expected, "{lines}");
    }
    assert_eq!(on(&facts_by(&table, "", &[]), "tls.groups"), ["row 1"]);
}

#[test]
fn a_signature_of_tls_1_3_goes_with_it() {
    let shared = Shared::built_in().unwrap();
    for (lines, has_it) in [("Options = Bugs", true), ("MaxProtocol = TLSv1.2", false)] {
        let signatures = on(&on_ubuntu(&shared, lines), "tls.signatures").join(" ");
        assert!(signatures.contains("ecdsa"), "{signatures}");
        assert_eq!(signatures.contains("mldsa87"), has_it, "{signatures}");
    }
}

#[test]
fn a_stock_red_hat_host_has_the_values_measured_on_one() {
    let shared = Shared::built_in().unwrap();
    // The crypto policy's list, which no config names, can be any policy's.
    let bare = facts_by(&shared.defaults, "", &[]);
    assert_eq!(OS_CHECKS.map(|(_, check)| on(&bare, check)), [["-"]; 4]);
    // As the package has them, with the DTLS lines the row leaves out.
    let lines = "CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH:kPSK:kDHEPSK:kECDHEPSK:kRSAPSK:-aDSS:\
        -3DES:!DES:!RC4:!RC2:!IDEA:-SEED:!eNULL:!aNULL:!MD5:-SHA384:-CAMELLIA:-ARIA:-AESCCM8\n\
        Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:\
        TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256\n\
        TLS.MinProtocol = TLSv1.2\nTLS.MaxProtocol = TLSv1.3\n\
        DTLS.MinProtocol = DTLSv1.2\nDTLS.MaxProtocol = DTLSv1.2\n\
        SignatureAlgorithms = ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:\
        rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pss_rsae_sha256:\
        rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512:ECDSA+SHA224:\
        RSA+SHA224\n";
    let main = format!("{CHAIN}[sys]\n{lines}");
    let facts = facts_by(&shared.defaults, &main, &[]);
    assert_eq!(on(&facts, "tls.versions"), ["TLSv1.3 TLSv1.2"]);
    let ciphers = on(&facts, "tls.ciphers");
    assert!(
        ciphers.len() == 1 && ciphers[0].contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        "{ciphers:?}"
    );
}

#[test]
fn a_gnutls_config_is_known_whole_or_not_at_all() {
    let ubuntu = ["disabled-version = tls1.0", "disabled-version = tls1.1"];
    let table = table("os-gnutls", &[&ubuntu, &[]]);
    let stock = "[overrides]\n# ours\ndisabled-version=tls1.0\ndisabled-version = tls1.1\n";
    let one = "disabled-version = tls1.0\n";
    // (config, method, what each check says).
    for (config, method, expected) in [
        (Some(Ok(stock)), Method::Config, "row 0"),
        (Some(Ok("[overrides]\n")), Method::Default, "row 1"),
        (None, Method::Default, "row 1"),
        (Some(Ok(one)), Method::Config, "Unreadable(Error)"),
        (
            Some(Err(Unreadable::Untrusted)),
            Method::Config,
            "Unreadable(Untrusted)",
        ),
    ] {
        let read = |path: &Path| {
            let found = (path == Path::new("/x")).then_some(config).flatten();
            let text = found.unwrap_or(Err(Unreadable::NotFound))?;
            Ok(text.as_bytes().to_vec())
        };
        let path = config.map(|_| "/x");
        let facts = gnutls(&target("os-gnutls"), path, &rows(&table), &read);
        assert_eq!(facts.len(), 4);
        for fact in facts {
            assert_eq!(
                (fact.method, said(&fact.found).as_str()),
                (method, expected)
            );
        }
    }
    // (Ubuntu's second file, what each check says).
    for (profile, expected) in [
        (Ok("# none\n[overrides]\n"), "row 0"),
        (Ok("disabled-version = tls1.3\n"), "Unreadable(Error)"),
        (Err(Unreadable::Untrusted), "Unreadable(Untrusted)"),
    ] {
        let read = |path: &Path| {
            let is_main = path == Path::new("/x");
            let text = if is_main { Ok(stock) } else { profile };
            text.map(|text| text.as_bytes().to_vec())
        };
        for fact in gnutls(&target("os-gnutls"), Some("/x"), &rows(&table), &read) {
            assert_eq!(said(&fact.found), expected);
        }
    }
}

#[test]
fn this_host_answers_every_check_it_has_a_library_for() {
    let shared = Shared::built_in().unwrap();
    let facts = os_facts(&shared, Versions::default());
    for id in ["os-openssl", "os-gnutls"] {
        let of_target = facts.iter().filter(|fact| fact.target.id.as_str() == id);
        let checks: std::collections::BTreeSet<&str> =
            of_target.map(|fact| fact.check.as_str()).collect();
        assert!(matches!(checks.len(), 0 | 4), "{id}: {checks:?}");
    }
}

#[test]
fn a_library_has_its_packages_version_or_its_files() {
    let read = |packages: &[(&str, &[&str])], linked: Option<(&str, &str)>| {
        let packages = (packages.iter())
            .map(|(name, versions)| {
                let copies = versions.iter().map(|version| Package {
                    version: (*version).to_owned(),
                    release: String::new(),
                });
                ((*name).to_owned(), copies.collect())
            })
            .collect();
        let found = Versions::from_host(&packages, |library| {
            let (name, number) = linked?;
            (name == library).then(|| number.to_owned())
        });
        [found.openssl, found.openssl_1_1, found.gnutls]
    };
    let debian: &[(&str, &[&str])] = &[("libssl3t64", &["3.5.5"]), ("libgnutls30t64", &["3.8.9"])];
    assert_eq!(read(debian, None), ["3.5.5", "", "3.8.9"]);
    let suse: &[(&str, &[&str])] = &[("libopenssl1_1", &["1.1.1w"]), ("libopenssl3", &["3.1.4"])];
    assert_eq!(read(suse, None), ["3.1.4", "1.1.1w", ""]);
    // Red Hat has one name for both.
    let red_hat: &[(&str, &[&str])] = &[("openssl-libs", &["1.1.1k"]), ("gnutls", &["3.6.16"])];
    assert_eq!(read(red_hat, None), ["", "1.1.1k", "3.6.16"]);
    assert_eq!(
        read(&[], Some(("libssl.so.1.1", "1.1.1k"))),
        ["", "1.1.1k", ""]
    );
    assert_eq!(read(&[], Some(("libssl.so.3", "3.5.5"))), ["3.5.5", "", ""]);
    let gnutls = |number| read(&[], Some(("libgnutls.so.30", number)));
    assert_eq!(gnutls("30.28.2"), ["", "", "3.6.16"]);
    assert_eq!(gnutls("30.40.3"), ["", "", ""]);
}
