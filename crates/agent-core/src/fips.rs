// Project:   hyperi-agent
// File:      crates/agent-core/src/fips.rs
// Purpose:   Installs the FIPS crypto provider and refuses to run on any other
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The `fips` build runs every TLS connection on aws-lc-rs's FIPS 140-3 module.

use tokio_rustls::rustls::crypto::{CryptoProvider, default_fips_provider};

/// The FIPS provider could not be installed, or does not run in FIPS mode.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct FipsError(String);

/// Makes the FIPS provider the process default, so reqwest, tonic and the syslog sink all use it.
/// Call it before the first TLS client is built.
///
/// # Errors
///
/// Returns an error when another provider is already the default, or when the module is not in
/// FIPS mode.
pub fn init() -> Result<(), FipsError> {
    let provider = default_fips_provider();
    if !provider.fips() {
        return Err(FipsError("the crypto provider is not in FIPS mode".into()));
    }
    // An install error means a default is set already, and only a FIPS one is acceptable.
    let _ = provider.install_default();
    match CryptoProvider::get_default() {
        Some(installed) if installed.fips() => {
            tracing::info!(
                provider = "aws-lc-rs",
                suites = installed.cipher_suites.len(),
                "crypto: FIPS 140-3 module"
            );
            Ok(())
        }
        _ => Err(FipsError(
            "the process default crypto provider is not a FIPS one".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_runs_in_fips_mode() {
        init().expect("FIPS provider installs");
        let installed = CryptoProvider::get_default().expect("a default");
        assert!(installed.fips());
        assert!(
            installed.cipher_suites.iter().all(|suite| suite
                .suite()
                .as_str()
                .is_some_and(|n| !n.contains("CHACHA20"))),
            "ChaCha20 is not a FIPS cipher"
        );
    }
}
