// Project:   hyperi-agent
// File:      crates/agent-core/src/product.rs
// Purpose:   What the agent calls itself in the records it sends
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! What the agent calls itself in the records it sends, as `compliance/schema/product.schema.json`
//! has it.

use serde_json::{Value, json};

/// The product.
pub const NAME: &str = "hyperi-agent";
/// Who makes it.
pub const VENDOR: &str = "HyperI";
/// Its page.
const URL: &str = "https://hyperi.io/open-source/hyperi-agent/";

/// The `product` of the start record and the heartbeat.
#[must_use]
pub fn product() -> Value {
    json!({
        "name": NAME,
        "vendor_name": VENDOR,
        "version": crate::VERSION,
        "url_string": URL,
    })
}

/// The message of a start record.
#[must_use]
pub fn started() -> String {
    format!("{NAME} {} by {VENDOR} started, {URL}", crate::VERSION)
}
