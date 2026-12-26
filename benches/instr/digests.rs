// Project:   hyperi-agent
// File:      benches/instr/digests.rs
// Purpose:   The digest each arm returns, worked out from the fixture alone
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! Written by `scripts/gen_instr_fixture.py`, never by hand.

/// Every line of the file.
pub const LINES: u64 = 0xfc77_f657_c5d0_6f37;

/// Every record's message.
pub const MESSAGES: u64 = 0xfc77_f657_c5d0_6f37;

/// The messages with each password masked.
pub const SECRETS: u64 = 0xf793_270d_f30a_4afd;

/// The messages with each password and address masked.
pub const SCRUBBED: u64 = 0x187b_d29b_3d22_b91d;

/// The messages above debug level.
pub const KEPT: u64 = 0xba1d_2595_2f78_7abe;

/// The messages with each request id masked.
pub const MASKED: u64 = 0xbbd8_79b6_ae93_2606;

/// Each message as a line of sudo's, then the ids it is labelled with.
pub const LABELLED: u64 = 0xe8e4_0835_4727_acbf;

/// Every record as JSON.
pub const PAYLOADS: u64 = 0x9486_a2de_f265_bbdd;

/// Every message and the size of its OTLP attributes.
pub const ENTRIES: u64 = 0x5d87_0f6f_d820_9261;
