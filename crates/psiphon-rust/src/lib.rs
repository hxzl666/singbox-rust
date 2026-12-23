/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Unified Psiphon OSSH client spike crate.
//!
//! Modules merged from the three spike crates:
//! * [`server_entry`], [`config`], [`instance`] (from `hermes-scaffold/`)
//! * [`ossh`] (from `agy-ossh/`, full OSSH obfuscation state machine)
//! * [`russh_adapter`] (from `agy-russh/`, russh 0.66.2 adapter)
//!
//! License: GPL-3.0-or-later (see `LICENSE`). Upstream psiphon-tunnel-core is
//! GPL-3.0; protocol facts in the reference documents are derived from it.

pub mod cbor;
pub mod cdn_scanner;
pub mod config;
pub mod fronted_meek;
pub mod inproxy;
pub mod osl;
pub mod tactics;
pub mod udpgw;
pub mod instance;
pub mod meek;
pub mod ossh;
pub mod russh_adapter;
pub mod server_entry;
pub mod server_list;
pub mod tls_ossh;

#[cfg(test)]
mod golden_vectors;

pub use config::{ConfigError, OutboundConfig, Protocol};
pub use instance::{
    AsyncStream, BoxStream, Instance, InstanceSession, InstanceState, ReconnectPolicy, SessionError,
    TcpDialFuture, TcpDialer,
};
pub use server_entry::{LegacyPrefix, ServerEntry, ServerEntryError};
pub use server_list::{
    download_default_server_list, download_server_list, filter_entries, region_counts,
    verify_and_parse, ParsedServerList, ServerListError, DEFAULT_SERVER_LIST_URL,
    DEFAULT_SIGNATURE_PUBLIC_KEY,
};
pub use meek::{MeekDialer, MeekHostHeaderMode};
pub use tls_ossh::{
    make_passthrough_message, verify_passthrough_message, TlsOsshDialer,
    TLS_PASSTHROUGH_MESSAGE_SIZE,
};
