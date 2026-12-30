// SPDX-License-Identifier: Apache-2.0

/// Default control socket used by both binaries.
pub const DEFAULT_SOCKET_PATH: &str = "/run/zyri/zyri.sock";

/// Largest accepted or emitted frame body in bytes.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Time allowed for the version handshake.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 2_000;

/// Poll interval used while enforcing an absolute frame deadline.
pub const FRAME_READ_POLL_INTERVAL_MS: u64 = 100;

/// Default deadline attached to an ordinary request.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Largest deadline a client may request.
///
/// This covers the longest default operation deadline used by CLI task
/// commands (`up`, `down`, `wifi connect`).
pub const MAX_REQUEST_DEADLINE_MS: u64 = 120_000;

/// Text substituted for secret values that are not authorized for exposure.
pub const REDACTED_SECRET: &str = "[redacted]";
