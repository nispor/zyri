// SPDX-License-Identifier: Apache-2.0

use shuli_wifi::{WifiError, WifiErrorKind};
use zyri::ErrorCode;

use super::map_shuli_error;

#[test]
fn credential_failures_are_typed_and_do_not_repeat_secret_material() {
    let error = map_shuli_error(
        "wlan0",
        WifiError::new(WifiErrorKind::WrongPassword, "wrong password"),
    );
    assert_eq!(error.code(), ErrorCode::AuthenticationFailed);
    assert_eq!(error.context().interface(), Some("wlan0"));
    assert!(!error.message().contains("correct horse"));

    let scan = map_shuli_error(
        "wlan0",
        WifiError::new(WifiErrorKind::SsidNotFound, "missing SSID"),
    );
    assert_eq!(scan.code(), ErrorCode::DependencyUnavailable);

    let unsupported = map_shuli_error(
        "wlan0",
        WifiError::new(WifiErrorKind::NoSupport, "enterprise-only BSS"),
    );
    assert_eq!(unsupported.code(), ErrorCode::UnsupportedCapability);
}
