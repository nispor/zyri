// SPDX-License-Identifier: Apache-2.0

use shuli_wifi::{WifiBssInfo, WifiSecurityType};

use super::{auth_type, rsn_suites};

/// Builds one complete RSNE with a CCMP group/pairwise cipher and the
/// requested AKM suite selector.
fn rsn_ie(akm: u8) -> Vec<u8> {
    let mut body = vec![0x01, 0x00];
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x0f, 0xac, 4]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x0f, 0xac, akm]);
    let mut ie = vec![48, u8::try_from(body.len()).expect("RSNE length")];
    ie.extend(body);
    ie
}

fn bss(akm: u8, security: WifiSecurityType) -> WifiBssInfo {
    let mut bss = WifiBssInfo::default();
    bss.ap_rsne = rsn_ie(akm);
    bss.security = security;
    bss
}

#[test]
fn rsn_wpa2_psk_reports_psk_and_ccmp() {
    let (akm, cipher) = rsn_suites(&rsn_ie(2));
    assert_eq!(akm, vec!["PSK"]);
    assert_eq!(cipher, vec!["CCMP"]);
}

#[test]
fn rsn_sae_reports_sae_and_ccmp() {
    let (akm, cipher) = rsn_suites(&rsn_ie(8));
    assert_eq!(akm, vec!["SAE"]);
    assert_eq!(cipher, vec!["CCMP"]);

    let detail = auth_type(&bss(8, WifiSecurityType::Sae));
    assert_eq!(detail.auth_type, zyri_ipc::WifiAuthType::Wpa3Psk);
    assert_eq!(detail.akm, vec!["SAE"]);
    assert_eq!(detail.cipher, vec!["CCMP"]);
}

#[test]
fn rsn_enterprise_akm_is_reported_without_a_simplified_type() {
    let detail = auth_type(&bss(1, WifiSecurityType::Wpa2Ent));
    assert_eq!(detail.auth_type, zyri_ipc::WifiAuthType::Unknown);
    assert_eq!(detail.akm, vec!["802.1X"]);
    assert_eq!(detail.cipher, vec!["CCMP"]);
}

#[test]
fn malformed_rsn_elements_yield_no_suites() {
    assert!(rsn_suites(&[]).0.is_empty());
    assert!(rsn_suites(&[48]).0.is_empty());
    assert!(rsn_suites(&[48, 255, 1]).0.is_empty());
    assert!(rsn_suites(&[49, 2, 1, 0]).0.is_empty());
}
