// SPDX-License-Identifier: Apache-2.0

//! Wi-Fi scan and kernel scan-dump support.

use std::collections::BTreeMap;

use shuli_wifi::{WifiBssInfo, WifiClient, WifiSecurityType};
use zyri::{Error, format_mac_address};
use zyri_ipc::{
    WifiAuthType, WifiAuthTypeDetailed, WifiScanResult, signal_dbm_to_percent,
};

use crate::wifi::service::map_shuli_error;

/// Performs or dumps Wi-Fi scans on the requested interfaces.
pub fn scan(
    interfaces: &[String],
    hidden_ssids: &[String],
    dump: bool,
) -> Result<Vec<WifiScanResult>, Error> {
    if interfaces.is_empty() {
        return Ok(Vec::new());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::from_io("create Wi-Fi scan runtime", &error))?;
    runtime.block_on(async {
        let mut merged = BTreeMap::<String, WifiScanResult>::new();
        for interface in interfaces {
            let entries = if dump {
                WifiClient::get_scan_result(interface)
                    .await
                    .map_err(|error| map_shuli_error(interface, error))?
            } else {
                WifiClient::scan(interface, hidden_ssids.to_vec())
                    .await
                    .map_err(|error| map_shuli_error(interface, error))?
            };
            merge_scan_results(
                &mut merged,
                interface,
                &entries,
                (!dump).then_some(hidden_ssids),
            );
        }
        let mut results = merged.into_values().collect::<Vec<_>>();
        results.sort_by(|left, right| {
            right
                .signal_percent
                .cmp(&left.signal_percent)
                .then_with(|| left.ssid.cmp(&right.ssid))
        });
        Ok(results)
    })
}

fn merge_scan_results(
    results: &mut BTreeMap<String, WifiScanResult>,
    interface: &str,
    entries: &[shuli_wifi::WifiScanResult],
    hidden_ssids: Option<&[String]>,
) {
    for entry in entries {
        let bss = &entry.bss;
        let Some(ssid) = extract_ssid(&entry.ies) else {
            continue;
        };
        if ssid.is_empty() {
            continue;
        }
        if bss.hidden
            && hidden_ssids.is_some_and(|hidden| {
                !hidden.iter().any(|hidden_ssid| hidden_ssid == &ssid)
            })
        {
            continue;
        }
        let signal_dbm = i16::try_from(bss.signal_dbm).unwrap_or_else(|_| {
            if bss.signal_dbm.is_negative() {
                i16::MIN
            } else {
                i16::MAX
            }
        });
        let result = WifiScanResult::new(
            ssid.clone(),
            Some(interface.to_owned()),
            Some(format_mac_address(bss.bssid)),
            Some(bss.freq_mhz),
            Some(signal_dbm),
            Some(signal_dbm_to_percent(signal_dbm)),
            wifi_generation(bss),
            vec![auth_type(bss)],
        );
        if let Some(existing) = results.get_mut(&ssid) {
            if !existing.auth_types.contains(&result.auth_types[0]) {
                existing.auth_types.push(result.auth_types[0].clone());
            }
            if existing.signal_dbm < result.signal_dbm {
                existing.base_iface = result.base_iface;
                existing.bssid = result.bssid;
                existing.frequency_mhz = result.frequency_mhz;
                existing.signal_dbm = result.signal_dbm;
                existing.signal_percent = result.signal_percent;
                existing.generation = result.generation;
            }
        } else {
            results.insert(ssid, result);
        }
    }
}

fn extract_ssid(ies: &[u8]) -> Option<String> {
    let mut position = 0;
    while position + 2 <= ies.len() {
        let id = ies[position];
        let length = usize::from(ies[position + 1]);
        if id == 0 && position + 2 + length <= ies.len() {
            return String::from_utf8(
                ies[position + 2..position + 2 + length].to_vec(),
            )
            .ok();
        }
        position += 2 + length;
    }
    None
}

fn auth_type(bss: &WifiBssInfo) -> WifiAuthTypeDetailed {
    let (akm, cipher) = rsn_suites(&bss.ap_rsne);
    let auth_type = match bss.security {
        WifiSecurityType::Open => WifiAuthType::Open,
        WifiSecurityType::Wpa2Psk
        | WifiSecurityType::Wpa2PskSha256
        | WifiSecurityType::FtPsk => WifiAuthType::Wpa2Psk,
        WifiSecurityType::Sae
        | WifiSecurityType::SaeExtKey
        | WifiSecurityType::FtSae
        | WifiSecurityType::FtSaeExtKey => WifiAuthType::Wpa3Psk,
        WifiSecurityType::Owe => WifiAuthType::Unknown,
        WifiSecurityType::Wpa2Ent | WifiSecurityType::Wpa2EntSha256 => {
            WifiAuthType::Unknown
        }
        _ => WifiAuthType::Unknown,
    };
    WifiAuthTypeDetailed::new(auth_type, akm, cipher)
}

/// Extracts the AKM and cipher suite names from one AP RSNE.
///
/// `rsne` is the complete information element, including the element ID and
/// length bytes. Malformed or truncated elements yield empty suite lists.
fn rsn_suites(rsne: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut akm = Vec::new();
    let mut cipher = Vec::new();
    if rsne.len() < 2 || rsne[0] != 48 {
        return (akm, cipher);
    }
    let length = usize::from(rsne[1]);
    let Some(body) = rsne.get(2..2 + length) else {
        return (akm, cipher);
    };
    let mut offset = 2;
    let Some(group) = read_suite(body, &mut offset) else {
        return (akm, cipher);
    };
    push_unique(&mut cipher, suite_name(group));
    let Some(pairwise_count) = read_u16(body, &mut offset) else {
        return (akm, cipher);
    };
    for _ in 0..pairwise_count {
        let Some(suite) = read_suite(body, &mut offset) else {
            return (akm, cipher);
        };
        push_unique(&mut cipher, suite_name(suite));
    }
    let Some(akm_count) = read_u16(body, &mut offset) else {
        return (akm, cipher);
    };
    for _ in 0..akm_count {
        let Some(suite) = read_suite(body, &mut offset) else {
            return (akm, cipher);
        };
        push_unique(&mut akm, akm_name(suite));
    }
    (akm, cipher)
}

fn read_u16(body: &[u8], offset: &mut usize) -> Option<u16> {
    let bytes = body.get(*offset..*offset + 2)?;
    *offset += 2;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_suite(body: &[u8], offset: &mut usize) -> Option<[u8; 4]> {
    let bytes = body.get(*offset..*offset + 4)?;
    *offset += 4;
    Some([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn push_unique(names: &mut Vec<String>, name: String) {
    if name != "UNKNOWN" && !names.contains(&name) {
        names.push(name);
    }
}

fn suite_name(suite: [u8; 4]) -> String {
    if suite[..3] != [0x00, 0x0f, 0xac] {
        return format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            suite[0], suite[1], suite[2], suite[3]
        );
    }
    match suite[3] {
        0 => "USE-GROUP".to_owned(),
        1 => "WEP-40".to_owned(),
        2 => "TKIP".to_owned(),
        4 => "CCMP".to_owned(),
        5 => "WEP-104".to_owned(),
        6 => "BIP-CMAC-128".to_owned(),
        7 => "GAT-NOT-ALLOWED".to_owned(),
        8 => "GCMP".to_owned(),
        9 => "GCMP-256".to_owned(),
        10 => "CCMP-256".to_owned(),
        11 => "BIP-GMAC-128".to_owned(),
        12 => "BIP-GMAC-256".to_owned(),
        13 => "BIP-CMAC-256".to_owned(),
        _ => format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            suite[0], suite[1], suite[2], suite[3]
        ),
    }
}

fn akm_name(suite: [u8; 4]) -> String {
    if suite[..3] != [0x00, 0x0f, 0xac] {
        return format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            suite[0], suite[1], suite[2], suite[3]
        );
    }
    match suite[3] {
        1 => "802.1X".to_owned(),
        2 => "PSK".to_owned(),
        3 => "FT-802.1X".to_owned(),
        4 => "FT-PSK".to_owned(),
        5 => "802.1X-SHA256".to_owned(),
        6 => "PSK-SHA256".to_owned(),
        7 => "TDLS".to_owned(),
        8 => "SAE".to_owned(),
        9 => "FT-SAE".to_owned(),
        10 => "AP-PEER-KEY".to_owned(),
        11 => "802.1X-SUITE-B".to_owned(),
        12 => "802.1X-CNSA".to_owned(),
        13 => "FT-802.1X-SHA384".to_owned(),
        14 => "FILS-SHA256".to_owned(),
        15 => "FILS-SHA384".to_owned(),
        16 => "FT-FILS-SHA256".to_owned(),
        17 => "FT-FILS-SHA384".to_owned(),
        18 => "OWE".to_owned(),
        19 => "FT-PSK-SHA384".to_owned(),
        20 => "PSK-SHA384".to_owned(),
        21 => "PASN".to_owned(),
        22 => "FT-802.1X-SHA384".to_owned(),
        23 => "802.1X-SHA384".to_owned(),
        24 => "SAE-GROUP-HASH".to_owned(),
        25 => "FT-SAE-GROUP-HASH".to_owned(),
        _ => format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            suite[0], suite[1], suite[2], suite[3]
        ),
    }
}

fn wifi_generation(bss: &WifiBssInfo) -> Option<u32> {
    if bss.eht {
        Some(7)
    } else if bss.he {
        Some(6)
    } else if bss.vht {
        Some(5)
    } else if bss.ht {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
#[path = "../unit_tests/wifi/scan.rs"]
mod tests;
