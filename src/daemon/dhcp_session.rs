// SPDX-License-Identifier: Apache-2.0

use zyri::{
    Error, ErrorCode, Interface, InterfaceType, LinkId, LinkSelector,
    Retryability, WifiState,
};

use crate::session::{
    SessionGenerationTracker, SessionIdentity, SessionSelection,
};

/// Returns a link selector that survives kernel interface renames.
///
/// DHCP link-down waits track the physical/device identity rather than the
/// current interface name. A boot-time rename (for example `eth0` to a
/// profile-requested name) must not be mistaken for link disappearance.
pub(crate) fn link_down_selector(link: &Interface) -> LinkSelector {
    let base = link.base();
    if let Some(mac) = base
        .permanent_mac_address
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            base.mac_address
                .as_deref()
                .filter(|value| !value.is_empty())
        })
    {
        return LinkSelector::PermanentMac(mac.to_owned());
    }
    if let Some(path) =
        base.sysfs_path.as_deref().filter(|value| !value.is_empty())
    {
        return LinkSelector::SysfsPath(path.to_owned());
    }
    LinkSelector::Name(link.name().to_owned())
}

/// Stable identity for one DHCPv4 session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp4SessionIdentity {
    pub profile: String,
    pub link: LinkId,
    pub network_key: String,
    pub profile_generation: u64,
}

impl SessionIdentity for Dhcp4SessionIdentity {
    fn profile(&self) -> &str {
        &self.profile
    }

    fn can_release(&self, previous: &Self) -> bool {
        previous.link == self.link && previous.network_key == self.network_key
    }
}

/// Generation comparison for one selected DHCPv4 session.
pub type Dhcp4SessionSelection = SessionSelection<Dhcp4SessionIdentity>;

/// Monotonic generation assignment for DHCPv4 session results.
pub type Dhcp4GenerationTracker =
    SessionGenerationTracker<Dhcp4SessionIdentity>;

/// Builds the identity used to reject late DHCP worker results.
pub fn dhcp4_session_identity(
    profile: &Interface,
    link: &Interface,
) -> Result<Dhcp4SessionIdentity, Error> {
    if profile.dhcp4().is_none() {
        return Err(invalid(format!(
            "profile {:?} does not enable DHCPv4",
            profile.profile_id()
        )));
    }
    if !link_l3_authorized(link) {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "PHY owner has not authorized DHCPv4 on link {:?}",
                link.name()
            ),
            Retryability::AfterExternalChange,
        ));
    }
    Ok(Dhcp4SessionIdentity {
        profile: profile.profile_id().to_owned(),
        link: link.link_id(),
        network_key: dhcp4_network_key(link)?,
        profile_generation: dhcp4_profile_generation(profile),
    })
}

/// Derives a durable DHCP network key that excludes volatile BSSID data.
pub fn dhcp4_network_key(link: &Interface) -> Result<String, Error> {
    if link.iface_type() == InterfaceType::WifiPhy {
        return link
            .wifi()
            .filter(|wifi| {
                wifi.state == Some(WifiState::Completed)
                    && !wifi.ssid.is_empty()
            })
            .map(|wifi| zyri::wifi_network_key(&wifi.ssid))
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "Wi-Fi link {:?} has no authorized association",
                        link.name()
                    ),
                    Retryability::AfterDelay,
                )
            });
    }
    if let Some(mac) = link
        .base()
        .permanent_mac_address
        .as_deref()
        .or(link.base().mac_address.as_deref())
    {
        return Ok(format!("wired:mac:{}", normalize_hex(mac)));
    }
    if let Some(path) = link.base().sysfs_path.as_deref() {
        return Ok(format!("wired:sysfs:{path}"));
    }
    Ok(format!("wired:name:{}", link.name()))
}

fn link_l3_authorized(link: &Interface) -> bool {
    link.iface_type() != InterfaceType::WifiPhy
        || link
            .wifi()
            .and_then(|wifi| wifi.state)
            .is_some_and(|state| state == WifiState::Completed)
}

/// Returns a stable fingerprint for DHCP-relevant profile fields.
pub(crate) fn dhcp4_profile_generation(profile: &Interface) -> u64 {
    let mut hash = FNV_OFFSET;
    feed(&mut hash, profile.profile_id().as_bytes());
    match profile
        .selector()
        .unwrap_or(LinkSelector::Name(String::new()))
    {
        LinkSelector::PermanentMac(value) => {
            feed(&mut hash, b"permanent-mac");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::SysfsPath(value) => {
            feed(&mut hash, b"sysfs-path");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::Name(value) => {
            feed(&mut hash, b"name");
            feed(&mut hash, value.as_bytes());
        }
        LinkSelector::AlternativeName(value) => {
            feed(&mut hash, b"alternative-name");
            feed(&mut hash, value.as_bytes());
        }
    }
    feed(
        &mut hash,
        &[profile.up().into(), profile.auto_connect().into()],
    );
    if let Some(mtu) = profile.mtu().ok().flatten() {
        feed(&mut hash, &mtu.to_be_bytes());
    }
    if let Some(mac) = profile.mac_address() {
        feed(&mut hash, mac.to_ascii_lowercase().as_bytes());
    }
    if let Some(config) = profile.dhcp4().as_ref() {
        if let Some(value) = &config.client_identifier {
            feed(&mut hash, b"client-id");
            feed(&mut hash, value.as_bytes());
        }
        if let Some(value) = &config.hostname {
            feed(&mut hash, b"hostname");
            feed(&mut hash, value.as_bytes());
        }
        match config.route_metric {
            Some(metric) => {
                feed(&mut hash, b"route-metric");
                feed(&mut hash, &metric.to_be_bytes());
            }
            None => feed(&mut hash, b"auto-route-metric"),
        }
    }
    hash
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn feed(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn normalize_hex(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .flat_map(char::to_lowercase)
        .collect()
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

#[cfg(test)]
#[path = "unit_tests/dhcp_session.rs"]
mod tests;
