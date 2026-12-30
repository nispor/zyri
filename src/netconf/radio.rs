// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use zyri::{
    Error, ErrorCode, RadioConfig, RadioPower, RadioSubsystem, Retryability,
    WifiRfkillState,
};

const DEFAULT_RFKILL_ROOT: &str = "/sys/class/rfkill";

/// One kernel rfkill switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioSwitch {
    pub index: u32,
    pub name: String,
    pub subsystem: RadioSubsystem,
    pub soft_blocked: bool,
    pub hard_blocked: bool,
}

impl RadioSwitch {
    /// Returns whether this switch currently blocks its radio.
    pub const fn blocked(&self) -> bool {
        self.soft_blocked || self.hard_blocked
    }
}

/// One on-demand read of all supported rfkill switches.
///
/// The value is returned by value and never retained or cached. Callers read
/// it only for a status, apply, or activation decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RfkillInventory {
    /// Whether the kernel rfkill class directory exists.
    pub available: bool,
    pub switches: Vec<RadioSwitch>,
}

/// Aggregated facts for one present subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioSubsystemFacts {
    pub subsystem: RadioSubsystem,
    /// `None` when switches of the same subsystem disagree.
    pub state: Option<RadioPower>,
    pub hard_blocked: bool,
    pub switches: Vec<RadioSwitch>,
}

/// Original soft states captured before a radio mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioApplyRecord {
    original: Vec<(u32, RadioSubsystem, bool)>,
    changed: bool,
}

impl RadioApplyRecord {
    /// Returns whether at least one switch was written.
    pub const fn changed(&self) -> bool {
        self.changed
    }
}

/// Stateless rfkill reader and writer.
#[derive(Debug, Clone)]
pub struct Rfkill {
    root: PathBuf,
}

impl Default for Rfkill {
    fn default() -> Self {
        Self {
            root: PathBuf::from(DEFAULT_RFKILL_ROOT),
        }
    }
}

impl Rfkill {
    /// Creates a reader/writer rooted at one sysfs `rfkill` directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Reads the current rfkill state without caching it.
    pub fn inventory(&self) -> Result<RfkillInventory, Error> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(RfkillInventory::default());
            }
            Err(error) => {
                return Err(Error::from_io(
                    "read rfkill class directory",
                    &error,
                ));
            }
        };
        let mut switches = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => {
                    return Err(Error::from_io(
                        "read rfkill class entry",
                        &error,
                    ));
                }
            };
            let Some(index) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("rfkill"))
                .and_then(|number| number.parse::<u32>().ok())
            else {
                continue;
            };
            let path = entry.path();
            let Some(kind) = read_optional_trimmed(&path.join("type"))? else {
                continue;
            };
            let Some(subsystem) = parse_kernel_type(&kind) else {
                // This intentionally ignores deprecated `wimax` and any
                // unknown kernel type so Zyri never touches unsupported
                // switches.
                continue;
            };
            let Some(name) = read_optional_trimmed(&path.join("name"))? else {
                continue;
            };
            let Some(soft_blocked) = read_optional_bool(&path.join("soft"))?
            else {
                continue;
            };
            let Some(hard_blocked) = read_optional_bool(&path.join("hard"))?
            else {
                continue;
            };
            switches.push(RadioSwitch {
                index,
                name,
                subsystem,
                soft_blocked,
                hard_blocked,
            });
        }
        switches.sort_by_key(|switch| switch.index);
        Ok(RfkillInventory {
            available: true,
            switches,
        })
    }

    /// Applies a partial or full radio selector.
    ///
    /// The operation captures the original state, writes all targeted
    /// switches, re-reads the kernel state, and restores the original state
    /// when verification fails.
    pub fn apply(
        &self,
        desired: &RadioConfig,
    ) -> Result<RadioApplyRecord, Error> {
        let before = self.inventory()?;
        let present = before.present_subsystems();
        let targets = desired.resolve_targets(&present)?;
        if targets.is_empty() {
            return Ok(RadioApplyRecord {
                original: Vec::new(),
                changed: false,
            });
        }

        let hard_blocked = before
            .switches
            .iter()
            .filter(|switch| {
                targets.get(&switch.subsystem) == Some(&RadioPower::On)
                    && switch.hard_blocked
            })
            .map(|switch| format!("{} ({})", switch.subsystem, switch.name))
            .collect::<Vec<_>>();
        if !hard_blocked.is_empty() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "cannot turn radio on: hard-blocked by hardware: {}",
                    hard_blocked.join(", ")
                ),
                Retryability::AfterExternalChange,
            ));
        }

        let mut original = Vec::new();
        let mut changed = false;
        for switch in &before.switches {
            let Some(power) = targets.get(&switch.subsystem) else {
                continue;
            };
            let blocked = power.is_blocked();
            if switch.soft_blocked == blocked {
                continue;
            }
            original.push((
                switch.index,
                switch.subsystem,
                switch.soft_blocked,
            ));
            changed = true;
            if let Err(error) = write_soft(&self.root, switch.index, blocked) {
                let record = RadioApplyRecord {
                    original,
                    changed: false,
                };
                let restore = self.restore(&record);
                return Err(with_rollback_failure(error, restore));
            }
        }
        let record = RadioApplyRecord { original, changed };

        let after = match self.inventory() {
            Ok(after) => after,
            Err(error) => {
                let restore = self.restore(&record);
                return Err(with_rollback_failure(error, restore));
            }
        };
        if let Err(error) = verify_targets(&before, &after, &targets) {
            let restore = self.restore(&record);
            return Err(with_rollback_failure(error, restore));
        }
        Ok(record)
    }

    /// Restores the soft states captured before an apply.
    pub fn restore(&self, record: &RadioApplyRecord) -> Result<(), Error> {
        let mut failures = Vec::new();
        for (index, _, soft_blocked) in record.original.iter().rev() {
            if let Err(error) = write_soft(&self.root, *index, *soft_blocked)
                && error.code() != ErrorCode::NotFound
            {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::StateCorrupt,
                format!(
                    "failed to restore rfkill state: {}",
                    failures.join("; ")
                ),
                Retryability::AfterExternalChange,
            ))
        }
    }

    /// Builds the running-state radio block for present hardware only.
    pub fn observed_config(&self) -> Result<Option<RadioConfig>, Error> {
        Ok(self.inventory()?.to_config())
    }

    /// Returns whether Wi-Fi activation is currently permitted by rfkill.
    ///
    /// No WLAN switch means rfkill does not block Wi-Fi. If several WLAN
    /// switches exist, at least one unblocked switch is enough for a managed
    /// PHY to operate.
    pub fn wifi_allowed(&self) -> Result<bool, Error> {
        let snapshot = self.inventory()?;
        let mut present = false;
        for switch in snapshot
            .switches
            .iter()
            .filter(|switch| switch.subsystem == RadioSubsystem::Wifi)
        {
            present = true;
            if !switch.blocked() {
                return Ok(true);
            }
        }
        Ok(!present)
    }
}

impl RfkillInventory {
    /// Returns the set of subsystems with at least one switch.
    pub fn present_subsystems(&self) -> BTreeSet<RadioSubsystem> {
        self.switches
            .iter()
            .map(|switch| switch.subsystem)
            .collect()
    }

    /// Groups switches by subsystem in stable order.
    pub fn subsystem_facts(&self) -> Vec<RadioSubsystemFacts> {
        let mut facts = Vec::new();
        for subsystem in RadioSubsystem::ALL {
            let switches = self
                .switches
                .iter()
                .filter(|switch| switch.subsystem == subsystem)
                .cloned()
                .collect::<Vec<_>>();
            if switches.is_empty() {
                continue;
            }
            let blocked =
                switches.iter().filter(|switch| switch.blocked()).count();
            let state = if blocked == 0 {
                Some(RadioPower::On)
            } else if blocked == switches.len() {
                Some(RadioPower::Off)
            } else {
                None
            };
            let hard_blocked =
                switches.iter().any(|switch| switch.hard_blocked);
            facts.push(RadioSubsystemFacts {
                subsystem,
                state,
                hard_blocked,
                switches,
            });
        }
        facts
    }

    /// Builds the public running-state `radio` block.
    ///
    /// Only present hardware is included. `all` is emitted when every
    /// present subsystem agrees, and omitted when any differs.
    pub fn to_config(&self) -> Option<RadioConfig> {
        let facts = self.subsystem_facts();
        if facts.is_empty() {
            return None;
        }
        let mut config = RadioConfig::default();
        let mut uniform: Option<Option<RadioPower>> = None;
        for fact in &facts {
            if let Some(state) = fact.state {
                config.set_subsystem(fact.subsystem, Some(state));
            }
            uniform = match uniform {
                None => Some(fact.state),
                Some(previous) if previous == fact.state => Some(previous),
                Some(_) => Some(None),
            };
        }
        if let Some(Some(state)) = uniform {
            config.all = Some(state);
        }
        Some(config)
    }
}

/// Returns the rfkill state for one Wi-Fi interface or PHY name.
pub fn wifi_rfkill_state(interface: &str) -> WifiRfkillState {
    let phy = fs::read_link(format!("/sys/class/net/{interface}/phy80211"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
    let Ok(snapshot) = Rfkill::default().inventory() else {
        return WifiRfkillState::Unknown;
    };
    for switch in snapshot
        .switches
        .iter()
        .filter(|switch| switch.subsystem == RadioSubsystem::Wifi)
    {
        if switch.name != interface
            && phy.as_deref() != Some(switch.name.as_str())
        {
            continue;
        }
        return if switch.hard_blocked {
            WifiRfkillState::HardBlocked
        } else if switch.soft_blocked {
            WifiRfkillState::SoftBlocked
        } else {
            WifiRfkillState::Unblocked
        };
    }
    WifiRfkillState::Unknown
}

fn with_rollback_failure(error: Error, restore: Result<(), Error>) -> Error {
    let Err(restore_error) = restore else {
        return error;
    };
    Error::new(
        ErrorCode::StateCorrupt,
        format!(
            "{}; restoring rfkill state also failed: {}",
            error.message(),
            restore_error.message()
        ),
        Retryability::AfterExternalChange,
    )
    .with_context(error.context().clone())
    .with_cause(zyri::ErrorCause::new(error.to_string()))
}

fn verify_targets(
    before: &RfkillInventory,
    after: &RfkillInventory,
    targets: &std::collections::BTreeMap<RadioSubsystem, RadioPower>,
) -> Result<(), Error> {
    for switch in &before.switches {
        let Some(target) = targets.get(&switch.subsystem) else {
            let Some(after_switch) = after
                .switches
                .iter()
                .find(|candidate| candidate.index == switch.index)
            else {
                continue;
            };
            if after_switch.subsystem != switch.subsystem
                || after_switch.soft_blocked != switch.soft_blocked
            {
                return Err(Error::new(
                    ErrorCode::UnsupportedCapability,
                    format!(
                        "rfkill switch {} ({}) changed while controlling \
                         another subsystem; independent radio control is not \
                         supported",
                        switch.subsystem, switch.name
                    ),
                    Retryability::Never,
                ));
            }
            continue;
        };

        let Some(after_switch) = after
            .switches
            .iter()
            .find(|candidate| candidate.index == switch.index)
        else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "rfkill switch {} ({}) disappeared during apply",
                    switch.subsystem, switch.name
                ),
                Retryability::AfterExternalChange,
            ));
        };
        if after_switch.subsystem != switch.subsystem {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "rfkill index {} changed from {} to {} during apply",
                    switch.index, switch.subsystem, after_switch.subsystem
                ),
                Retryability::AfterExternalChange,
            ));
        }
        if *target == RadioPower::On && after_switch.hard_blocked {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "cannot turn radio on: {} ({}) is hard-blocked by hardware",
                    switch.subsystem, switch.name
                ),
                Retryability::AfterExternalChange,
            ));
        }
        if after_switch.soft_blocked != target.is_blocked() {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!(
                    "rfkill switch {} ({}) did not reach requested state {}",
                    switch.subsystem, switch.name, target
                ),
                Retryability::AfterExternalChange,
            ));
        }
    }
    Ok(())
}

fn parse_kernel_type(value: &str) -> Option<RadioSubsystem> {
    match value {
        "wlan" => Some(RadioSubsystem::Wifi),
        "bluetooth" => Some(RadioSubsystem::Bluetooth),
        "wwan" => Some(RadioSubsystem::Wwan),
        "gps" => Some(RadioSubsystem::Gps),
        "fm" => Some(RadioSubsystem::Fm),
        "nfc" => Some(RadioSubsystem::Nfc),
        "ultrawideband" => Some(RadioSubsystem::Uwb),
        // `wimax` is deprecated and intentionally ignored, as are unknown
        // future types not present in the public schema.
        _ => None,
    }
}

fn read_optional_trimmed(path: &Path) -> Result<Option<String>, Error> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(Error::from_io(format!("read {}", path.display()), &error))
        }
    }
}

fn read_optional_bool(path: &Path) -> Result<Option<bool>, Error> {
    let Some(value) = read_optional_trimmed(path)? else {
        return Ok(None);
    };
    match value.as_str() {
        "0" => Ok(Some(false)),
        "1" => Ok(Some(true)),
        _ => Err(Error::new(
            ErrorCode::StateCorrupt,
            format!(
                "rfkill attribute {} has invalid boolean value {value:?}",
                path.display()
            ),
            Retryability::Never,
        )),
    }
}

fn write_soft(root: &Path, index: u32, blocked: bool) -> Result<(), Error> {
    let path = root.join(format!("rfkill{index}")).join("soft");
    let mut file =
        OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|error| {
                Error::from_io(format!("open {}", path.display()), &error)
            })?;
    file.write_all(if blocked { b"1\n" } else { b"0\n" })
        .map_err(|error| {
            Error::from_io(format!("write {}", path.display()), &error)
        })
}

#[cfg(test)]
#[path = "unit_tests/radio.rs"]
mod tests;
