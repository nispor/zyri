// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use zyri::{
    DhcpLease4, DhcpLease6, Error, ErrorCause, ErrorCode, ErrorContext,
    NetworkState, Retryability,
};
use zyri_ipc::{
    PersistenceSource, PersistenceState, PersistenceStatus, RestorePolicy,
};

const STATE_FORMAT_VERSION: u16 = 1;
const TRANSACTION_FORMAT_VERSION: u16 = 2;
const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024;
const APPLIED_CONFIG_FILE: &str = "applied.yml";
const APPLIED_SECRETS_FILE: &str = "applied.secrets.yml";
const APPLIED_LAST_GOOD_CONFIG_FILE: &str = "applied.last-good.yml";
const APPLIED_LAST_GOOD_SECRETS_FILE: &str = "applied.last-good.secrets.yml";
const REVISION_FILE: &str = "applied.revision";

type AppliedFileBackup = Vec<(PathBuf, Option<Vec<u8>>)>;
const DHCP_LEASES_FILE: &str = "dhcp4-leases.yml";
const DHCP6_LEASES_FILE: &str = "dhcp6-leases.yml";
const PENDING_DIRECTORY: &str = "pending";
const QUARANTINE_DIRECTORY: &str = "quarantine";
const SECRET_BYTES: usize = 32;
const LEGACY_LEASE_DIRECTORY_FILES: &[&str] = &[
    "configuration.yml",
    "configuration.last-good.yml",
    "resolver-original.yml",
];
const LEGACY_LEASE_DIRECTORIES: &[&str] =
    &["secrets", PENDING_DIRECTORY, QUARANTINE_DIRECTORY];

static TEMPORARY_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Desired configuration loaded from, or ready to be written to, durable
/// storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadedConfiguration {
    pub revision: u64,
    pub desired: NetworkState,
}

impl LoadedConfiguration {
    pub(crate) fn new(revision: u64, desired: NetworkState) -> Self {
        Self { revision, desired }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpLeaseSnapshot {
    format_version: u16,
    leases: Vec<DhcpLease4>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dhcp6LeaseSnapshot {
    format_version: u16,
    leases: Vec<DhcpLease6>,
}

/// One network transaction that has not yet completed durable commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingTransaction {
    pub id: u64,
    pub base_revision: u64,
    pub target: NetworkState,
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTransactionSnapshot {
    format_version: u16,
    transaction_id: u64,
    base_revision: u64,
    target: NetworkState,
}

/// DHCP lease persistence and the public applied configuration.
pub(crate) struct PersistenceStore {
    /// Private directory used only for DHCP lease snapshots.
    directory: PathBuf,
    config_directory: Option<PathBuf>,
    /// Volatile daemon state such as transaction journals and resolver backup.
    runtime_directory: PathBuf,
    policy: RestorePolicy,
    secret: Mutex<Option<String>>,
    status: Mutex<PersistenceStatus>,
    pending_paths: Mutex<BTreeMap<u64, PathBuf>>,
}

impl std::fmt::Debug for PersistenceStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersistenceStore")
            .field("directory", &self.directory)
            .field("config_directory", &self.config_directory)
            .field("runtime_directory", &self.runtime_directory)
            .field("policy", &self.policy)
            .field("secret", &"[redacted]")
            .field("status", &self.status())
            .finish()
    }
}

impl PersistenceStore {
    /// Opens the DHCP lease store, the applied configuration, and the
    /// volatile runtime state used for transaction journals.
    pub(crate) fn open_with_config_directory(
        directory: PathBuf,
        config_directory: Option<PathBuf>,
        runtime_directory: PathBuf,
        policy: RestorePolicy,
    ) -> Result<(Arc<Self>, Option<LoadedConfiguration>), Error> {
        prepare_state_directory(&directory)?;
        remove_legacy_lease_state(&directory)?;
        if let Some(config_directory) = &config_directory {
            prepare_config_directory(config_directory)?;
            remove_legacy_applied_state(config_directory)?;
        }
        prepare_runtime_directory(&runtime_directory)?;
        prepare_state_directory(&runtime_directory.join(PENDING_DIRECTORY))?;
        prepare_state_directory(&runtime_directory.join(QUARANTINE_DIRECTORY))?;
        let mut status = base_status(&directory, policy);
        status.quarantined_files = existing_quarantines(&runtime_directory)?;
        let store = Arc::new(Self {
            directory,
            config_directory,
            runtime_directory,
            policy,
            secret: Mutex::new(None),
            status: Mutex::new(status),
            pending_paths: Mutex::new(BTreeMap::new()),
        });
        let loaded = store.load()?;
        Ok((store, loaded))
    }

    /// Publishes the applied configuration before returning success. The
    /// caller must only update in-memory committed state after this function
    /// succeeds.
    pub(crate) fn commit(
        &self,
        current: &LoadedConfiguration,
    ) -> Result<(), Error> {
        if current.revision == 0 {
            return Err(state_error(
                "a committed configuration must have a non-zero revision",
            ));
        }
        current.desired.validate()?;
        let applied_backup = self.capture_applied_files()?;
        if let Err(error) = self.write_applied_configuration(current) {
            return Err(self.restore_applied_after_error(
                applied_backup.as_ref(),
                error,
                "write applied configuration",
            ));
        }
        if let Err(error) = self.write_revision(current.revision) {
            return Err(self.restore_applied_after_error(
                applied_backup.as_ref(),
                error,
                "write configuration revision",
            ));
        }

        let mut status = self.status();
        status.source = PersistenceSource::Primary;
        status.state = PersistenceState::Loaded;
        status.error = None;
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
        Ok(())
    }

    fn capture_applied_files(
        &self,
    ) -> Result<Option<AppliedFileBackup>, Error> {
        let Some(directory) = &self.config_directory else {
            return Ok(None);
        };
        let mut files = Vec::new();
        for name in [APPLIED_CONFIG_FILE, APPLIED_SECRETS_FILE] {
            let path = directory.join(name);
            let bytes = match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file()
                        || metadata.len() > MAX_STATE_FILE_BYTES
                    {
                        return Err(state_error(format!(
                            "applied state path {} is not a bounded regular \
                             file",
                            path.display()
                        )));
                    }
                    Some(fs::read(&path).map_err(|error| {
                        Error::from_io(
                            format!("read applied state {}", path.display()),
                            &error,
                        )
                    })?)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(Error::from_io(
                        format!("inspect applied state {}", path.display()),
                        &error,
                    ));
                }
            };
            files.push((path, bytes));
        }
        Ok(Some(files))
    }

    fn restore_applied_files(
        &self,
        backup: Option<&AppliedFileBackup>,
    ) -> Result<(), Error> {
        let Some(files) = backup else {
            return Ok(());
        };
        for (path, bytes) in files {
            if let Some(bytes) = bytes {
                write_public_file(path, bytes, applied_file_mode(path))?;
            } else if let Some(parent) = path.parent() {
                remove_file_and_sync(path, parent)?;
            }
        }
        Ok(())
    }

    fn restore_applied_after_error(
        &self,
        backup: Option<&AppliedFileBackup>,
        error: Error,
        operation: &str,
    ) -> Error {
        match self.restore_applied_files(backup) {
            Ok(()) => error,
            Err(restore_error) => Error::new(
                ErrorCode::StateCorrupt,
                format!(
                    "{operation} failed and its previous files could not be \
                     restored"
                ),
                Retryability::AfterExternalChange,
            )
            .with_cause(ErrorCause::new(format!(
                "commit error: {error}; applied restore error: {restore_error}"
            ))),
        }
    }

    fn write_applied_configuration(
        &self,
        current: &LoadedConfiguration,
    ) -> Result<(), Error> {
        let Some(directory) = &self.config_directory else {
            return Err(Error::new(
                ErrorCode::DependencyUnavailable,
                "configuration directory is not configured; refusing to \
                 persist desired state",
                Retryability::Never,
            ));
        };
        write_applied_pair(
            &directory.join(APPLIED_CONFIG_FILE),
            &directory.join(APPLIED_SECRETS_FILE),
            &current.desired,
        )
    }

    /// Persists transaction intent before any kernel mutation.
    pub(crate) fn begin_transaction(
        &self,
        id: u64,
        base_revision: u64,
        target: &NetworkState,
    ) -> Result<(), Error> {
        if id == 0 {
            return Err(Error::new(
                ErrorCode::Internal,
                "transaction ID zero is reserved",
                Retryability::Never,
            ));
        }
        target.validate()?;
        let pending = PendingTransactionSnapshot {
            format_version: TRANSACTION_FORMAT_VERSION,
            transaction_id: id,
            base_revision,
            target: target.clone(),
        };
        let bytes = yaml_bytes(&pending, "pending transaction")?;
        let path = self.unique_pending_path(id);
        write_atomic(&path, &bytes, &mut |_| Ok(()))?;
        self.pending_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, path);
        Ok(())
    }

    /// Removes transaction intent after commit or successful compensation.
    pub(crate) fn finish_transaction(&self, id: u64) -> Result<(), Error> {
        let path = self
            .pending_paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
            .unwrap_or_else(|| self.pending_path(id));
        self.finish_transaction_path(&path)
    }

    /// Removes one recovered transaction after compensation.
    pub(crate) fn finish_recovered_transaction(
        &self,
        transaction: &PendingTransaction,
    ) -> Result<(), Error> {
        self.finish_transaction_path(&transaction.path)
    }

    fn finish_transaction_path(&self, path: &Path) -> Result<(), Error> {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::from_io(
                    format!("remove pending transaction {}", path.display()),
                    &error,
                ));
            }
        }
        sync_directory(&self.runtime_directory.join(PENDING_DIRECTORY))
    }

    /// Returns valid pending transactions and quarantines invalid journals.
    pub(crate) fn pending_transactions(
        &self,
    ) -> Result<Vec<PendingTransaction>, Error> {
        let directory = self.runtime_directory.join(PENDING_DIRECTORY);
        let mut entries = fs::read_dir(&directory)
            .map_err(|error| {
                Error::from_io(
                    format!("read pending directory {}", directory.display()),
                    &error,
                )
            })?
            .map(|entry| {
                entry.map(|entry| entry.path()).map_err(|error| {
                    Error::from_io(
                        format!(
                            "read pending directory {}",
                            directory.display()
                        ),
                        &error,
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort();

        let mut pending = Vec::new();
        let mut first_error = None;
        for path in entries {
            let result = read_yaml_file::<PendingTransactionSnapshot>(&path)
                .and_then(validate_pending_transaction)
                .and_then(|mut transaction| {
                    transaction.path = path.clone();
                    let expected = self.pending_path(transaction.id);
                    let alternate = path.file_name().is_some_and(|name| {
                        name.to_string_lossy().starts_with(&format!(
                            "transaction-{}-",
                            transaction.id
                        )) && name.to_string_lossy().ends_with(".yml")
                    });
                    if expected == path || alternate {
                        Ok(transaction)
                    } else {
                        Err(state_error(format!(
                            "pending transaction {} does not match its file \
                             name",
                            transaction.id
                        )))
                    }
                });
            match result {
                Ok(transaction) => pending.push(transaction),
                Err(error) => {
                    if let Err(quarantine_error) =
                        quarantine_file(&self.runtime_directory, &path)
                    {
                        if self.policy == RestorePolicy::FailClosed {
                            return Err(quarantine_error);
                        }
                        log::warn!(
                            target: "zyrid",
                            "failed to quarantine invalid pending \
                             transaction {}: {quarantine_error}",
                            path.display()
                        );
                    }
                    if self.policy == RestorePolicy::FailClosed {
                        return Err(error);
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            self.mark_recovery_error(error);
        }
        Ok(pending)
    }

    /// Returns the configured startup recovery policy.
    pub(crate) fn policy(&self) -> RestorePolicy {
        self.policy
    }

    /// Marks recovery as degraded without exposing secret material.
    pub(crate) fn mark_recovery_error(&self, error: Error) {
        let mut status = self.status();
        status.state = PersistenceState::Degraded;
        status.error = Some(error);
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }

    /// Returns the current persistence health without secret material.
    pub(crate) fn status(&self) -> PersistenceStatus {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Loads saved DHCPv4 leases, quarantining an invalid snapshot.
    pub(crate) fn load_dhcp4_leases(&self) -> Result<Vec<DhcpLease4>, Error> {
        let path = self.directory.join(DHCP_LEASES_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!("inspect DHCPv4 lease snapshot {}", path.display()),
                    &error,
                ));
            }
        }
        let result = read_yaml_file::<DhcpLeaseSnapshot>(&path)
            .and_then(validate_dhcp_lease_snapshot);
        match result {
            Ok(leases) => Ok(leases),
            Err(error) => {
                if let Err(quarantine_error) =
                    quarantine_file(&self.runtime_directory, &path)
                {
                    if self.policy == RestorePolicy::FailClosed {
                        return Err(quarantine_error);
                    }
                    log::warn!(
                        target: "zyrid",
                        "failed to quarantine corrupt DHCPv4 lease \
                         snapshot {}: {quarantine_error}",
                        path.display()
                    );
                }
                if self.policy == RestorePolicy::FailClosed {
                    return Err(error);
                }
                self.mark_recovery_error(error);
                Ok(Vec::new())
            }
        }
    }

    /// Atomically replaces the persisted DHCPv4 lease set.
    pub(crate) fn commit_dhcp4_leases(
        &self,
        leases: &[DhcpLease4],
    ) -> Result<(), Error> {
        validate_dhcp_leases(leases)?;
        let snapshot = DhcpLeaseSnapshot {
            format_version: STATE_FORMAT_VERSION,
            leases: leases.to_vec(),
        };
        let bytes = yaml_bytes(&snapshot, "DHCPv4 leases")?;
        write_atomic(
            &self.directory.join(DHCP_LEASES_FILE),
            &bytes,
            &mut |_| Ok(()),
        )
    }

    /// Loads saved DHCPv6 leases, quarantining an invalid snapshot.
    pub(crate) fn load_dhcp6_leases(&self) -> Result<Vec<DhcpLease6>, Error> {
        let path = self.directory.join(DHCP6_LEASES_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!("inspect DHCPv6 lease snapshot {}", path.display()),
                    &error,
                ));
            }
        }
        let result = read_yaml_file::<Dhcp6LeaseSnapshot>(&path)
            .and_then(validate_dhcp6_lease_snapshot);
        match result {
            Ok(leases) => Ok(leases),
            Err(error) => {
                if let Err(quarantine_error) =
                    quarantine_file(&self.runtime_directory, &path)
                {
                    if self.policy == RestorePolicy::FailClosed {
                        return Err(quarantine_error);
                    }
                    log::warn!(
                        target: "zyrid",
                        "failed to quarantine corrupt DHCPv6 lease \
                         snapshot {}: {quarantine_error}",
                        path.display()
                    );
                }
                if self.policy == RestorePolicy::FailClosed {
                    return Err(error);
                }
                self.mark_recovery_error(error);
                Ok(Vec::new())
            }
        }
    }

    /// Atomically replaces the persisted DHCPv6 lease set.
    pub(crate) fn commit_dhcp6_leases(
        &self,
        leases: &[DhcpLease6],
    ) -> Result<(), Error> {
        validate_dhcp6_leases(leases)?;
        let snapshot = Dhcp6LeaseSnapshot {
            format_version: STATE_FORMAT_VERSION,
            leases: leases.to_vec(),
        };
        let bytes = yaml_bytes(&snapshot, "DHCPv6 leases")?;
        write_atomic(
            &self.directory.join(DHCP6_LEASES_FILE),
            &bytes,
            &mut |_| Ok(()),
        )
    }

    /// Returns the secret sentinel used by the authorized status path.
    pub(crate) fn secret_material(&self) -> Result<String, Error> {
        let mut secret = self
            .secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(value) = secret.as_ref() {
            return Ok(value.clone());
        }
        let value = generate_secret()?;
        *secret = Some(value.clone());
        Ok(value)
    }

    fn load(&self) -> Result<Option<LoadedConfiguration>, Error> {
        let Some(directory) = &self.config_directory else {
            self.set_loaded_status(
                PersistenceSource::None,
                PersistenceState::NoState,
                false,
                None,
            );
            return Ok(None);
        };
        let primary_path = directory.join(APPLIED_CONFIG_FILE);
        match fs::symlink_metadata(&primary_path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return self.reject_applied_configuration(Error::new(
                    ErrorCode::DependencyUnavailable,
                    format!(
                        "required applied configuration {} is missing",
                        primary_path.display()
                    ),
                    Retryability::AfterExternalChange,
                ));
            }
            Err(error) => {
                return self.reject_applied_configuration(Error::from_io(
                    format!(
                        "inspect applied configuration {}",
                        primary_path.display()
                    ),
                    &error,
                ));
            }
        }

        let (revision, revision_error) = match self.read_revision() {
            Ok(revision) => (revision, None),
            Err(error) => (0, Some(error)),
        };
        match read_applied_pair(
            directory,
            APPLIED_CONFIG_FILE,
            APPLIED_SECRETS_FILE,
        ) {
            Ok(Some(desired)) => {
                let loaded = LoadedConfiguration::new(revision, desired);
                self.set_loaded_status(
                    PersistenceSource::Primary,
                    PersistenceState::Loaded,
                    revision_error.is_some(),
                    revision_error.map(Box::new),
                );
                Ok(Some(loaded))
            }
            Ok(None) => self.reject_applied_configuration(Error::new(
                ErrorCode::DependencyUnavailable,
                format!(
                    "required applied configuration {} is missing",
                    primary_path.display()
                ),
                Retryability::AfterExternalChange,
            )),
            Err(error) => self.reject_applied_configuration(error),
        }
    }

    fn reject_applied_configuration(
        &self,
        error: Error,
    ) -> Result<Option<LoadedConfiguration>, Error> {
        if self.policy == RestorePolicy::FailClosed {
            return Err(error);
        }
        self.set_loaded_status(
            PersistenceSource::None,
            PersistenceState::Degraded,
            false,
            Some(Box::new(error)),
        );
        Ok(None)
    }

    fn read_revision(&self) -> Result<u64, Error> {
        let path = self.runtime_directory.join(REVISION_FILE);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(0);
            }
            Err(error) => {
                return Err(Error::from_io(
                    format!(
                        "inspect configuration revision {}",
                        path.display()
                    ),
                    &error,
                ));
            }
        }
        validate_private_file(&path)?;
        let bytes = fs::read(&path).map_err(|error| {
            Error::from_io(
                format!("read configuration revision {}", path.display()),
                &error,
            )
        })?;
        String::from_utf8(bytes)
            .map_err(|error| {
                state_error(format!(
                    "configuration revision {} is not UTF-8: {error}",
                    path.display()
                ))
            })?
            .trim()
            .parse::<u64>()
            .map_err(|error| {
                state_error(format!(
                    "configuration revision {} is not an unsigned integer: \
                     {error}",
                    path.display()
                ))
            })
    }

    fn write_revision(&self, revision: u64) -> Result<(), Error> {
        let bytes = revision.to_string();
        write_atomic(
            &self.runtime_directory.join(REVISION_FILE),
            bytes.as_bytes(),
            &mut |_| Ok(()),
        )
    }

    fn pending_path(&self, id: u64) -> PathBuf {
        self.runtime_directory
            .join(PENDING_DIRECTORY)
            .join(format!("transaction-{id}.yml"))
    }

    fn unique_pending_path(&self, id: u64) -> PathBuf {
        let base = self.pending_path(id);
        if fs::symlink_metadata(&base).is_err() {
            return base;
        }
        loop {
            let sequence =
                TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = self
                .runtime_directory
                .join(PENDING_DIRECTORY)
                .join(format!("transaction-{id}-{sequence}.yml"));
            if fs::symlink_metadata(&candidate).is_err() {
                return candidate;
            }
        }
    }

    fn set_loaded_status(
        &self,
        source: PersistenceSource,
        state: PersistenceState,
        degraded: bool,
        error: Option<Box<Error>>,
    ) {
        let mut status = self.status();
        status.source = source;
        status.state = state;
        status.error = error.map(|error| *error);
        if degraded && status.state != PersistenceState::Degraded {
            status.state = PersistenceState::Degraded;
        }
        *self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = status;
    }
}

fn base_status(directory: &Path, policy: RestorePolicy) -> PersistenceStatus {
    PersistenceStatus {
        state_directory: directory.display().to_string(),
        policy,
        source: PersistenceSource::None,
        state: PersistenceState::NoState,
        quarantined_files: Vec::new(),
        error: None,
        boot_activations: Vec::new(),
    }
}

fn existing_quarantines(directory: &Path) -> Result<Vec<String>, Error> {
    let quarantine = directory.join(QUARANTINE_DIRECTORY);
    let metadata = match fs::symlink_metadata(&quarantine) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(Error::from_io(
                format!(
                    "inspect quarantine directory {}",
                    quarantine.display()
                ),
                &error,
            ));
        }
    };
    if !metadata.file_type().is_dir() {
        return Err(state_error(format!(
            "quarantine path {} is not a directory",
            quarantine.display()
        )));
    }
    validate_private_directory(&quarantine)?;
    let mut found = Vec::new();
    for entry in fs::read_dir(&quarantine).map_err(|error| {
        Error::from_io(
            format!("read quarantine directory {}", quarantine.display()),
            &error,
        )
    })? {
        let entry = entry.map_err(|error| {
            Error::from_io(
                format!("read quarantine directory {}", quarantine.display()),
                &error,
            )
        })?;
        found.push(format!(
            "{QUARANTINE_DIRECTORY}/{}",
            entry.file_name().to_string_lossy()
        ));
    }
    found.sort();
    Ok(found)
}

fn prepare_state_directory(path: &Path) -> Result<(), Error> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!("state path {} is not a directory", path.display()),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect state directory {}", path.display()),
                &error,
            ));
        }
    };
    if !existed {
        fs::create_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("create state directory {}", path.display()),
                &error,
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                Error::from_io(
                    format!(
                        "set state directory permissions {}",
                        path.display()
                    ),
                    &error,
                )
            },
        )?;
    }
    validate_private_directory(path)
}

fn prepare_runtime_directory(path: &Path) -> Result<(), Error> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!("runtime path {} is not a directory", path.display()),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect runtime directory {}", path.display()),
                &error,
            ));
        }
    };
    if !existed {
        fs::create_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("create runtime directory {}", path.display()),
                &error,
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                Error::from_io(
                    format!(
                        "set runtime directory permissions {}",
                        path.display()
                    ),
                    &error,
                )
            },
        )?;
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(
            format!("inspect runtime directory {}", path.display()),
            &error,
        )
    })?;
    if metadata.uid() != effective_uid() {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "runtime directory {} must be owned by effective UID {}",
                path.display(),
                effective_uid()
            ),
            Retryability::Never,
        ));
    }
    Ok(())
}

fn remove_legacy_lease_state(directory: &Path) -> Result<(), Error> {
    let mut changed = false;
    for name in LEGACY_LEASE_DIRECTORY_FILES {
        changed |= remove_path_if_exists(&directory.join(name))?;
    }
    for name in LEGACY_LEASE_DIRECTORIES {
        changed |= remove_path_if_exists(&directory.join(name))?;
    }
    if changed {
        sync_directory(directory)?;
    }
    Ok(())
}

fn remove_legacy_applied_state(directory: &Path) -> Result<(), Error> {
    let mut changed = false;
    for name in [
        APPLIED_LAST_GOOD_CONFIG_FILE,
        APPLIED_LAST_GOOD_SECRETS_FILE,
    ] {
        changed |= remove_path_if_exists(&directory.join(name))?;
    }
    if changed {
        sync_directory(directory)?;
    }
    Ok(())
}

fn remove_path_if_exists(path: &Path) -> Result<bool, Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect obsolete state {}", path.display()),
                &error,
            ));
        }
    };
    if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("remove obsolete state directory {}", path.display()),
                &error,
            )
        })?;
    } else {
        fs::remove_file(path).map_err(|error| {
            Error::from_io(
                format!("remove obsolete state file {}", path.display()),
                &error,
            )
        })?;
    }
    Ok(true)
}

fn validate_private_directory(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(format!("inspect state path {}", path.display()), &error)
    })?;
    let unsafe_mode = metadata.permissions().mode() & 0o077 != 0;
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid()
        || unsafe_mode
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "state directory {} must be a non-symlink directory owned by \
                 effective UID {} with no group or other permissions",
                path.display(),
                effective_uid()
            ),
            Retryability::Never,
        )
        .with_context(
            ErrorContext::default()
                .with_operation("validate_state_directory")
                .with_resource_id(path.display().to_string()),
        ));
    }
    Ok(())
}

fn prepare_config_directory(path: &Path) -> Result<(), Error> {
    let existed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                format!(
                    "configuration path {} is not a directory",
                    path.display()
                ),
                Retryability::Never,
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect configuration directory {}", path.display()),
                &error,
            ));
        }
    };
    if !existed {
        fs::create_dir_all(path).map_err(|error| {
            Error::from_io(
                format!("create configuration directory {}", path.display()),
                &error,
            )
        })?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(
            |error| {
                Error::from_io(
                    format!(
                        "set configuration directory permissions {}",
                        path.display()
                    ),
                    &error,
                )
            },
        )?;
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(
            format!("inspect configuration directory {}", path.display()),
            &error,
        )
    })?;
    if metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "configuration directory {} must be owned by UID {} and not \
                 writable by group or other users",
                path.display(),
                effective_uid()
            ),
            Retryability::Never,
        ));
    }
    Ok(())
}

fn write_public_file(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), Error> {
    write_atomic(path, contents, &mut |_| Ok(()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(
        |error| {
            Error::from_io(
                format!("set applied state permissions {}", path.display()),
                &error,
            )
        },
    )?;
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            Error::from_io(
                format!("fsync applied state {}", path.display()),
                &error,
            )
        })
}

fn applied_file_mode(path: &Path) -> u32 {
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(".secrets.yml"))
    {
        0o600
    } else {
        0o644
    }
}

fn write_applied_pair(
    config_path: &Path,
    secrets_path: &Path,
    desired: &NetworkState,
) -> Result<(), Error> {
    let mut secret_state = desired.clone();
    let secrets = secret_state.extract_secrets();
    let state = desired.redacted();
    let state = yaml_bytes(&state, "applied configuration")?;
    let secrets = yaml_bytes(&secrets, "applied secrets")?;
    write_public_file(config_path, &state, 0o644)?;
    write_public_file(secrets_path, &secrets, 0o600)
}

fn read_applied_pair(
    directory: &Path,
    config_name: &str,
    secrets_name: &str,
) -> Result<Option<NetworkState>, Error> {
    let config_path = directory.join(config_name);
    match fs::symlink_metadata(&config_path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(Error::from_io(
                format!(
                    "inspect applied configuration {}",
                    config_path.display()
                ),
                &error,
            ));
        }
    }
    let mut state = read_public_network_state(&config_path)?;
    let secrets_path = directory.join(secrets_name);
    match fs::symlink_metadata(&secrets_path) {
        Ok(_) => {
            let secrets = read_private_network_state(&secrets_path)?;
            state.merge_secrets(&secrets).map_err(|error| {
                state_error(format!(
                    "applied secrets {} do not match {}: {error}",
                    secrets_path.display(),
                    config_path.display()
                ))
            })?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect applied secrets {}", secrets_path.display()),
                &error,
            ));
        }
    }
    state.validate()?;
    Ok(Some(state))
}

fn read_public_network_state(path: &Path) -> Result<NetworkState, Error> {
    read_network_state(path, validate_public_file)
}

fn read_private_network_state(path: &Path) -> Result<NetworkState, Error> {
    read_network_state(path, validate_private_file)
}

fn read_network_state(
    path: &Path,
    validate: fn(&Path) -> Result<(), Error>,
) -> Result<NetworkState, Error> {
    validate(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read applied state {}", path.display()), &error)
    })?;
    NetworkState::from_yaml(&bytes).map_err(|error| {
        state_error(format!(
            "applied state {} is not valid YAML: {error}",
            path.display()
        ))
    })
}

fn validate_public_file(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(
            format!("inspect applied state {}", path.display()),
            &error,
        )
    })?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(state_error(format!(
            "applied state {} must be a regular file owned by effective UID \
             {} and not writable by group or other users",
            path.display(),
            effective_uid()
        )));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "applied state {} exceeds the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    Ok(())
}

fn validate_pending_transaction(
    pending: PendingTransactionSnapshot,
) -> Result<PendingTransaction, Error> {
    if pending.format_version != TRANSACTION_FORMAT_VERSION {
        return Err(state_error(format!(
            "pending transaction format {} is unsupported; expected {}",
            pending.format_version, TRANSACTION_FORMAT_VERSION
        )));
    }
    if pending.transaction_id == 0 {
        return Err(state_error(
            "pending transaction ID must be greater than zero",
        ));
    }
    pending.target.validate()?;
    Ok(PendingTransaction {
        id: pending.transaction_id,
        base_revision: pending.base_revision,
        target: pending.target,
        path: PathBuf::new(),
    })
}

fn validate_dhcp_lease_snapshot(
    snapshot: DhcpLeaseSnapshot,
) -> Result<Vec<DhcpLease4>, Error> {
    if snapshot.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "DHCPv4 lease snapshot format {} is unsupported; expected {}",
            snapshot.format_version, STATE_FORMAT_VERSION
        )));
    }
    validate_dhcp_leases(&snapshot.leases)?;
    Ok(snapshot.leases)
}

fn validate_dhcp_leases(leases: &[DhcpLease4]) -> Result<(), Error> {
    if leases.len() > 128 {
        return Err(state_error(
            "DHCPv4 lease snapshot contains more than 128 leases",
        ));
    }
    let mut profiles = std::collections::HashSet::new();
    for lease in leases {
        lease.validate()?;
        if !profiles.insert(lease.profile.as_str()) {
            return Err(state_error(format!(
                "DHCPv4 lease snapshot contains duplicate profile {:?}",
                lease.profile
            )));
        }
    }
    Ok(())
}

fn validate_dhcp6_lease_snapshot(
    snapshot: Dhcp6LeaseSnapshot,
) -> Result<Vec<DhcpLease6>, Error> {
    if snapshot.format_version != STATE_FORMAT_VERSION {
        return Err(state_error(format!(
            "DHCPv6 lease snapshot format {} is unsupported; expected {}",
            snapshot.format_version, STATE_FORMAT_VERSION
        )));
    }
    validate_dhcp6_leases(&snapshot.leases)?;
    Ok(snapshot.leases)
}

fn validate_dhcp6_leases(leases: &[DhcpLease6]) -> Result<(), Error> {
    if leases.len() > 128 {
        return Err(state_error(
            "DHCPv6 lease snapshot contains more than 128 leases",
        ));
    }
    let mut profiles = std::collections::HashSet::new();
    for lease in leases {
        lease.validate()?;
        if !profiles.insert(lease.profile.as_str()) {
            return Err(state_error(format!(
                "DHCPv6 lease snapshot contains duplicate profile {:?}",
                lease.profile
            )));
        }
    }
    Ok(())
}

fn read_yaml_file<T>(path: &Path) -> Result<T, Error>
where
    T: for<'de> Deserialize<'de>,
{
    validate_private_file(path)?;
    let bytes = fs::read(path).map_err(|error| {
        Error::from_io(format!("read state file {}", path.display()), &error)
    })?;
    rmsd_yaml::from_reader(bytes.as_slice()).map_err(|error| {
        state_error(format!(
            "state file {} is not valid YAML: {error}",
            path.display()
        ))
    })
}

fn yaml_bytes<T: Serialize>(value: &T, what: &str) -> Result<Vec<u8>, Error> {
    rmsd_yaml::to_string(value)
        .map(String::into_bytes)
        .map_err(|error| state_error(format!("serialize {what}: {error}")))
}

fn validate_private_file(path: &Path) -> Result<(), Error> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        Error::from_io(format!("inspect state file {}", path.display()), &error)
    })?;
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(state_error(format!(
            "state file {} must be a regular file owned by effective UID {} \
             without group or other permissions",
            path.display(),
            effective_uid()
        )));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "state file {} exceeds the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    Ok(())
}

fn sync_directory(directory: &Path) -> Result<(), Error> {
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            Error::from_io(
                format!("fsync directory {}", directory.display()),
                &error,
            )
        })
}

fn remove_file_and_sync(path: &Path, directory: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => sync_directory(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sync_directory(directory)
        }
        Err(error) => Err(Error::from_io(
            format!("remove state file {}", path.display()),
            &error,
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicWriteStage {
    BeforeTemporaryCreate,
    TemporaryCreated,
    ContentsWritten,
    FileSynced,
    BeforeRename,
    Renamed,
    BeforeDirectorySync,
    DirectorySynced,
}

fn write_atomic<F>(
    path: &Path,
    contents: &[u8],
    checkpoint: &mut F,
) -> Result<(), Error>
where
    F: FnMut(AtomicWriteStage) -> io::Result<()>,
{
    if contents.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(state_error(format!(
            "state file {} would exceed the {MAX_STATE_FILE_BYTES}-byte limit",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        state_error(format!("state file {} has no parent", path.display()))
    })?;
    let name = path.file_name().ok_or_else(|| {
        state_error(format!("state file {} has no file name", path.display()))
    })?;
    let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{}.tmp-{}-{sequence}",
        name.to_string_lossy(),
        std::process::id()
    ));

    let result = (|| {
        checkpoint(AtomicWriteStage::BeforeTemporaryCreate)
            .map_err(|error| io_error("atomic state write", &error))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| {
                Error::from_io(
                    format!(
                        "create temporary state file {}",
                        temporary.display()
                    ),
                    &error,
                )
            })?;
        checkpoint(AtomicWriteStage::TemporaryCreated)
            .map_err(|error| io_error("atomic state write", &error))?;
        file.write_all(contents)
            .map_err(|error| io_error("write temporary state file", &error))?;
        file.flush()
            .map_err(|error| io_error("flush temporary state file", &error))?;
        checkpoint(AtomicWriteStage::ContentsWritten)
            .map_err(|error| io_error("atomic state write", &error))?;
        file.sync_all()
            .map_err(|error| io_error("fsync temporary state file", &error))?;
        checkpoint(AtomicWriteStage::FileSynced)
            .map_err(|error| io_error("atomic state write", &error))?;
        checkpoint(AtomicWriteStage::BeforeRename)
            .map_err(|error| io_error("atomic state write", &error))?;
        fs::rename(&temporary, path).map_err(|error| {
            io_error(
                &format!(
                    "rename temporary state file {} to {}",
                    temporary.display(),
                    path.display()
                ),
                &error,
            )
        })?;
        checkpoint(AtomicWriteStage::Renamed)
            .map_err(|error| io_error("atomic state write", &error))?;
        checkpoint(AtomicWriteStage::BeforeDirectorySync)
            .map_err(|error| io_error("atomic state write", &error))?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| io_error("fsync state directory", &error))?;
        checkpoint(AtomicWriteStage::DirectorySynced)
            .map_err(|error| io_error("atomic state write", &error))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn quarantine_file(
    runtime_directory: &Path,
    path: &Path,
) -> Result<Option<String>, Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(Error::from_io(
                format!("inspect corrupt state {}", path.display()),
                &error,
            ));
        }
    };
    let quarantine_directory = runtime_directory.join(QUARANTINE_DIRECTORY);
    prepare_state_directory(&quarantine_directory)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis());
    let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map_or_else(|| "state".into(), |name| name.to_owned());
    let destination = quarantine_directory.join(format!(
        "{}.corrupt-{timestamp}-{sequence}",
        name.to_string_lossy()
    ));
    move_to_quarantine(path, &destination).map_err(|error| {
        Error::from_io(
            format!(
                "quarantine corrupt state {} as {}",
                path.display(),
                destination.display()
            ),
            &error,
        )
    })?;
    File::open(&quarantine_directory)
        .and_then(|directory| directory.sync_all())
        .and_then(|()| {
            path.parent()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "state file has no parent directory",
                    )
                })
                .and_then(File::open)?
                .sync_all()
        })
        .map_err(|error| {
            io_error(
                &format!(
                    "fsync quarantine of {} with {} bytes",
                    metadata.len(),
                    destination.display()
                ),
                &error,
            )
        })?;
    Ok(Some(
        destination
            .strip_prefix(runtime_directory)
            .unwrap_or(&destination)
            .display()
            .to_string(),
    ))
}

fn move_to_quarantine(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::rename(source, destination) {
        Ok(()) => Ok(()),
        Err(error)
            if error.raw_os_error()
                == Some(nix::errno::Errno::EXDEV as i32) =>
        {
            copy_and_remove(source, destination)
        }
        Err(error) => Err(error),
    }
}

fn copy_and_remove(source: &Path, destination: &Path) -> io::Result<()> {
    let mut input = File::open(source)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    if let Err(error) =
        io::copy(&mut input, &mut output).and_then(|_| output.sync_all())
    {
        drop(output);
        let _ = fs::remove_file(destination);
        return Err(error);
    }
    drop(output);
    if let Err(error) = fs::remove_file(source) {
        let _ = fs::remove_file(destination);
        return Err(error);
    }
    Ok(())
}

fn generate_secret() -> Result<String, Error> {
    let mut bytes = [0_u8; SECRET_BYTES];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|error| {
            Error::from_io("read operating-system randomness", &error)
        })?;
    let mut encoded = String::with_capacity(SECRET_BYTES * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    Ok(encoded)
}

fn state_error(message: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::StateCorrupt,
        message,
        Retryability::AfterExternalChange,
    )
    .with_context(ErrorContext::default().with_operation("restore_state"))
}

fn io_error(operation: &str, error: &io::Error) -> Error {
    Error::from_io(operation, error).with_cause(
        ErrorCause::new(error.to_string())
            .with_code(format!("{:?}", error.kind())),
    )
}

fn effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(test)]
#[path = "unit_tests/persistence.rs"]
mod tests;
