//! While serving, the independent anchor is an atomic SYSTEM file outside
//! the application's journal and backup tree. HKLM binds the store to one
//! random session. Older services cannot mistake that binding for an Off
//! cursor. At a verified, quiescent stop we hand the exact v1 cursor back.
use super::*;
use std::{cell::Cell, path::PathBuf};
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;

const MAGIC: &[u8; 8] = b"CFW-AN1\0";
const HEADER: usize = MAGIC.len() + 32;
const LIMIT: usize = HEADER + MAX_ANCHOR_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding([u8; HEADER]);

impl Binding {
    fn new(store: Uuid) -> Self {
        let mut bytes = [0; HEADER];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..24].copy_from_slice(store.as_bytes());
        bytes[24..].copy_from_slice(Uuid::new_v4().as_bytes());
        Self(bytes)
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if !bytes.starts_with(MAGIC)
            || bytes.len() != HEADER
            || bytes[8..24] == [0; 16]
            || bytes[24..] == [0; 16]
        {
            return Err(JournalStoreError::StoreIdentity);
        }
        Ok(Self(
            bytes
                .try_into()
                .map_err(|_| JournalStoreError::StoreIdentity)?,
        ))
    }
    fn check(self, anchor: &JournalAnchor) -> Result<()> {
        if self.0[8..24] != *anchor.store_id().as_bytes() {
            return Err(JournalStoreError::StoreIdentity);
        }
        Ok(())
    }
}

enum Registered {
    Empty,
    Legacy(JournalAnchor),
    Serving(Binding),
}

pub(super) struct Anchors {
    record: PrivateMachineRecord,
    location: PathBuf,
    name: String,
    pub(super) serving: Option<Binding>,
}

impl Anchors {
    pub(super) fn new(scope: &str) -> Result<Self> {
        let record = PrivateMachineRecord::new(scope)?;
        let location = crate::known_folder::resolve(&FOLDERID_ProgramData)
            .map_err(|error| JournalStoreError::AnchorLocation(error.to_string()))?
            .join("Clash for Windows Authority");
        Ok(Self {
            record,
            location,
            name: format!("record-{}.bin", scope.to_ascii_lowercase()),
            serving: None,
        })
    }
    pub(super) fn lock(&self, timeout: Duration) -> Result<LockedAnchor<'_>> {
        Ok(LockedAnchor {
            machine: self.record.lock(timeout)?,
            store: self,
            file_time: Cell::default(),
            file_writes: Cell::default(),
        })
    }
    fn directory(&self) -> Result<PrivateDirectory> {
        PrivateDirectory::open_existing(&self.location)?.ok_or(JournalStoreError::StoreIdentity)
    }
}

pub(super) struct LockedAnchor<'a> {
    machine: MachineRecordGuard<'a>,
    store: &'a Anchors,
    file_time: Cell<Duration>,
    file_writes: Cell<u32>,
}

impl LockedAnchor<'_> {
    pub(super) fn release(self) -> std::result::Result<(), MachineRecordError> {
        self.machine.release()
    }
    pub(super) fn write_times(&self) -> (Duration, u32, u32) {
        (
            self.file_time.get(),
            self.file_writes.get(),
            self.machine.committed_updates(),
        )
    }
    fn registration(&self) -> Result<Registered> {
        let raw = self.machine.read()?;
        if let Some(bound) = self.store.serving
            && raw.as_deref() != Some(&bound.0[..])
        {
            // A running service may never switch to a missing, old or
            // independently replaced record, even for a valid earlier Off.
            return Err(JournalStoreError::StoreIdentity);
        }
        match raw {
            None => Ok(Registered::Empty),
            Some(bytes) if bytes.starts_with(MAGIC) => {
                Ok(Registered::Serving(Binding::parse(&bytes)?))
            }
            Some(bytes) => Ok(Registered::Legacy(JournalAnchor::decode(&bytes)?)),
        }
    }

    fn file(&self, files: &WriteTransaction) -> Result<Option<(Binding, JournalAnchor)>> {
        let Some(data) = read(files, &self.store.name, LIMIT)? else {
            return Ok(None);
        };
        let (header, bytes) = data
            .split_at_checked(HEADER)
            .ok_or(JournalStoreError::StoreIdentity)?;
        let binding = Binding::parse(header)?;
        let anchor = JournalAnchor::decode(bytes)?;
        binding.check(&anchor)?;
        Ok(Some((binding, anchor)))
    }
    fn current(&self, files: &WriteTransaction, expected: Binding) -> Result<JournalAnchor> {
        match self.file(files)? {
            Some((binding, anchor)) if binding == expected => Ok(anchor),
            _ => Err(JournalStoreError::StoreIdentity),
        }
    }
    pub(super) fn read(&self) -> Result<Option<JournalAnchor>> {
        match self.registration()? {
            Registered::Empty => Ok(None),
            Registered::Legacy(anchor) => Ok(Some(anchor)),
            Registered::Serving(binding) => {
                let files = self.store.directory()?.write()?;
                Ok(Some(self.current(&files, binding)?))
            }
        }
    }
    fn write(
        &self,
        files: &mut WriteTransaction,
        binding: Binding,
        anchor: &JournalAnchor,
    ) -> Result<()> {
        binding.check(anchor)?;
        let mut bytes = binding.0.to_vec();
        bytes.extend(anchor.encode()?);
        // Only the renamed record is authoritative. Its private staging file
        // cannot have authorized a journal write. The existing storage API
        // validates and removes an abandoned pre-rename temporary on replace.
        let start = Instant::now();
        files.replace(&self.store.name, &bytes, LIMIT)?;
        self.file_time
            .set(self.file_time.get().saturating_add(start.elapsed()));
        self.file_writes
            .set(self.file_writes.get().saturating_add(1));
        if self.current(files, binding)? != *anchor {
            return Err(MachineRecordError::ReadbackMismatch.into());
        }
        Ok(())
    }

    // Publish the complete independent copy first, then atomically select
    // it. Recovery uses exactly the location selected by the registry.
    pub(super) fn activate(&self, anchor: &JournalAnchor) -> Result<Binding> {
        let expected = match self.registration()? {
            Registered::Serving(binding) => {
                if self.current(&self.store.directory()?.write()?, binding)? != *anchor {
                    return Err(JournalStoreError::StoreIdentity);
                }
                return Ok(binding);
            }
            Registered::Legacy(previous) if previous == *anchor => Some(previous.encode()?),
            Registered::Empty if anchor.committed().is_none() && anchor.pending().is_none() => None,
            _ => return Err(MachineRecordError::Conflict.into()),
        };
        let directory = PrivateDirectory::open_or_create(&self.store.location)?;
        let mut files = directory.write()?;
        if let Some((_, prior)) = self.file(&files)? {
            // Only a matching interrupted hand-off (or empty, never
            // registered enrollment) is safe to supersede.
            let empty =
                expected.is_none() && prior.committed().is_none() && prior.pending().is_none();
            if !empty && prior != *anchor {
                return Err(JournalStoreError::StoreIdentity);
            }
        }
        let binding = Binding::new(anchor.store_id());
        self.write(&mut files, binding, anchor)?;
        self.machine
            .compare_exchange(expected.as_deref(), &binding.0)?;
        Ok(binding)
    }
    pub(super) fn replace(
        &self,
        expected: Option<&JournalAnchor>,
        replacement: &JournalAnchor,
    ) -> Result<()> {
        match self.registration()? {
            Registered::Empty if expected.is_none() => {
                self.activate(replacement)?;
            }
            Registered::Serving(binding) => {
                let mut files = self.store.directory()?.write()?;
                if Some(&self.current(&files, binding)?) != expected {
                    return Err(MachineRecordError::Conflict.into());
                }
                self.write(&mut files, binding, replacement)?;
            }
            Registered::Legacy(prior) if Some(&prior) == expected => {
                // Only recovery of an old pending publication before the
                // service binds its session may update the legacy cursor.
                self.machine
                    .compare_exchange(Some(&prior.encode()?), &replacement.encode()?)?;
            }
            _ => return Err(MachineRecordError::Conflict.into()),
        }
        Ok(())
    }
    pub(super) fn hand_back(&self, anchor: &JournalAnchor) -> Result<()> {
        match self.registration()? {
            Registered::Legacy(current) if current == *anchor => Ok(()),
            Registered::Serving(binding) => {
                let mut files = self.store.directory()?.write()?;
                if self.current(&files, binding)? != *anchor {
                    return Err(MachineRecordError::Conflict.into());
                }
                // The file is retired only after synchronous commit and
                // readback. An interrupted removal leaves a matching copy.
                self.machine
                    .compare_exchange(Some(&binding.0), &anchor.encode()?)?;
                files.remove(&self.store.name, LIMIT, ReadPolicy::Private)?;
                Ok(())
            }
            _ => Err(JournalStoreError::StoreIdentity),
        }
    }
}

#[cfg(feature = "native-service-validation")]
impl WindowsAuthorityJournal {
    /// Synthetic SYSTEM scopes only. The installed service never requests
    /// these paths and cannot expose them through its wire protocol.
    pub fn fixture_anchor_path(scope: &str) -> Result<std::path::PathBuf> {
        if !scope.starts_with("CFW-") {
            return Err(JournalStoreError::StoreIdentity);
        }
        let anchors = Anchors::new(scope)?;
        Ok(anchors.location.join(anchors.name))
    }
    pub fn fixture_handoff(
        &mut self,
        expected: &AuthorityCommittedState,
        serving: bool,
    ) -> Result<()> {
        if !self.anchor.name.starts_with("record-cfw-journal-") {
            return Err(JournalStoreError::StoreIdentity);
        }
        if serving {
            self.bind(expected)
        } else {
            self.hand_back(expected)
        }
    }
}
