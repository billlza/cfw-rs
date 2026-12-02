//! The installed service records the latest failure of each stage in its
//! private diagnostics directory. Each write takes the directory's transaction
//! lock and waits for it at most 3 s. This client holds that lock for longer
//! while one of its connections ends, so the service's first attempt to record
//! the failed read cannot take the lock. The service must keep serving, and the
//! failure must reach the directory once the lock is free.
use super::early_departure::open;
use super::*;
use std::{
    fs::{File, OpenOptions},
    ops::Range,
    os::windows::fs::OpenOptionsExt,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, UnlockFileEx,
    },
    System::IO::OVERLAPPED,
};

/// cfw-windows-storage's transaction lock file in each private directory.
const LOCK_FILE: &str = ".cfw-storage-lock-v1";
/// The service's record of the latest failed connection read.
const CONNECTION_RECORD: &str = "last-runtime-error-connection.json";
/// Longer than the service's 3 s lock wait, so its first write fails.
const HOLD: Duration = Duration::from_secs(6);
/// An idle Desktop listener connects a new client at once. Waiting this long
/// before closing makes the close end an accepted connection.
const ACCEPTANCE: Duration = Duration::from_secs(1);
/// The service bounds each record to 16 KiB.
const MOST_RECORD_BYTES: u64 = 16 * 1024;

pub(in super::super) fn hold_diagnostics_lock(directory: &Path) -> Result<()> {
    if std::env::var("CFW_NATIVE_SERVICE_MUTATION_TESTS").as_deref() != Ok("1") {
        return Err("installed diagnostics lock hold requires disposable CI opt-in".into());
    }
    if !directory.is_absolute() {
        return Err("installed service diagnostics directory must be absolute".into());
    }
    enable_backup_privilege()?;
    let lock = DirectoryLock::acquire(&directory.join(LOCK_FILE), Instant::now() + LIMIT)?;
    let connection = open(Instant::now() + LIMIT)?
        .ok_or("installed Desktop endpoint stayed busy before the diagnostics lock hold")?;
    thread::sleep(ACCEPTANCE);
    let closed_at = unix_ms()?;
    // The service's pending read fails with a broken pipe, which it records.
    drop(connection);
    thread::sleep(HOLD);
    let released_at = unix_ms()?;
    lock.release()?;
    // Closing an accepted connection notes a newer connection failure, which
    // could replace the record before it is read. This one stays open until then.
    let reopened = open(Instant::now() + LIMIT)
        .map_err(|error| {
            format!("installed service endpoint after a busy diagnostics lock: {error}")
        })?
        .ok_or("installed service endpoint stayed busy after a busy diagnostics lock")?;
    let record = connection_record(directory, closed_at..released_at, Instant::now() + LIMIT)?;
    drop(reopened);
    let deferred = record
        .get("deferred_attempts")
        .and_then(serde_json::Value::as_u64)
        .ok_or("service connection record has no deferred write count")?;
    if deferred == 0 {
        return Err("service connection record was written without the deferred attempt".into());
    }
    println!(
        "{}",
        serde_json::json!({"diagnostics_lock_held":true,"endpoint_kept":true,"deferred_attempts":deferred})
    );
    Ok(())
}

/// Backup semantics open the SYSTEM-private directory, which an administrator
/// cannot otherwise open. The privilege must already be in this token.
fn enable_backup_privilege() -> Result<()> {
    let mut raw = null_mut();
    // SAFETY: the pseudo handle needs no close, and the output is writable.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw,
        )
    } == 0
    {
        return Err(format!(
            "open the process token: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: OpenProcessToken transferred one owned token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut luid = LUID::default();
    // SAFETY: SE_BACKUP_NAME is a static wide string, and the output is writable.
    if unsafe { LookupPrivilegeValueW(null(), SE_BACKUP_NAME, &mut luid) } == 0 {
        return Err(format!(
            "look up SeBackupPrivilege: {}",
            io::Error::last_os_error()
        ));
    }
    let enabled = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: the token is live and no previous state is requested.
    if unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &enabled,
            0,
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "enable SeBackupPrivilege: {}",
            io::Error::last_os_error()
        ));
    }
    // The call also succeeds for a token without the privilege, and says so here.
    if io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED as i32) {
        return Err("this client's token has no SeBackupPrivilege".into());
    }
    Ok(())
}

/// An exclusive whole-file lock, the range cfw-windows-storage locks for a write.
struct DirectoryLock(File);

impl DirectoryLock {
    fn acquire(path: &Path, deadline: Instant) -> Result<Self> {
        let file = backup_open(path)
            .map_err(|error| format!("open the service diagnostics lock: {error}"))?;
        loop {
            let mut overlapped = OVERLAPPED::default();
            // SAFETY: a synchronous handle; the OVERLAPPED only carries offset 0
            // and outlives the call.
            if unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            } != 0
            {
                return Ok(Self(file));
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_LOCK_VIOLATION as i32)
                || Instant::now() >= deadline
            {
                return Err(format!("lock the service diagnostics directory: {error}"));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn release(self) -> Result<()> {
        let mut overlapped = OVERLAPPED::default();
        // SAFETY: the same live handle and whole-file range that were locked.
        if unsafe {
            UnlockFileEx(
                self.0.as_raw_handle(),
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        } == 0
        {
            return Err(format!(
                "unlock the service diagnostics directory: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

fn backup_open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

fn unix_ms() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes the Unix epoch")?;
    u64::try_from(elapsed.as_millis()).map_err(|_| "system clock exceeds the record range".into())
}

/// The service's record of the connection failure it noted during `hold`, from
/// the connection's close until the lock's release. An older record is waited
/// past; a newer one means the record under check was replaced.
fn connection_record(
    directory: &Path,
    hold: Range<u64>,
    deadline: Instant,
) -> Result<serde_json::Value> {
    let path = directory.join(CONNECTION_RECORD);
    loop {
        if let Some(record) = read_record(&path)? {
            if record.get("stage").and_then(serde_json::Value::as_str) != Some("connection") {
                return Err("service connection record names another stage".into());
            }
            let noted_at = record
                .get("unix_ms")
                .and_then(serde_json::Value::as_u64)
                .ok_or("service connection record has no time")?;
            if hold.contains(&noted_at) {
                return Ok(record);
            }
            if noted_at >= hold.end {
                return Err(
                    "a failure noted after the diagnostics lock was released replaced the service connection record"
                        .into(),
                );
            }
        }
        if Instant::now() >= deadline {
            return Err(
                "the service did not record the failed connection after the diagnostics lock was released"
                    .into(),
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn read_record(path: &Path) -> Result<Option<serde_json::Value>> {
    let file = match backup_open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("open the service connection record: {error}")),
    };
    let mut bytes = Vec::new();
    file.take(MOST_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read the service connection record: {error}"))?;
    if bytes.len() as u64 > MOST_RECORD_BYTES {
        return Err("service connection record exceeds its bound".into());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| format!("service connection record: {error}"))
}
