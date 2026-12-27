#![forbid(unsafe_code)]
#[cfg(any(windows, test))]
mod worker_key_contract;
#[cfg(any(windows, test))]
mod journal_format {
    use sha2::{Digest, Sha256};

    pub fn marker(seq: u64, previous: [u8; 32], bytes: &[u8]) -> Vec<u8> {
        let mut m = b"BCJ1".to_vec();
        m.extend_from_slice(&seq.to_le_bytes());
        m.extend_from_slice(&previous);
        m.extend_from_slice(&Sha256::digest(bytes));
        m
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn full_marker_binds_generation_predecessor_and_payload() {
            let a = marker(1, [0; 32], b"synthetic-enabled");
            assert_eq!(a.len(), 76);
            assert_eq!(a, marker(1, [0; 32], b"synthetic-enabled"));
            assert_ne!(a, marker(2, [0; 32], b"synthetic-enabled"));
            assert_ne!(a, marker(1, [1; 32], b"synthetic-enabled"));
            assert_ne!(a, marker(1, [0; 32], b"synthetic-revoked"));
            assert_ne!(a.as_slice(), &a[..75]);
        }
    }
}

#[cfg(windows)]
mod native {
    use crate::journal_format::marker;
    use cigar_windows_ipc::{
        PrivateStorageDirectory, create_or_validate_owner_only_directory,
        create_owner_only_credential_file, file_owner_sid, open_or_create_owner_only_lock_file,
        open_owner_only_credential_file, replace_owner_only_file_write_through,
        validate_owner_only_directory,
    };
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL,
    };

    fn ensure(ok: bool, message: &'static str) -> io::Result<()> {
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(message))
        }
    }

    fn stage<T>(name: &'static str, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        eprintln!("stage: {name}");
        action().inspect_err(|error| {
            eprintln!("stage failed: {name}, OS code: {:?}", error.raw_os_error());
        })
    }

    pub(crate) fn change_fake_acl(path: &Path, grant: bool) -> io::Result<()> {
        // Test-only system command on a freshly created synthetic fixture.
        let mut command = Command::new("icacls.exe");
        command.arg(path);
        if grant {
            command.args(["/grant", "*S-1-1-0:R"]);
        } else {
            command.args(["/remove:g", "*S-1-1-0"]);
        }
        ensure(
            command.output()?.status.success(),
            "synthetic ACL setup/restore failed",
        )
    }

    struct FixtureJunction(std::path::PathBuf);
    impl Drop for FixtureJunction {
        fn drop(&mut self) {
            // Windows remove_dir on a directory junction removes the entry, never its target.
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn create_fake_junction(path: &Path, target: &Path) -> io::Result<()> {
        // Fixed test command; input passed as data in environment, not as script text.
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:BC_TEST_LINK -Target $env:BC_TEST_TARGET | Out-Null"])
            .env("BC_TEST_LINK", path)
            .env("BC_TEST_TARGET", target)
            .output()?;
        ensure(output.status.success(), "synthetic junction setup failed")
    }

    const MAX_GENERATIONS: u64 = 16;
    const MAX_RECORD_BYTES: usize = 4096;

    fn bounded_read(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
        let reader = open_owner_only_credential_file(path)?;
        let mut bytes = Vec::new();
        reader.take((cap + 1) as u64).read_to_end(&mut bytes)?;
        ensure(bytes.len() <= cap, "synthetic journal record exceeds bound")?;
        Ok(bytes)
    }

    fn immutable_write(path: &Path, data: &[u8]) -> io::Result<()> {
        let mut f = create_owner_only_credential_file(path)?;
        f.write_all(data)?;
        f.sync_all()
    }

    fn record_name(seq: u64, extension: &str) -> String {
        format!("journal-{seq:016}.{extension}")
    }

    // Caller holds the synthetic journal lock; all reads use the validated
    // file handle and same pinned owner-only directory as the credential probe.
    // A partially committed generation, gap, unexpected name or corrupt
    // marker fails closed instead of silently falling back to stale state.
    fn recover(folder: &Path) -> io::Result<(u64, [u8; 32], Option<Vec<u8>>)> {
        let mut generations = BTreeMap::<u64, (bool, bool)>::new();
        for item in fs::read_dir(folder)? {
            let item = item?;
            let name = item.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::other("invalid fixture filename"))?;
            let Some(rest) = name.strip_prefix("journal-") else {
                continue;
            };
            let (seq, extension) = rest
                .split_once('.')
                .ok_or_else(|| io::Error::other("invalid fixture generation name"))?;
            let parsed: u64 = seq
                .parse()
                .map_err(|_| io::Error::other("invalid fixture generation number"))?;
            ensure(
                parsed > 0
                    && parsed <= MAX_GENERATIONS
                    && seq.len() == 16
                    && format!("{parsed:016}") == seq,
                "invalid fixture generation bounds",
            )?;
            let flags = generations.entry(parsed).or_default();
            match extension {
                "data" => {
                    ensure(!flags.0, "duplicate data")?;
                    flags.0 = true;
                }
                "commit" => {
                    ensure(!flags.1, "duplicate commit")?;
                    flags.1 = true;
                }
                _ => return Err(io::Error::other("unexpected fixture generation extension")),
            }
        }
        let mut prior = [0_u8; 32];
        let mut latest = None;
        let mut last_seq = 0;
        for (seq, (data_present, commit_present)) in generations {
            ensure(
                seq == last_seq + 1 && data_present && commit_present,
                "incomplete or noncontiguous generation",
            )?;
            let bytes = bounded_read(&folder.join(record_name(seq, "data")), MAX_RECORD_BYTES)?;
            let expected = marker(seq, prior, &bytes);
            let actual = bounded_read(&folder.join(record_name(seq, "commit")), expected.len())?;
            ensure(actual == expected, "fixture marker integrity mismatch")?;
            prior = Sha256::digest(&actual).into();
            last_seq = seq;
            latest = Some(bytes);
        }
        Ok((last_seq, prior, latest))
    }

    fn append_generation(folder: &Path, bytes: &[u8]) -> io::Result<()> {
        append_with_interruption(folder, bytes, Interruption::None)
    }

    #[derive(Clone, Copy)]
    enum Interruption {
        None,
        AfterData,
        AfterMarker,
    }

    fn append_with_interruption(
        folder: &Path,
        bytes: &[u8],
        interruption: Interruption,
    ) -> io::Result<()> {
        ensure(
            !bytes.is_empty() && bytes.len() <= MAX_RECORD_BYTES,
            "invalid fixture data",
        )?;
        let lock = open_or_create_owner_only_lock_file(&folder.join("journal.lock"))?;
        lock.lock()?;
        let (last, prior, _) = recover(folder)?;
        let seq = last + 1;
        ensure(seq <= MAX_GENERATIONS, "fixture generation limit")?;
        immutable_write(&folder.join(record_name(seq, "data")), bytes)?;
        if matches!(interruption, Interruption::AfterData) {
            // Abrupt child process exit, no Rust unwinding. This is not power-loss proof.
            std::process::exit(71);
        }
        immutable_write(
            &folder.join(record_name(seq, "commit")),
            &marker(seq, prior, bytes),
        )?;
        if matches!(interruption, Interruption::AfterMarker) {
            std::process::exit(72);
        }
        let (observed, _, value) = recover(folder)?;
        ensure(
            observed == seq && value.as_deref() == Some(bytes),
            "fixture readback mismatch",
        )?;
        Ok(())
    }

    fn read_journal(folder: &Path) -> io::Result<Option<Vec<u8>>> {
        let lock = open_or_create_owner_only_lock_file(&folder.join("journal.lock"))?;
        lock.lock_shared()?;
        recover(folder).map(|(_, _, payload)| payload)
    }

    fn immutable_journal_probe(folder: &Path) -> io::Result<()> {
        append_generation(folder, b"synthetic-enabled")?;
        append_generation(folder, b"synthetic-revoked")?;
        ensure(
            read_journal(folder)?.as_deref() == Some(b"synthetic-revoked"),
            "fixture lost latest generation",
        )?;
        ensure(
            immutable_write(&folder.join(record_name(2, "data")), b"unexpected").is_err(),
            "immutable record overwritten",
        )?;
        println!("pass: immutable generations and latest-state readback under pinned directories");

        let incomplete = folder.join(record_name(3, "data"));
        immutable_write(&incomplete, b"synthetic-incomplete")?;
        let rejected = read_journal(folder).is_err();
        ensure(rejected, "incomplete journal silently accepted stale state")?;
        // Complete the same fake interrupted generation with a deliberately
        // corrupt marker. Do not delete/rename any generation while pinned.
        let bad_marker = folder.join(record_name(3, "commit"));
        immutable_write(&bad_marker, b"truncated-marker")?;
        ensure(read_journal(folder).is_err(), "corrupt journal accepted")?;
        println!("pass: incomplete and corrupt generation refuse stale-state fallback");
        Ok(())
    }

    const FIXTURE_TAG: &[u8] = b"burncloud-immutable-process-synthetic-v1";

    struct ProcessFixture {
        // The child handle must close before the ancestor pins.
        _child_pin: File,
        _storage: PrivateStorageDirectory,
        folder: PathBuf,
    }

    fn pinned_process_fixture(parent: &Path, create: bool) -> io::Result<ProcessFixture> {
        // Only an explicit, direct, disposable temp fixture is accepted by child mode.
        let parent = parent.canonicalize()?;
        let temp = std::env::temp_dir().canonicalize()?;
        ensure(
            parent.parent() == Some(temp.as_path())
                && parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("burncloud-acl-process-")),
            "invalid synthetic process root",
        )?;
        let storage = PrivateStorageDirectory::open(&parent.join("probe-root"), create)?;
        storage.verify()?;
        let folder = storage.path().join("credentials");
        if create {
            create_or_validate_owner_only_directory(&folder)?;
        }
        let dir = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&folder)?;
        let meta = dir.metadata()?;
        ensure(
            meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "invalid process fixture directory",
        )?;
        validate_owner_only_directory(&folder)?;
        ensure(
            file_owner_sid(storage.path())? == file_owner_sid(&folder)?,
            "process fixture owner differs",
        )?;
        let tag = folder.join("process-fixture.dat");
        if create {
            immutable_write(&tag, FIXTURE_TAG)?;
        }
        ensure(
            bounded_read(&tag, FIXTURE_TAG.len())? == FIXTURE_TAG,
            "invalid synthetic fixture tag",
        )?;
        Ok(ProcessFixture {
            _child_pin: dir,
            _storage: storage,
            folder,
        })
    }

    fn child_mode(parent: &Path, operation: &str) -> io::Result<()> {
        let fixture = pinned_process_fixture(parent, false)?;
        let folder = &fixture.folder;
        match operation {
            "blocked" => {
                let lock = open_or_create_owner_only_lock_file(&folder.join("journal.lock"))?;
                ensure(
                    matches!(lock.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
                    "independent write lock was not blocked",
                )
            }
            "writer-a" => append_generation(folder, b"synthetic-writer-a"),
            "writer-b" => append_generation(folder, b"synthetic-writer-b"),
            "crash-data" => {
                append_with_interruption(folder, b"synthetic-revoked", Interruption::AfterData)
            }
            "crash-marker" => {
                append_with_interruption(folder, b"synthetic-revoked", Interruption::AfterMarker)
            }
            "read-enabled" => ensure(
                read_journal(folder)?.as_deref() == Some(b"synthetic-enabled"),
                "fresh process could not read under shared lock",
            ),
            "read-revoked" => ensure(
                read_journal(folder)?.as_deref() == Some(b"synthetic-revoked"),
                "fresh process lost committed revocation",
            ),
            "read-incomplete" => ensure(
                read_journal(folder)
                    .is_err_and(|e| e.to_string() == "incomplete or noncontiguous generation"),
                "fresh process did not specifically reject incomplete revocation",
            ),
            _ => Err(io::Error::other("invalid synthetic child operation")),
        }
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn spawn_fixture_child(parent: &Path, operation: &str) -> io::Result<ChildGuard> {
        Ok(ChildGuard(
            Command::new(std::env::current_exe()?)
                .arg("--synthetic-child")
                .arg(parent)
                .arg(operation)
                .spawn()?,
        ))
    }

    fn wait_child(mut child: ChildGuard, code: i32) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = child.0.try_wait()? {
                ensure(
                    status.code() == Some(code),
                    "unexpected synthetic child exit",
                )?;
                return Ok(status);
            }
            ensure(Instant::now() < deadline, "synthetic child timed out")?;
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn run_worker_key_read_child(parent: &Path) -> io::Result<()> {
        let child = ChildGuard(
            Command::new(std::env::current_exe()?)
                .arg("--synthetic-worker-key-child")
                .arg(parent)
                .spawn()?,
        );
        wait_child(child, 0).map(|_| ())
    }

    fn process_fixture() -> io::Result<(tempfile::TempDir, ProcessFixture)> {
        let temp = tempfile::Builder::new()
            .prefix("burncloud-acl-process-")
            .tempdir()?;
        let fixture = pinned_process_fixture(temp.path(), true)?;
        Ok((temp, fixture))
    }

    fn independent_process_probe() -> io::Result<()> {
        let (temp, fixture) = process_fixture()?;
        let folder = &fixture.folder;
        append_generation(folder, b"synthetic-enabled")?;
        let lock = open_or_create_owner_only_lock_file(&folder.join("journal.lock"))?;
        lock.lock()?;
        wait_child(spawn_fixture_child(temp.path(), "blocked")?, 0)?;
        lock.unlock()?;
        lock.lock_shared()?;
        wait_child(spawn_fixture_child(temp.path(), "read-enabled")?, 0)?;
        wait_child(spawn_fixture_child(temp.path(), "blocked")?, 0)?;
        lock.unlock()?;
        drop(lock);
        let a = spawn_fixture_child(temp.path(), "writer-a")?;
        let b = spawn_fixture_child(temp.path(), "writer-b")?;
        wait_child(a, 0)?;
        wait_child(b, 0)?;
        let lock = open_or_create_owner_only_lock_file(&folder.join("journal.lock"))?;
        lock.lock_shared()?;
        let (seq, _, latest) = recover(folder)?;
        let first = bounded_read(&folder.join(record_name(2, "data")), MAX_RECORD_BYTES)?;
        let second = bounded_read(&folder.join(record_name(3, "data")), MAX_RECORD_BYTES)?;
        ensure(
            seq == 3
                && latest.as_ref() == Some(&second)
                && ((first == b"synthetic-writer-a" && second == b"synthetic-writer-b")
                    || (first == b"synthetic-writer-b" && second == b"synthetic-writer-a")),
            "concurrent child generations lost or overwritten",
        )?;
        drop(lock);
        drop(fixture);
        temp.close()?;
        println!("pass: independent-process lock exclusion and serialized immutable writes");

        let (temp, fixture) = process_fixture()?;
        append_generation(&fixture.folder, b"synthetic-enabled")?;
        wait_child(spawn_fixture_child(temp.path(), "crash-data")?, 71)?;
        ensure(
            read_journal(&fixture.folder)
                .is_err_and(|e| e.to_string() == "incomplete or noncontiguous generation"),
            "interrupted revocation was not specifically rejected",
        )?;
        wait_child(spawn_fixture_child(temp.path(), "read-incomplete")?, 0)?;
        ensure(
            append_generation(&fixture.folder, b"synthetic-overwrite")
                .is_err_and(|e| e.to_string() == "incomplete or noncontiguous generation"),
            "writer did not reject incomplete generation",
        )?;
        drop(fixture);
        temp.close()?;
        println!("pass: process exit after data sync denies stale revocation on fresh restart");

        let (temp, fixture) = process_fixture()?;
        append_generation(&fixture.folder, b"synthetic-enabled")?;
        wait_child(spawn_fixture_child(temp.path(), "crash-marker")?, 72)?;
        wait_child(spawn_fixture_child(temp.path(), "read-revoked")?, 0)?;
        ensure(
            read_journal(&fixture.folder)?.as_deref() == Some(b"synthetic-revoked"),
            "committed revocation lost after process exit",
        )?;
        ensure(
            append_generation(&fixture.folder, &vec![1; MAX_RECORD_BYTES + 1])
                .is_err_and(|e| e.to_string() == "invalid fixture data"),
            "oversized record was not rejected",
        )?;
        for _ in 2..MAX_GENERATIONS {
            append_generation(&fixture.folder, b"synthetic-revoked")?;
        }
        ensure(
            append_generation(&fixture.folder, b"synthetic-overflow")
                .is_err_and(|e| e.to_string() == "fixture generation limit"),
            "generation cap failed",
        )?;
        let lock = open_or_create_owner_only_lock_file(&fixture.folder.join("journal.lock"))?;
        lock.lock_shared()?;
        ensure(
            recover(&fixture.folder)?.0 == MAX_GENERATIONS,
            "generation cap damaged last committed state",
        )?;
        drop(lock);
        drop(fixture);
        temp.close()?;
        println!(
            "pass: process exit after commit sync preserves revocation; cap refuses further writes"
        );
        Ok(())
    }

    pub fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if let [flag, parent] = args.as_slice() {
            ensure(
                flag == "--synthetic-worker-key-child",
                "invalid Worker child flag",
            )?;
            return crate::worker_key_contract::child_read(Path::new(parent));
        }
        if let [flag, root, operation] = args.as_slice() {
            ensure(flag == "--synthetic-child", "invalid child flag")?;
            return child_mode(
                Path::new(root),
                operation
                    .to_str()
                    .ok_or_else(|| io::Error::other("invalid operation"))?,
            );
        }
        let legacy_only = match args.as_slice() {
            [] => false,
            [flag] if flag == "--legacy-diagnostic" => true,
            _ => return Err(io::Error::other("invalid synthetic probe arguments")),
        };

        // Synthetic probe, not a shipped Node dependency. No actual key/secret is read.
        let temporary = stage("create synthetic temp root", tempfile::tempdir)?;
        let parent = stage("canonicalize synthetic temp root", || {
            temporary.path().canonicalize()
        })?;
        // Prepare the negative fixtures BEFORE any long-lived pin. No real path
        // is involved. The actual validation below still opens them while pinned.
        let negative_setup = stage("create separate synthetic negative root", || {
            PrivateStorageDirectory::open(&parent.join("negative-root"), true)
        })?;
        let negative_root = negative_setup.path().to_path_buf();
        let negative_folder = negative_root.join("credentials");
        create_or_validate_owner_only_directory(&negative_folder)?;
        let negative_file = negative_folder.join("fake.dat");
        let negative_link = negative_folder.join("fake-hardlink.dat");
        immutable_write(&negative_file, b"preexisting-synthetic-hardlink")?;
        drop(negative_setup);
        stage("prepare preexisting hardlink before pin", || {
            fs::hard_link(&negative_file, &negative_link)
        })?;
        let fake_target = negative_root.join("fake-target");
        fs::create_dir(&fake_target)?;
        fs::create_dir(fake_target.join("nested"))?;
        let alias = negative_root.join("fake-junction");
        stage("prepare preexisting junction before pin", || {
            create_fake_junction(&alias, &fake_target)
        })?;
        let junction_cleanup = FixtureJunction(alias.clone());

        let storage = stage("open and pin storage root", || {
            PrivateStorageDirectory::open(&parent.join("probe-root"), true)
        })?;
        stage("recheck pinned storage root", || storage.verify())?;
        let folder = storage.path().join("credentials");
        stage("create protected credential child", || {
            create_or_validate_owner_only_directory(&folder)
        })?;
        // Keep ancestors and this final non-reparse directory pinned until the
        // credential handles are dropped. No plain path query is used in isolation.
        let dir = stage("pin credential child", || {
            OpenOptions::new()
                .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&folder)
        })?;
        let metadata = stage("read pinned child attributes", || dir.metadata())?;
        ensure(
            metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "invalid credential directory",
        )?;
        stage("validate child protected ACL", || {
            validate_owner_only_directory(&folder)
        })?;
        ensure(
            file_owner_sid(storage.path())? == file_owner_sid(&folder)?,
            "owner differs from verified parent",
        )?;

        println!("pass: protected directory anchored to process owner");
        let original = folder.join("synthetic.dat");
        let next = folder.join("synthetic.next");
        let mut file = stage("new synthetic credential", || {
            create_owner_only_credential_file(&original)
        })?;
        file.write_all(b"synthetic-first")?;
        file.sync_all()?;
        drop(file);
        ensure(
            create_owner_only_credential_file(&original).is_err(),
            "create_new replaced existing bytes",
        )?;
        let mut reader = stage("open synthetic credential", || {
            open_owner_only_credential_file(&original)
        })?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        ensure(bytes == b"synthetic-first", "first bytes mismatch")?;
        ensure(
            OpenOptions::new().write(true).open(&original).is_err(),
            "live read handle permits write",
        )?;
        ensure(
            fs::rename(&original, folder.join("unexpected.dat")).is_err(),
            "live read handle permits rename",
        )?;
        drop(reader);
        println!("pass: create-new and same-handle read with write/rename exclusion");
        stage("immutable journal synthetic alternative", || {
            immutable_journal_probe(&folder)
        })?;
        // Explicit negative controls: broad ACL rejected before any fake bytes read;
        // restore the synthetic file before asserting the rejection.
        stage("grant broad access on fake file", || {
            change_fake_acl(&original, true)
        })?;
        let broad_rejected = open_owner_only_credential_file(&original).is_err();
        stage("restore ACL on fake file", || {
            change_fake_acl(&original, false)
        })?;
        ensure(broad_rejected, "Everyone-readable file accepted")?;
        drop(open_owner_only_credential_file(&original)?);
        println!("pass: broad synthetic ACL rejected and restored");

        let negative_storage = stage("pin preexisting negative root", || {
            PrivateStorageDirectory::open(&negative_root, false)
        })?;
        let negative_dir = stage("pin preexisting negative credential child", || {
            OpenOptions::new()
                .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&negative_folder)
        })?;
        let negative_meta = negative_dir.metadata()?;
        ensure(
            negative_meta.is_dir()
                && negative_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "invalid preexisting credential fixture directory",
        )?;
        validate_owner_only_directory(&negative_folder)?;
        ensure(
            file_owner_sid(negative_storage.path())? == file_owner_sid(&negative_folder)?,
            "preexisting fixture owner differs from verified parent",
        )?;
        ensure(
            matches!(open_owner_only_credential_file(&negative_file), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
                && matches!(open_owner_only_credential_file(&negative_link), Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "preexisting hardlinked credential was not rejected by security validation",
        )?;
        println!("pass: hardlink rejected");
        ensure(
            fs::rename(&folder, storage.path().join("unexpected-folder")).is_err(),
            "pinned directory permits rename",
        )?;
        ensure(
            fs::rename(storage.path(), parent.join("unexpected-root")).is_err(),
            "pinned storage root permits rename",
        )?;
        println!("pass: pinned root and directory reject rename");
        let final_rejected = matches!(PrivateStorageDirectory::open(&alias, false), Err(e) if e.kind() == io::ErrorKind::PermissionDenied);
        let ancestor_rejected = matches!(PrivateStorageDirectory::open(&alias.join("nested"), false), Err(e) if e.kind() == io::ErrorKind::PermissionDenied);
        ensure(
            final_rejected && ancestor_rejected,
            "preexisting junction was not rejected by security validation",
        )?;
        drop(negative_dir);
        drop(negative_storage);
        ensure(
            fake_target.join("nested").is_dir(),
            "negative fixture target changed",
        )?;
        println!("pass: final and ancestor junction rejected");

        // Legacy replacement is a distinct diagnostic path. Its known share conflict
        // is not an acceptance requirement for the selected append-only design.
        if legacy_only {
            let mut file = stage("create synthetic replacement", || {
                create_owner_only_credential_file(&next)
            })?;
            file.write_all(b"synthetic-second")?;
            file.sync_all()?;
            drop(file);
            stage("replacement parent prevalidation", || {
                validate_owner_only_directory(&folder)
            })?;
            drop(stage("replacement source prevalidation", || {
                open_owner_only_credential_file(&next)
            })?);
            drop(stage("replacement destination prevalidation", || {
                open_owner_only_credential_file(&original)
            })?);
            stage("atomic fake replacement", || {
                replace_owner_only_file_write_through(&next, &original)
            })?;
            let mut reader = stage("open synthetic credential", || {
                open_owner_only_credential_file(&original)
            })?;
            bytes.clear();
            reader.read_to_end(&mut bytes)?;
            ensure(bytes == b"synthetic-second", "atomic replacement mismatch")?;
            drop(reader);
            println!("pass: atomic replacement and readback");
        }
        stage("recheck pinned storage root", || storage.verify())?;
        drop(dir);
        drop(storage);
        drop(junction_cleanup);
        temporary.close()?;
        if legacy_only {
            println!("legacy replacement diagnostic unexpectedly passed");
        } else {
            stage(
                "selected independent immutable process contract",
                independent_process_probe,
            )?;
            stage(
                "selected private Worker key contract",
                crate::worker_key_contract::native_probe,
            )?;
            println!(
                "selected immutable synthetic contract passed; product integration and physical host still unverified"
            );
        }
        Ok(())
    }
}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    native::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows-only synthetic contract; no native calls on this host");
}
