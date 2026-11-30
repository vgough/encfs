mod live;

use anyhow::{Context, Result};
use encfs::crypto::file::FileEncoder;
use live::{MountGuard, data_block_size, live_enabled, load_live_config, unique_temp_dir};
use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, UNIX_EPOCH};
use typed_fuse::file_lock::{F_UNLCK, F_WRLCK, LockType, SEEK_SET};

fn require_live() {
    if !live_enabled() {
        // If the test is run without `--ignored`, treat it as a no-op.
        eprintln!("skipping live mount test (set ENCFS_LIVE_TESTS=1 to enable)");
    }
}

fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(17))
        .collect()
}

fn read_all(path: &Path) -> Result<Vec<u8>> {
    let mut f = fs::File::open(path).with_context(|| format!("open {:?}", path))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn libc_truncate(path: &Path, size: u64) -> Result<()> {
    let c = CString::new(path.as_os_str().as_encoded_bytes())?;
    let rc = unsafe { libc::truncate(c.as_ptr(), size as libc::off_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()).context("libc::truncate failed")
    }
}

fn expected_physical_size(logical: u64, cfg: &live::LiveConfig) -> u64 {
    FileEncoder::<fs::File>::calculate_physical_size(
        logical,
        8,
        cfg.block_size,
        cfg.block_mac_bytes,
    )
}

fn ciphertext_single_file_size(backing_root: &Path) -> Result<u64> {
    let p = live::backing_single_ciphertext_file(backing_root)?;
    Ok(fs::metadata(p)?.len())
}

fn fixed_width_long_names(prefix: &str, count: usize) -> Vec<String> {
    // Long enough that a few hundred entries span multiple kernel directory buffers, while
    // remaining below NAME_MAX after EncFS filename encryption and base64 encoding.
    let suffix = "x".repeat(140);
    (0..count)
        .map(|index| format!("{prefix}-{index:04}-{suffix}"))
        .collect()
}

fn read_directory_names(path: &Path) -> Result<Vec<String>> {
    fs::read_dir(path)
        .with_context(|| format!("open directory {:?}", path))?
        .map(|entry| {
            let entry = entry.with_context(|| format!("read directory entry from {:?}", path))?;
            entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow::anyhow!("non-UTF-8 directory entry: {:?}", name))
        })
        .collect()
}

fn create_offline_cargo_graph(root: &Path) -> Result<PathBuf> {
    let leaf = root.join("leaf");
    let middle = root.join("middle");
    let application = root.join("application");
    fs::create_dir_all(leaf.join("src"))?;
    fs::create_dir_all(middle.join("src"))?;
    fs::create_dir_all(application.join("src"))?;

    fs::write(
        leaf.join("Cargo.toml"),
        r#"[package]
name = "encfs-live-leaf"
version = "0.1.0"
edition = "2024"
"#,
    )?;
    fs::write(leaf.join("src/lib.rs"), "pub fn value() -> u32 { 40 }\n")?;

    fs::write(
        middle.join("Cargo.toml"),
        r#"[package]
name = "encfs-live-middle"
version = "0.1.0"
edition = "2024"

[dependencies]
encfs-live-leaf = { path = "../leaf" }
"#,
    )?;
    fs::write(
        middle.join("src/lib.rs"),
        "pub fn value() -> u32 { encfs_live_leaf::value() + 1 }\n",
    )?;

    fs::write(
        application.join("Cargo.toml"),
        r#"[package]
name = "encfs-live-application"
version = "0.1.0"
edition = "2024"

[dependencies]
encfs-live-middle = { path = "../middle" }
"#,
    )?;
    fs::write(
        application.join("src/main.rs"),
        "fn main() { println!(\"{}\", encfs_live_middle::value() + 1); }\n",
    )?;

    Ok(application.join("Cargo.toml"))
}

#[test]
#[ignore]
fn live_smoke_mount_unmount_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;

    // Root listing should be empty (no user files) and must not expose `.encfs6.xml`.
    let entries: Vec<_> = fs::read_dir(&mount.mount_point)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::result::Result<_, _>>()?;
    for n in &entries {
        assert_ne!(n.to_string_lossy(), ".encfs6.xml");
    }

    Ok(())
}

fn run_basic_io(cfg_kind: live::LiveConfigKind) -> Result<()> {
    let cfg = load_live_config(cfg_kind)?;
    let mount = MountGuard::mount(cfg.clone(), false)?;

    let p = mount.mount_point.join("basic.txt");
    let payload = b"hello live encfs\n";
    fs::write(&p, payload)?;
    let got = fs::read(&p)?;
    assert_eq!(got, payload);

    // Offset write (forces RMW logic through kernel).
    let dbs = data_block_size(&cfg);
    let mut f = fs::OpenOptions::new().read(true).write(true).open(&p)?;
    f.seek(SeekFrom::Start(dbs + 5))?;
    f.write_all(b"Z")?;
    drop(f);

    let got2 = read_range(&p, dbs + 5, 1)?;
    assert_eq!(got2, b"Z");

    // Backing store should not contain plaintext filename (sanity check).
    let names = live::list_non_dot_entries_recursive(&mount.backing_root)?;
    for n in names {
        let s = n.file_name().unwrap_or_default().to_string_lossy();
        assert!(!s.contains("basic.txt"));
    }

    Ok(())
}

#[test]
#[ignore]
fn live_basic_io_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_basic_io(live::LiveConfigKind::Standard)
}

#[test]
#[ignore]
fn live_basic_io_paranoia() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_basic_io(live::LiveConfigKind::Paranoia)
}

fn run_truncate_matrix(cfg_kind: live::LiveConfigKind) -> Result<()> {
    let cfg = load_live_config(cfg_kind)?;
    let mount = MountGuard::mount(cfg.clone(), false).context("mount failed")?;

    let dbs = data_block_size(&cfg);
    let p = mount.mount_point.join("t.bin");

    eprintln!("truncate_matrix: initial write");
    // Create initial content spanning >2 blocks.
    let initial_len = (2 * dbs + 100) as usize;
    let initial = pattern_bytes(initial_len);
    fs::write(&p, &initial).with_context(|| format!("write initial {:?}", p))?;
    assert_eq!(
        fs::metadata(&p)
            .with_context(|| format!("metadata after initial write {:?}", p))?
            .len(),
        initial_len as u64
    );

    // Same-size truncate (path-based)
    eprintln!("truncate_matrix: same-size truncate");
    libc_truncate(&p, initial_len as u64).context("same-size libc::truncate failed")?;
    assert_eq!(
        read_all(&p).context("read_all after same-size truncate")?,
        initial
    );
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root).context("ciphertext size read failed")?,
        expected_physical_size(initial_len as u64, &cfg)
    );

    // Shrink inside a block: 2*dbs + 20
    eprintln!("truncate_matrix: shrink inside block");
    let s1 = 2 * dbs + 20;
    {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .with_context(|| format!("open for ftruncate {:?}", p))?;
        f.set_len(s1)
            .with_context(|| format!("ftruncate {:?} to {}", p, s1))?;
    }
    let got = read_all(&p).context("read_all after shrink inside block")?;
    assert_eq!(got.len(), s1 as usize);
    assert_eq!(&got[..], &initial[..s1 as usize]);
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root).context("ciphertext size after shrink")?,
        expected_physical_size(s1, &cfg)
    );
    // Read past EOF should yield nothing.
    assert!(
        read_range(&p, s1, 10)
            .with_context(|| format!("read_range past EOF {:?}", p))?
            .is_empty()
    );

    // Shrink at exact block boundary: 2*dbs
    eprintln!("truncate_matrix: shrink at boundary");
    let s2 = 2 * dbs;
    libc_truncate(&p, s2).context("libc::truncate to block boundary failed")?;
    let got2 = read_all(&p).context("read_all after boundary shrink")?;
    assert_eq!(got2.len(), s2 as usize);
    assert_eq!(&got2[..], &initial[..s2 as usize]);
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root)
            .context("ciphertext size after boundary")?,
        expected_physical_size(s2, &cfg)
    );

    // Full-block to partial-block transition: 2*dbs - 1
    eprintln!("truncate_matrix: full->partial shrink");
    let s3 = 2 * dbs - 1;
    {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .with_context(|| format!("open for ftruncate {:?}", p))?;
        f.set_len(s3)
            .with_context(|| format!("ftruncate {:?} to {}", p, s3))?;
    }
    let got3 = read_all(&p).context("read_all after full->partial shrink")?;
    assert_eq!(got3.len(), s3 as usize);
    assert_eq!(&got3[..], &initial[..s3 as usize]);
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root).context("ciphertext size after s3")?,
        expected_physical_size(s3, &cfg)
    );

    // Shrink to zero.
    eprintln!("truncate_matrix: shrink to zero");
    libc_truncate(&p, 0).context("libc::truncate to zero failed")?;
    assert_eq!(
        fs::metadata(&p)
            .with_context(|| format!("metadata after truncate-to-zero {:?}", p))?
            .len(),
        0
    );
    assert!(
        read_all(&p)
            .context("read_all after truncate-to-zero")?
            .is_empty()
    );
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root).context("ciphertext size after zero")?,
        expected_physical_size(0, &cfg)
    );

    // Extend within same block: 100 -> 500
    eprintln!("truncate_matrix: extend within block");
    let old = 100u64;
    let new = 500u64;
    fs::write(&p, pattern_bytes(old as usize))
        .with_context(|| format!("rewrite {:?} to {} bytes for extend-within-block", p, old))?;
    libc_truncate(&p, new)
        .with_context(|| format!("truncate {:?} to {} (extend-within-block)", p, new))?;
    assert_eq!(
        fs::metadata(&p)
            .with_context(|| format!("metadata after extend-within-block {:?}", p))?
            .len(),
        new
    );
    let prefix = read_range(&p, 0, old as usize)
        .with_context(|| format!("read prefix after extend-within-block {:?}", p))?;
    assert_eq!(prefix, pattern_bytes(old as usize));
    let grown = read_range(&p, old, (new - old) as usize)
        .with_context(|| format!("read grown range after extend-within-block {:?}", p))?;
    assert!(grown.iter().all(|b| *b == 0));
    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root)?,
        expected_physical_size(new, &cfg)
    );

    // Extend across boundary: (dbs-10) -> (dbs+10)
    eprintln!("truncate_matrix: extend across boundary");
    let old2 = dbs - 10;
    let new2 = dbs + 10;
    fs::write(&p, pattern_bytes(old2 as usize))?;
    {
        let f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .with_context(|| format!("open for ftruncate (extend across boundary) {:?}", p))?;
        f.set_len(new2)
            .with_context(|| format!("ftruncate {:?} to {}", p, new2))?;
    }
    let grown2 = read_range(&p, old2, (new2 - old2) as usize)?;
    assert!(grown2.iter().all(|b| *b == 0));

    // Extend from exact boundary: dbs -> dbs+20
    eprintln!("truncate_matrix: extend from boundary");
    let old3 = dbs;
    let new3 = dbs + 20;
    fs::write(&p, pattern_bytes(old3 as usize))?;
    libc_truncate(&p, new3)?;
    let grown3 = read_range(&p, old3, (new3 - old3) as usize)?;
    assert!(grown3.iter().all(|b| *b == 0));

    // Mixed sequence: write, shrink mid-block, then extend beyond old size.
    eprintln!("truncate_matrix: mixed shrink/extend");
    let base = (dbs + 50) as u64;
    fs::write(&p, pattern_bytes(base as usize))?;
    let shrink = dbs + 5;
    libc_truncate(&p, shrink)?;
    let extend = dbs + 200;
    libc_truncate(&p, extend)?;
    let gotm = read_all(&p)?;
    assert_eq!(gotm.len(), extend as usize);
    assert_eq!(
        &gotm[..shrink as usize],
        &pattern_bytes(base as usize)[..shrink as usize]
    );
    assert!(gotm[shrink as usize..].iter().all(|b| *b == 0));

    Ok(())
}

#[test]
#[ignore]
fn live_truncate_matrix_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    match run_truncate_matrix(live::LiveConfigKind::Standard) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("{:#?}", e);
            Err(e)
        }
    }
}

#[test]
#[ignore]
fn live_truncate_matrix_paranoia() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    match run_truncate_matrix(live::LiveConfigKind::Paranoia) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("{:#?}", e);
            Err(e)
        }
    }
}

fn run_truncate_extend_write_after_hole(cfg_kind: live::LiveConfigKind) -> Result<()> {
    let cfg = load_live_config(cfg_kind)?;
    let dbs = data_block_size(&cfg);
    let mount = MountGuard::mount(cfg.clone(), false).context("mount failed")?;
    let root = &mount.mount_point;
    let p = root.join("hole_file.txt");

    let payload1_len = 100usize;
    let payload1 = pattern_bytes(payload1_len);
    fs::write(&p, &payload1).context("initial write")?;

    let extended_size = dbs * 4;
    libc_truncate(&p, extended_size).context("truncate extend")?;
    assert_eq!(
        fs::metadata(&p).context("metadata after extend")?.len(),
        extended_size
    );

    // Write a second payload into the region after the hole.
    let write2_offset = dbs * 3;
    let payload2 = pattern_bytes(200);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .context("open for write2")?;
        f.seek(SeekFrom::Start(write2_offset))
            .context("seek for write2")?;
        f.write_all(&payload2).context("write2")?;
    }

    let total_size = std::cmp::max(extended_size, write2_offset + payload2.len() as u64);
    assert_eq!(
        fs::metadata(&p).context("metadata after write2")?.len(),
        total_size
    );

    let all = read_all(&p).context("final read_all")?;
    assert_eq!(all.len(), total_size as usize, "overall length mismatch");

    assert_eq!(
        &all[..payload1_len],
        &payload1[..],
        "first payload mismatch"
    );

    let hole_start = payload1_len;
    let hole_end = write2_offset as usize;
    assert!(
        all[hole_start..hole_end].iter().all(|&b| b == 0),
        "hole region should be all zeros"
    );

    let p2_start = write2_offset as usize;
    let p2_end = p2_start + payload2.len();
    assert_eq!(
        &all[p2_start..p2_end],
        &payload2[..],
        "second payload mismatch"
    );

    if p2_end < total_size as usize {
        assert!(
            all[p2_end..].iter().all(|&b| b == 0),
            "trailing region after second payload should be zeros"
        );
    }

    assert_eq!(
        ciphertext_single_file_size(&mount.backing_root)?,
        expected_physical_size(total_size, &cfg),
        "physical ciphertext size mismatch"
    );

    Ok(())
}

#[test]
#[ignore]
fn live_truncate_extend_write_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    match run_truncate_extend_write_after_hole(live::LiveConfigKind::Standard) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("{:#?}", e);
            Err(e)
        }
    }
}

#[test]
#[ignore]
fn live_truncate_extend_write_paranoia() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    match run_truncate_extend_write_after_hole(live::LiveConfigKind::Paranoia) {
        Ok(()) => Ok(()),
        Err(e) => {
            eprintln!("{:#?}", e);
            Err(e)
        }
    }
}

fn run_rename_tests(cfg_kind: live::LiveConfigKind) -> Result<()> {
    let cfg = load_live_config(cfg_kind)?;
    // Use a persistent backing root so we can remount and verify readability (especially paranoia rename).
    let backing = live::init_backing_root(&cfg)?;
    {
        let mount = MountGuard::mount_existing_backing_root(cfg.clone(), false, backing.clone())
            .context("mount (phase1) failed")?;
        let root = &mount.mount_point;

        fs::create_dir(root.join("dirA")).context("mkdir dirA failed")?;
        fs::create_dir(root.join("dirB")).context("mkdir dirB failed")?;
        let a = root.join("dirA/file.txt");
        fs::write(&a, b"rename payload").context("write dirA/file.txt failed")?;

        // Rename within directory.
        let a2 = root.join("dirA/file2.txt");
        fs::rename(&a, &a2).context("rename dirA/file.txt -> dirA/file2.txt failed")?;
        assert!(!a.exists(), "old name still exists after rename");
        assert_eq!(
            fs::read(&a2).context("read dirA/file2.txt failed")?,
            b"rename payload"
        );

        // Rename across directories.
        let b = root.join("dirB/file2.txt");
        fs::rename(&a2, &b).context("rename dirA/file2.txt -> dirB/file2.txt failed")?;
        assert!(!a2.exists(), "old name still exists after cross-dir rename");
        assert_eq!(
            fs::read(&b).context("read dirB/file2.txt failed")?,
            b"rename payload"
        );

        // Rename to a name that is too long: encrypted form exceeds NAME_MAX (255).
        // Stream encoding uses 2 + len bytes then base64; block adds padding. 256 chars is enough.
        let short = root.join("dirA/short.txt");
        fs::write(&short, b"unchanged").context("write short.txt failed")?;
        let too_long_name: String = "x".repeat(256);
        let long_dest = root.join("dirA").join(&too_long_name);
        let rename_result = fs::rename(&short, &long_dest);
        assert!(
            rename_result.is_err(),
            "rename to too-long name should fail, got Ok(())"
        );
        assert!(
            short.exists(),
            "original file must still exist after failed rename"
        );
        assert!(
            !long_dest.exists(),
            "destination with too-long name must not exist"
        );
        assert_eq!(
            fs::read(&short).context("read short.txt after failed rename")?,
            b"unchanged",
            "file content must be unchanged after failed rename"
        );

        // Directory rename with children.
        fs::create_dir(root.join("dirOld")).context("mkdir dirOld failed")?;
        fs::create_dir_all(root.join("dirOld/sub")).context("mkdir dirOld/sub failed")?;
        let nested = root.join("dirOld/sub/n.txt");
        fs::write(&nested, b"nested").context("write dirOld/sub/n.txt failed")?;
        fs::rename(root.join("dirOld"), root.join("dirNew"))
            .context("rename dirOld -> dirNew failed")?;

        // In this implementation, directory rename may be implemented as copy+delete to accommodate
        // IV-chaining behavior. Some kernels/FUSE layers can temporarily expose stale lookup state
        // immediately after rename; the stronger end-to-end check is performed after remount below.
        assert!(root.join("dirNew").exists(), "dirNew missing after rename");
        assert!(
            !root.join("dirOld").exists(),
            "dirOld still exists after rename"
        );

        // Ensure data is flushed to backing store before unmount/remount.
        thread::sleep(Duration::from_millis(100));
    }

    // Remount and verify data is still readable.
    {
        let mount = MountGuard::mount_existing_backing_root(cfg.clone(), false, backing.clone())
            .context("mount (phase2) failed")?;
        let root = &mount.mount_point;
        assert_eq!(
            fs::read(root.join("dirB/file2.txt"))
                .context("read after remount dirB/file2.txt failed")?,
            b"rename payload"
        );
        assert_eq!(
            fs::read(root.join("dirNew/sub/n.txt"))
                .context("read after remount dirNew/sub/n.txt failed")?,
            b"nested"
        );
    }

    // Cleanup backing root (best-effort)
    let _ = fs::remove_dir_all(&backing);
    Ok(())
}

#[test]
#[ignore]
fn live_rename_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_rename_tests(live::LiveConfigKind::Standard)
}

#[test]
#[ignore]
fn live_rename_paranoia() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_rename_tests(live::LiveConfigKind::Paranoia)
}

fn run_symlink_tests_standard() -> Result<()> {
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let root = &mount.mount_point;

    // Create target file and symlink to it.
    fs::write(root.join("target.txt"), b"t")?;
    std::os::unix::fs::symlink("target.txt", root.join("lnk"))?;
    let target = fs::read_link(root.join("lnk"))?;
    assert_eq!(target, PathBuf::from("target.txt"));

    // Rename the symlink; readlink should still return the original target.
    fs::rename(root.join("lnk"), root.join("lnk2"))?;
    let target2 = fs::read_link(root.join("lnk2"))?;
    assert_eq!(target2, PathBuf::from("target.txt"));

    Ok(())
}

#[test]
#[ignore]
fn live_symlink_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_symlink_tests_standard()
}

/// Legacy (V6) paranoia volumes store symlink targets in the C++ EncFS path
/// form, which doesn't depend on the link's location, so a rename just moves
/// the link (as C++ does) and the target still reads back.
#[test]
#[ignore]
fn live_symlink_rename_paranoia_legacy_keeps_target() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Paranoia)?;
    let mount = MountGuard::mount(cfg, false)?;
    let root = &mount.mount_point;

    fs::write(root.join("target.txt"), b"t")?;
    std::os::unix::fs::symlink("target.txt", root.join("lnk"))?;
    fs::rename(root.join("lnk"), root.join("lnk2"))?;
    assert_eq!(fs::read_link(root.join("lnk2"))?, Path::new("target.txt"));
    assert_eq!(fs::read(root.join("lnk2"))?, b"t");
    Ok(())
}

/// V7 targets are encrypted under the link's path IV, so moving a link (or a
/// directory holding one) re-encrypts the target. This used to be refused
/// with ENOSYS when external IV chaining was on, as it is by default.
#[test]
#[ignore]
fn live_symlink_rename_v7_paranoia_rewrites_target() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    // standard_v7() enables external IV chaining.
    let (backing_root, cfg) = live::init_wide_v7_backing_root()?;
    let mount = MountGuard::mount_existing_backing_root(cfg, false, backing_root)?;
    let root = &mount.mount_point;

    fs::write(root.join("target.txt"), b"t")?;
    std::os::unix::fs::symlink("target.txt", root.join("lnk"))?;
    fs::rename(root.join("lnk"), root.join("lnk2"))?;
    assert_eq!(fs::read_link(root.join("lnk2"))?, Path::new("target.txt"));
    assert_eq!(fs::read(root.join("lnk2"))?, b"t");

    fs::create_dir(root.join("d"))?;
    std::os::unix::fs::symlink("../target.txt", root.join("d").join("inner"))?;
    fs::rename(root.join("d"), root.join("d2"))?;
    let inner = root.join("d2").join("inner");
    assert_eq!(fs::read_link(&inner)?, Path::new("../target.txt"));
    assert_eq!(fs::read(&inner)?, b"t");
    Ok(())
}

#[test]
#[ignore]
fn live_unlink_while_open() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let p = mount.mount_point.join("u.txt");
    fs::write(&p, b"unlink-open")?;

    let mut f = fs::OpenOptions::new().read(true).write(true).open(&p)?;
    fs::remove_file(&p)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    assert_eq!(buf, b"unlink-open");
    drop(f);

    // After close, the ciphertext entry should be gone (since only one file existed).
    let files = live::list_non_dot_entries_recursive(&mount.backing_root)?;
    assert!(
        files.is_empty(),
        "expected ciphertext file removed after close"
    );
    Ok(())
}

/// `fchmod`, `futimens` and most `fstat` calls reach FUSE without a file
/// handle, so on a file that has lost its last name they work only through
/// the open handle typed-fuse lends in its place.
#[test]
#[ignore]
fn live_attribute_changes_on_unlinked_open_file() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let p = mount.mount_point.join("unlinked-attrs.txt");
    fs::write(&p, b"unlinked attributes")?;

    let f = fs::OpenOptions::new().read(true).write(true).open(&p)?;
    fs::remove_file(&p)?;

    // Truncate first: ftruncate also sets mtime to now.
    f.set_len(8).context("ftruncate unlinked file")?;
    f.set_permissions(fs::Permissions::from_mode(0o640))
        .context("fchmod unlinked file")?;
    let mtime = UNIX_EPOCH + Duration::from_secs(1_000_000);
    f.set_modified(mtime).context("futimens unlinked file")?;

    let meta = f.metadata().context("fstat unlinked file")?;
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    assert_eq!(meta.modified()?, mtime);
    assert_eq!(meta.len(), 8);
    Ok(())
}

#[test]
#[ignore]
fn live_non_utf8_names_and_symlink_targets() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;

    let file_name = OsString::from_vec(b"file-\xff".to_vec());
    let link_name = OsString::from_vec(b"link-\xfe".to_vec());
    let file_path = mount.mount_point.join(&file_name);
    let link_path = mount.mount_point.join(&link_name);
    fs::write(&file_path, b"byte-safe")?;
    std::os::unix::fs::symlink(&file_name, &link_path)?;

    assert_eq!(fs::read(&file_path)?, b"byte-safe");
    assert_eq!(fs::read_link(&link_path)?, PathBuf::from(&file_name));
    let names = fs::read_dir(&mount.mount_point)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<BTreeSet<_>>>()?;
    assert!(names.contains(&file_name));
    assert!(names.contains(&link_name));
    Ok(())
}

fn set_test_lock(file: &fs::File, kind: LockType) -> std::io::Result<()> {
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = kind;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) };
    if rc == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[test]
#[ignore]
fn live_posix_lock_child() -> Result<()> {
    let Some(path) = std::env::var_os("ENCFS_LOCK_CHILD_PATH") else {
        return Ok(());
    };
    let expect_blocked = std::env::var_os("ENCFS_LOCK_EXPECT_BLOCKED").is_some();
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    match (set_test_lock(&file, F_WRLCK), expect_blocked) {
        (Err(error), true)
            if error.raw_os_error() == Some(libc::EACCES)
                || error.raw_os_error() == Some(libc::EAGAIN) =>
        {
            Ok(())
        }
        (Ok(()), false) => Ok(()),
        (result, expected) => {
            anyhow::bail!("unexpected child lock result {result:?}; expected blocked={expected}")
        }
    }
}

#[test]
#[ignore]
fn live_cross_process_posix_locks() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let path = mount.mount_point.join("locked.txt");
    fs::write(&path, b"locked")?;
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    set_test_lock(&file, F_WRLCK)?;

    let child = |expect_blocked: bool| -> Result<()> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("--exact")
            .arg("live_posix_lock_child")
            .arg("--ignored")
            .arg("--test-threads=1")
            .env("ENCFS_LOCK_CHILD_PATH", &path);
        if expect_blocked {
            command.env("ENCFS_LOCK_EXPECT_BLOCKED", "1");
        }
        let output = command.output()?;
        anyhow::ensure!(
            output.status.success(),
            "lock-check child failed (expect_blocked={expect_blocked}): {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };

    child(true)?;
    set_test_lock(&file, F_UNLCK)?;
    child(false)?;
    Ok(())
}

#[test]
#[ignore]
fn live_flock_child() -> Result<()> {
    let Some(path) = std::env::var_os("ENCFS_FLOCK_CHILD_PATH") else {
        return Ok(());
    };
    let expect_blocked = std::env::var_os("ENCFS_FLOCK_EXPECT_BLOCKED").is_some();
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    let result = if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    };
    match (result, expect_blocked) {
        (Err(error), true)
            if error.raw_os_error() == Some(libc::EAGAIN)
                || error.raw_os_error() == Some(libc::EWOULDBLOCK) =>
        {
            Ok(())
        }
        (Ok(()), false) => Ok(()),
        (result, expected) => {
            anyhow::bail!("unexpected child flock result {result:?}; expected blocked={expected}")
        }
    }
}

#[test]
#[ignore]
fn live_cross_process_flock() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let path = mount.mount_point.join("flocked.txt");
    fs::write(&path, b"locked")?;
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == -1 {
        return Err(std::io::Error::last_os_error()).context("parent flock failed");
    }

    let child = |expect_blocked: bool| -> Result<()> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("--exact")
            .arg("live_flock_child")
            .arg("--ignored")
            .arg("--test-threads=1")
            .env("ENCFS_FLOCK_CHILD_PATH", &path);
        if expect_blocked {
            command.env("ENCFS_FLOCK_EXPECT_BLOCKED", "1");
        }
        let output = command.output()?;
        anyhow::ensure!(
            output.status.success(),
            "flock-check child failed (expect_blocked={expect_blocked}): {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };

    child(true)?;
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if result == -1 {
        return Err(std::io::Error::last_os_error()).context("parent flock unlock failed");
    }
    child(false)?;
    Ok(())
}

#[test]
#[ignore]
fn live_chmod_utimens_statfs() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let p = mount.mount_point.join("m.txt");
    fs::write(&p, b"meta")?;

    // chmod
    let mut perms = fs::metadata(&p)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&p, perms)?;
    let mode = fs::metadata(&p)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // utimens (set atime/mtime explicitly).
    let at = 1_700_000_000i64;
    let mt = 1_700_000_123i64;
    let ts = [
        libc::timespec {
            tv_sec: at,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mt,
            tv_nsec: 0,
        },
    ];
    let c_path = CString::new(p.as_os_str().as_encoded_bytes())?;
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), ts.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat failed: {:?}",
        std::io::Error::last_os_error()
    );

    let mtime = fs::metadata(&p)?.modified()?;
    let mtime_secs = mtime
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;
    assert_eq!(mtime_secs, mt);

    // statfs via statvfs
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let c_mp = CString::new(mount.mount_point.as_os_str().as_encoded_bytes())?;
    let rc = unsafe { libc::statvfs(c_mp.as_ptr(), &mut vfs as *mut _) };
    assert_eq!(
        rc,
        0,
        "statvfs failed: {:?}",
        std::io::Error::last_os_error()
    );
    assert!(vfs.f_blocks > 0);

    Ok(())
}

/// Verifies that encfs handles special time values UTIME_NOW and UTIME_OMIT in utimensat.
#[test]
#[ignore]
fn live_utimens_utime_now_and_omit() -> Result<()> {
    use std::time::UNIX_EPOCH;

    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let p = mount.mount_point.join("utimens_special.txt");
    fs::write(&p, b"utimens test")?;

    // Set atime/mtime to known values.
    let at = 1_700_000_000i64;
    let mt = 1_700_000_123i64;
    let ts_initial = [
        libc::timespec {
            tv_sec: at,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mt,
            tv_nsec: 0,
        },
    ];
    let c_path = CString::new(p.as_os_str().as_encoded_bytes())?;
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), ts_initial.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat (initial) failed: {:?}",
        std::io::Error::last_os_error()
    );

    let before = std::time::SystemTime::now();
    // UTIME_OMIT for atime (leave unchanged), UTIME_NOW for mtime (set to current time).
    let ts_special = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    ];
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), ts_special.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat UTIME_OMIT/UTIME_NOW failed: {:?}",
        std::io::Error::last_os_error()
    );
    let after = std::time::SystemTime::now();

    let meta = fs::metadata(&p)?;
    let atime_secs = meta
        .accessed()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;
    let mtime_secs = meta
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;

    // atime should be unchanged (we used UTIME_OMIT).
    assert_eq!(atime_secs, at, "atime should be unchanged (UTIME_OMIT)");
    // mtime should be "now" (UTIME_NOW), i.e. between before and after.
    let before_secs = before.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let after_secs = after.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!(
        mtime_secs >= before_secs - 1 && mtime_secs <= after_secs + 1,
        "mtime should be current (UTIME_NOW): got {} expected in [{}, {}]",
        mtime_secs,
        before_secs,
        after_secs
    );

    Ok(())
}

#[test]
#[ignore]
fn live_read_only_mount_is_ero_fs() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, true)?;
    let p = mount.mount_point.join("ro.txt");
    let err = fs::write(&p, b"nope").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EROFS));
    Ok(())
}

/// The mount table names the encrypted root as the mount source, as
/// `encfs@<root>`, even with a comma in its path (which libfuse would otherwise split the mount options
/// on; FreeBSD shows it as `_`), and on Linux reports the type as
/// `fuse.encfs` (issue #712).
#[test]
#[ignore]
fn live_mount_source_is_encrypted_root() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let parent = unique_temp_dir("encfs_live_source")?;
    let backing_root = parent.join("cipher,dir");
    fs::create_dir(&backing_root)?;
    fs::copy(
        live::fixtures_dir().join(cfg.kind.fixture_filename()),
        backing_root.join(".encfs6.xml"),
    )?;

    let mount = MountGuard::mount_existing_backing_root(cfg, false, backing_root.clone())?;
    let (source, fstype) = live::mount_source_and_type(&mount.mount_point)?
        .context("mount missing from the mount table")?;
    let expected = encfs::mount_source_name(&format!(
        "encfs@{}",
        backing_root.canonicalize()?.to_string_lossy()
    ));
    assert_eq!(source, expected);
    #[cfg(target_os = "linux")]
    assert_eq!(fstype, "fuse.encfs");
    #[cfg(not(target_os = "linux"))]
    let _ = fstype;

    drop(mount);
    fs::remove_dir_all(&parent)?;
    Ok(())
}

/// The mount answers control requests on its root through the kernel: the
/// request name reaches the filesystem intact (FreeBSD adds the `user.`
/// namespace itself), and `encfsctl rpc` prints the reply. A read-only mount
/// answers too.
#[test]
#[ignore]
fn live_rpc_info() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, true)?;
    let mount_point = mount.mount_point.canonicalize()?;
    let rpc = |command, params: &[(&str, &str)]| -> Result<serde_json::Value> {
        let reply = encfs::rpc::call(&mount_point, command, params.iter().copied())?;
        Ok(serde_json::from_slice(&reply)?)
    };

    let reply = rpc("info", &[])?;
    assert_eq!(reply["ok"], true, "{reply}");
    let result = &reply["result"];
    assert_eq!(result["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        result["root"],
        mount
            .backing_root
            .canonicalize()?
            .to_string_lossy()
            .as_ref()
    );
    assert_eq!(
        result["mount_point"],
        mount_point.to_string_lossy().as_ref()
    );
    assert_eq!(result["read_only"], true);
    assert!(
        result["commands"]
            .as_array()
            .is_some_and(|c| c.contains(&"lock".into()))
    );

    // Mounted without an idle lock, so there is nothing to lock.
    assert_eq!(rpc("lock", &[])?["error"]["code"], "unavailable");
    let reply = rpc("nonesuch", &[("path", "/a b")])?;
    assert_eq!(reply["error"]["code"], "unknown_command");

    let output = Command::new(env!("CARGO_BIN_EXE_encfsctl"))
        .args(["rpc".as_ref(), mount_point.as_os_str()])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let printed: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(printed["result"]["read_only"], true);
    Ok(())
}

/// Each listing of the root shows its current contents. FreeBSD reads every
/// listing of the root through the handle from its first opendir.
#[test]
#[ignore]
fn live_root_listing_reflects_changes() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let root = &mount.mount_point;
    fs::write(root.join("first"), b"1")?;
    assert_eq!(sorted_names(root)?, vec!["first"]);
    fs::write(root.join("second"), b"2")?;
    assert_eq!(sorted_names(root)?, vec!["first", "second"]);
    fs::remove_file(root.join("first"))?;
    assert_eq!(sorted_names(root)?, vec!["second"]);
    Ok(())
}

/// Inode numbers of every ciphertext entry in the backing store. A directory
/// rename that copied anything would introduce new ones.
fn backing_inodes(backing_root: &Path) -> Result<std::collections::BTreeSet<u64>> {
    use std::os::unix::fs::MetadataExt;
    live::list_non_dot_entries_recursive(backing_root)?
        .into_iter()
        .map(|p| Ok(fs::symlink_metadata(&p)?.ino()))
        .collect()
}

fn sorted_names(path: &Path) -> Result<Vec<String>> {
    let mut names = read_directory_names(path)?;
    names.sort();
    Ok(names)
}

fn run_directory_iv_rename(external_iv_chaining: bool) -> Result<()> {
    let (backing, cfg) = live::init_directory_iv_v7_backing_root(external_iv_chaining)?;
    {
        let mount = MountGuard::mount_existing_backing_root(cfg.clone(), false, backing.clone())
            .context("mount (phase1) failed")?;
        assert!(
            backing.join(encfs::diriv::SIDECAR_NAME).is_file(),
            "mounting an empty volume must create the root sidecar"
        );
        let root = &mount.mount_point;

        fs::create_dir_all(root.join("a/b/c"))?;
        fs::create_dir(root.join("z"))?;
        fs::write(root.join("a/b/c/file.txt"), b"deep payload")?;
        std::os::unix::fs::symlink("c/file.txt", root.join("a/b/link"))?;
        assert_eq!(sorted_names(root)?, vec!["a", "z"]);

        let before = backing_inodes(&backing)?;
        fs::rename(root.join("a"), root.join("z/moved"))?;
        assert_eq!(
            backing_inodes(&backing)?,
            before,
            "a directory rename must move entries, not copy them"
        );
        assert_eq!(
            fs::read(root.join("z/moved/b/c/file.txt"))?,
            b"deep payload"
        );
        assert_eq!(
            fs::read_link(root.join("z/moved/b/link"))?,
            PathBuf::from("c/file.txt")
        );

        let err = fs::remove_dir(root.join("z/moved/b")).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTEMPTY));
        fs::create_dir(root.join("empty"))?;
        assert!(sorted_names(&root.join("empty"))?.is_empty());
        fs::remove_dir(root.join("empty"))?;

        // Onto an existing empty directory.
        fs::create_dir(root.join("target"))?;
        fs::rename(root.join("z/moved"), root.join("target"))?;
        assert_eq!(sorted_names(root)?, vec!["target", "z"]);
    }
    {
        let mount = MountGuard::mount_existing_backing_root(cfg, false, backing.clone())
            .context("mount (phase2) failed")?;
        let root = &mount.mount_point;
        assert_eq!(fs::read(root.join("target/b/c/file.txt"))?, b"deep payload");
        assert_eq!(
            fs::read_link(root.join("target/b/link"))?,
            PathBuf::from("c/file.txt")
        );
    }
    let _ = fs::remove_dir_all(&backing);
    Ok(())
}

#[test]
#[ignore]
fn live_directory_iv_rename() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_directory_iv_rename(false)
}

#[test]
#[ignore]
fn live_directory_iv_rename_external_iv() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    run_directory_iv_rename(true)
}

#[test]
#[ignore]
fn live_wrong_password_fails_to_mount() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    let mut cfg = load_live_config(live::LiveConfigKind::Standard)?;
    cfg.password = "wrong";
    let res = MountGuard::mount(cfg, false);
    assert!(res.is_err(), "expected mount to fail with wrong password");
    Ok(())
}

#[test]
#[ignore]
fn live_backing_invalid_filename_is_ignored_in_readdir() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;

    // Create an invalid ciphertext filename directly in the backing store.
    // `readdir` should attempt to decrypt, fail, warn, and skip it (not crash / not expose).
    fs::write(mount.backing_root.join("not_a_valid_encfs_name!"), b"x")?;

    let entries: Vec<_> = fs::read_dir(&mount.mount_point)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::result::Result<_, _>>()?;
    assert!(
        entries.is_empty(),
        "expected invalid backing entry to be ignored, got {:?}",
        entries
    );

    Ok(())
}

#[test]
#[ignore]
fn live_large_directory_repeated_enumeration_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    const ENTRY_COUNT: usize = 512;
    const ENUMERATION_COUNT: usize = 5;

    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let directory = mount.mount_point.join("large-directory");
    fs::create_dir(&directory).context("create large test directory")?;

    let expected: BTreeSet<_> = fixed_width_long_names("large", ENTRY_COUNT)
        .into_iter()
        .collect();
    for name in &expected {
        fs::write(directory.join(name), b"")
            .with_context(|| format!("create large-directory entry {name:?}"))?;
    }

    for pass in 0..ENUMERATION_COUNT {
        let names = read_directory_names(&directory)
            .with_context(|| format!("enumerate large directory on pass {pass}"))?;
        let actual: BTreeSet<_> = names.iter().cloned().collect();
        assert_eq!(
            names.len(),
            actual.len(),
            "duplicate entry returned on enumeration pass {pass}"
        );
        assert_eq!(
            actual, expected,
            "large-directory entry set differed on enumeration pass {pass}"
        );
    }

    Ok(())
}

#[test]
#[ignore]
fn live_large_directory_snapshot_survives_mutation_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    const ENTRY_COUNT: usize = 512;
    const PREFIX_COUNT: usize = 256;

    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let directory = mount.mount_point.join("snapshot-directory");
    fs::create_dir(&directory).context("create snapshot test directory")?;

    let original: BTreeSet<_> = fixed_width_long_names("snapshot", ENTRY_COUNT)
        .into_iter()
        .collect();
    for name in &original {
        fs::write(directory.join(name), b"")
            .with_context(|| format!("create snapshot entry {name:?}"))?;
    }

    // `ReadDir` keeps one directory handle open. Consuming this many long names crosses a
    // typical 32 KiB getdents buffer, so the mutation happens between response pages.
    let mut open_snapshot = fs::read_dir(&directory).context("open snapshot directory")?;
    let mut names_from_snapshot = Vec::with_capacity(ENTRY_COUNT);
    for index in 0..PREFIX_COUNT {
        let entry = open_snapshot
            .next()
            .ok_or_else(|| anyhow::anyhow!("snapshot ended after only {index} entries"))?
            .with_context(|| format!("read snapshot prefix entry {index}"))?;
        names_from_snapshot.push(
            entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow::anyhow!("non-UTF-8 snapshot entry: {:?}", name))?,
        );
    }

    let seen_prefix: BTreeSet<_> = names_from_snapshot.iter().cloned().collect();
    let removed_name = original
        .difference(&seen_prefix)
        .next()
        .context("all snapshot names unexpectedly appeared in the prefix")?
        .clone();
    let added_name = format!("snapshot-added-9999-{}", "y".repeat(140));
    assert!(!original.contains(&added_name));

    fs::remove_file(directory.join(&removed_name))
        .with_context(|| format!("remove entry {removed_name:?} during enumeration"))?;
    fs::write(directory.join(&added_name), b"")
        .with_context(|| format!("add entry {added_name:?} during enumeration"))?;

    for entry in open_snapshot {
        let entry = entry.context("resume snapshot enumeration after mutation")?;
        names_from_snapshot.push(
            entry
                .file_name()
                .into_string()
                .map_err(|name| anyhow::anyhow!("non-UTF-8 snapshot entry: {:?}", name))?,
        );
    }

    let snapshot_set: BTreeSet<_> = names_from_snapshot.iter().cloned().collect();
    assert_eq!(
        names_from_snapshot.len(),
        snapshot_set.len(),
        "snapshot enumeration returned a duplicate"
    );
    // A resumed read keeps the snapshot's names, but looks each one up again
    // after a change through the mount, so it drops the removed name unless
    // the kernel or libc had already read ahead past it.
    assert!(
        snapshot_set.is_subset(&original),
        "an open directory handle must not report names added after its snapshot"
    );
    let missing: BTreeSet<_> = original.difference(&snapshot_set).cloned().collect();
    assert!(
        missing.is_empty() || missing == BTreeSet::from([removed_name.clone()]),
        "an open directory handle lost snapshot names other than the removed one: {missing:?}"
    );

    let mut current = original;
    assert!(current.remove(&removed_name));
    assert!(current.insert(added_name));
    let new_handle_names = read_directory_names(&directory)
        .context("enumerate mutated directory through a new handle")?;
    let new_handle_set: BTreeSet<_> = new_handle_names.iter().cloned().collect();
    assert_eq!(new_handle_names.len(), new_handle_set.len());
    assert_eq!(
        new_handle_set, current,
        "a newly opened directory handle must observe the mutation"
    );

    Ok(())
}

#[test]
#[ignore]
fn live_cargo_build_with_large_mounted_target_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    const DECOY_COUNT: usize = 512;

    let source_root = unique_temp_dir("encfs_live_cargo_source")?;
    let manifest = create_offline_cargo_graph(&source_root)
        .context("create offline three-crate Cargo dependency graph")?;

    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let target = mount.mount_point.join("cargo-target");
    let deps = target.join("debug/deps");
    fs::create_dir_all(&deps).context("create mounted target/debug/deps")?;
    for name in fixed_width_long_names("cargo-decoy", DECOY_COUNT) {
        fs::write(deps.join(&name), b"decoy")
            .with_context(|| format!("prepopulate mounted deps entry {name:?}"))?;
    }

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let cargo_output = Command::new(cargo)
        .arg("build")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&target)
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .context("run offline Cargo build with target inside EncFS")?;
    anyhow::ensure!(
        cargo_output.status.success(),
        "offline Cargo build failed with {}\nstdout:\n{}\nstderr:\n{}",
        cargo_output.status,
        String::from_utf8_lossy(&cargo_output.stdout),
        String::from_utf8_lossy(&cargo_output.stderr)
    );

    let executable = target.join("debug/encfs-live-application");
    let run_output = Command::new(&executable)
        .output()
        .with_context(|| format!("execute mounted Cargo output {:?}", executable))?;
    anyhow::ensure!(
        run_output.status.success(),
        "mounted Cargo output failed with {}\nstdout:\n{}\nstderr:\n{}",
        run_output.status,
        String::from_utf8_lossy(&run_output.stdout),
        String::from_utf8_lossy(&run_output.stderr)
    );
    anyhow::ensure!(
        String::from_utf8(run_output.stdout.clone())?.trim() == "42",
        "mounted Cargo output produced unexpected output; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_output.stdout),
        String::from_utf8_lossy(&run_output.stderr)
    );

    fs::remove_dir_all(&source_root).context("remove offline Cargo source graph")?;
    Ok(())
}

/// Simplified utime test cases to verify pjd-fstest utime failure theory.
/// Theory: create may fail in pjd-fstest setup, so file never exists; then utime returns
/// EACCES (EncFS when metadata is None) and stat returns ENOENT.
/// These cases verify: (1) create+utime+stat works when file exists,
/// (2) subdir path (n0/n1 style) works, (3) utime on missing path fails as expected.
#[test]
#[ignore]
fn live_utime_simplified_cases() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let mp = &mount.mount_point;

    // Fixed times for reproducibility
    let at = 1_700_000_100i64;
    let mt = 1_700_000_200i64;
    let ts = [
        libc::timespec {
            tv_sec: at,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: mt,
            tv_nsec: 0,
        },
    ];

    // Case 1: Create file at root, utime, then stat — file exists (like pjd-fstest after successful create)
    let p1 = mp.join("utime_f1");
    fs::write(&p1, b"x")?;
    let c1 = CString::new(p1.as_os_str().as_encoded_bytes())?;
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c1.as_ptr(), ts.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat on existing file: {:?}",
        std::io::Error::last_os_error()
    );
    let m1 = fs::metadata(&p1)?;
    let mt_secs = m1
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;
    assert_eq!(mt_secs, mt, "mtime after utimensat");

    // Case 2: pjd-fstest-style path — dir then file (n0/n1)
    let n0 = mp.join("utime_n0");
    let n1 = n0.join("utime_n1");
    fs::create_dir_all(&n0)?;
    fs::write(&n1, b"y")?;
    let c2 = CString::new(n1.as_os_str().as_encoded_bytes())?;
    let rc2 = unsafe { libc::utimensat(libc::AT_FDCWD, c2.as_ptr(), ts.as_ptr(), 0) };
    assert_eq!(
        rc2,
        0,
        "utimensat on subdir file: {:?}",
        std::io::Error::last_os_error()
    );
    let m2 = fs::metadata(&n1)?;
    let mt2 = m2
        .modified()?
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs() as i64;
    assert_eq!(mt2, mt, "mtime after utimensat (subdir file)");

    // Case 3: utime on non-existent path — should fail (ENOENT or EACCES depending on impl)
    let missing = mp.join("utime_missing");
    let c3 = CString::new(missing.as_os_str().as_encoded_bytes())?;
    let rc3 = unsafe { libc::utimensat(libc::AT_FDCWD, c3.as_ptr(), ts.as_ptr(), 0) };
    assert!(rc3 != 0, "utimensat on missing path should fail");
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    assert!(
        errno == libc::ENOENT || errno == libc::EACCES,
        "expected ENOENT or EACCES for missing path, got errno {}",
        errno
    );

    // Case 4: stat on non-existent path — must be ENOENT
    let stat_res = fs::metadata(&missing);
    assert!(stat_res.is_err());
    assert_eq!(stat_res.unwrap_err().raw_os_error(), Some(libc::ENOENT));

    Ok(())
}

/// Live test: extract a tar archive containing a single file inside the EncFS mount.
/// Creates a minimal tar (one file), mounts EncFS, extracts using the tar crate
/// (which uses std::fs create/open/write), and verifies the extracted file.
/// Exercises the create+write path. Uses `tar` crate instead of system tar to avoid
/// dependency on GNU tar's exact syscall sequence.
#[test]
#[ignore]
fn live_tar_extract_single_file() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }

    const TAR_FILENAME: &str = "single.txt";
    const TAR_CONTENT: &[u8] = b"content for tar extract test\n";

    let td = unique_temp_dir("encfs_tar_test")?;
    let file_path = td.join(TAR_FILENAME);
    fs::write(&file_path, TAR_CONTENT)?;

    let archive_path = td.join("archive.tar");
    {
        let f = fs::File::create(&archive_path).context("create archive file")?;
        let mut ar = tar::Builder::new(f);
        ar.append_path_with_name(&file_path, TAR_FILENAME)
            .context("append file to tar")?;
        ar.finish().context("finish tar")?;
    }

    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    let mp = &mount.mount_point;

    // Sanity: direct fs::write to same filename must work
    let direct_path = mp.join(TAR_FILENAME);
    fs::write(&direct_path, TAR_CONTENT).context("direct fs::write to mount")?;
    fs::remove_file(&direct_path).context("remove before tar unpack")?;

    // Extract: tar crate uses OpenOptions::create_new() which triggers FUSE create()
    let f = fs::File::open(&archive_path).context("open archive for extract")?;
    let mut ar = tar::Archive::new(std::io::BufReader::new(f));
    ar.unpack(mp).context("unpack tar into EncFS mount")?;

    let extracted = mp.join(TAR_FILENAME);
    let got = fs::read(&extracted).context("read extracted file")?;
    assert_eq!(got, TAR_CONTENT, "extracted file content must match");

    let meta = fs::metadata(&extracted)?;
    assert_eq!(
        meta.len(),
        TAR_CONTENT.len() as u64,
        "extracted file must not be zero size"
    );

    Ok(())
}

/// Regression test for the "backing file created but no data written"
/// report: `cp` between two paths *within the same EncFS mount*.
///
/// Root cause, bisected to a single upstream commit: fixed in typed-fuse
/// commit `5a07205` ("fix statfs on darwin"), picked up here via the
/// `Cargo.lock` bump in this same change. Before that fix, macOS's
/// `fuse_reply_statfs` binding built a `struct statfs` and handed its
/// pointer to `fuse_reply_statfs_vanilla`, which actually expects `struct
/// statvfs*` — a different, differently-laid-out type. Every
/// `statfs()`/`statvfs()` on any file in the mount therefore returned
/// reinterpreted garbage, independently confirmed by `stat -f`: two very
/// differently sized files in the mount reported identical, nonsensical
/// `st_blocks`, matching the mountpoint's own volume-level number. Exactly
/// how `cp`'s data-copy path consumes that garbage to end up writing zero
/// bytes while still exiting 0 was not isolated (would need
/// `fs_usage`/`dtruss`, which need root) — what's verified is the A/B: the
/// same `cp` invocation loses data at the pre-fix commit and doesn't at the
/// post-fix one, with no other functional change in between. `dd`, a
/// single-call Python `write()`, `rsync`, and `cp` from an *external* source
/// into the mount were all unaffected even pre-fix.
///
/// This is deliberately config-independent (V6 `Standard` fixture and a
/// fresh wide-file-IV V7 volume both exercise it) because the bug reproduced
/// identically on both before the fix: it is a macOS/FUSE-binding-layer bug
/// with no dependency on file-IV width, header size, or block mode, and it
/// predates the 96-bit-IV work that first surfaced it (that work simply made
/// this the new default happy path people would immediately test with `cp`).
fn run_internal_copy_same_mount(
    mount: &MountGuard,
    header_size: u64,
    expected_physical_size: u64,
) -> Result<()> {
    let src = mount.mount_point.join("cp_src_internal.bin");
    let dst = mount.mount_point.join("cp_dst_internal.bin");
    let payload = pattern_bytes(400_000);
    fs::write(&src, &payload).context("write source inside mount")?;

    let before = live::list_non_dot_entries_recursive(&mount.backing_root)?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();

    let status = Command::new("cp")
        .arg(&src)
        .arg(&dst)
        .status()
        .context("spawn cp")?;
    anyhow::ensure!(status.success(), "cp exited with {status}");

    let after = live::list_non_dot_entries_recursive(&mount.backing_root)?;
    let new_backing_file = after
        .iter()
        .find(|p| !before.contains(*p))
        .context("no new backing file appeared for the cp destination")?;
    let backing_len = fs::metadata(new_backing_file)
        .context("stat new backing file")?
        .len();

    let got = fs::read(&dst).context("read cp destination")?;
    assert_eq!(
        (backing_len, got.len()),
        (expected_physical_size, payload.len()),
        "cp between two paths on the same EncFS mount lost data: backing file is \
         {backing_len} bytes (header alone is {header_size}, full copy should be \
         {expected_physical_size}), mounted read returned {} bytes, expected {} bytes of payload",
        got.len(),
        payload.len()
    );
    assert_eq!(got, payload, "cp destination content mismatch");
    Ok(())
}

#[test]
#[ignore]
fn live_internal_copy_same_mount_standard() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let mount = MountGuard::mount(cfg, false)?;
    // Standard fixture: uniqueIV=1, wideFileIV unset (narrow) => 8-byte
    // header; blockMACBytes=0 => no per-block overhead.
    run_internal_copy_same_mount(&mount, 8, 8 + 400_000)
}

#[test]
#[ignore]
fn live_internal_copy_same_mount_wide_v7() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    let (backing_root, cfg) = live::init_wide_v7_backing_root()?;
    // standard_v7() defaults: uniqueIV=1, wideFileIV=1 => 12-byte header,
    // AES-GCM-SIV block mode => 16-byte per-block tag overhead.
    let expected = encfs::crypto::file::FileEncoder::<fs::File>::calculate_physical_size_with_mode(
        400_000,
        12,
        cfg.block_size,
        cfg.block_mac_bytes,
        encfs::crypto::block::BlockMode::AesGcmSiv,
    );
    let mount = MountGuard::mount_existing_backing_root(cfg, false, backing_root)?;
    run_internal_copy_same_mount(&mount, 12, expected)
}

/// Each HTTP request's line and body.
#[cfg(feature = "telemetry")]
type Requests = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

/// A stand-in OTLP/HTTP collector: accepts every request with `200 OK` and
/// keeps each one's request line and body.
#[cfg(feature = "telemetry")]
struct Collector {
    addr: std::net::SocketAddr,
    requests: Requests,
}

#[cfg(feature = "telemetry")]
impl Collector {
    fn start() -> Result<Self> {
        use std::io::BufRead;

        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let requests = Requests::default();
        let seen = requests.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let seen = seen.clone();
                thread::spawn(move || -> std::io::Result<()> {
                    let mut reader = std::io::BufReader::new(stream.try_clone()?);
                    let mut stream = stream;
                    // One connection can carry several requests.
                    loop {
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line)? == 0 {
                            return Ok(());
                        }
                        let mut content_length = 0;
                        loop {
                            let mut header = String::new();
                            reader.read_line(&mut header)?;
                            let header = header.trim_end();
                            if header.is_empty() {
                                break;
                            }
                            if let Some((name, value)) = header.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0; content_length];
                        reader.read_exact(&mut body)?;
                        seen.lock()
                            .unwrap()
                            .push((request_line.trim_end().to_string(), body));
                        stream.write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\n\
                              content-length: 0\r\n\r\n",
                        )?;
                    }
                });
            }
        });
        Ok(Self { addr, requests })
    }
}

/// `-d` with `--otel-endpoint`: debug mode raises the log level but doesn't
/// change where events go. Export starts before the mount comes up, and from
/// then on `encfs` and typed-fuse events (the DEBUG ones included) are sent
/// to the collector's logs endpoint instead of stderr, but for warnings and
/// errors. Other crates' events, such as the exporter's own at DEBUG, still
/// reach stderr.
#[cfg(feature = "telemetry")]
#[test]
#[ignore]
fn live_debug_mount_sends_logs_to_otel_endpoint_not_stderr() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    live::ensure_live_ready()?;
    let _lock = live::live_lock();

    let collector = Collector::start()?;
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let backing_root = live::init_backing_root(&cfg)?;
    let mount_point = unique_temp_dir("encfs_live_otel_logs")?;
    let log = backing_root.with_extension("stderr");

    let mut encfs = Command::new(env!("CARGO_BIN_EXE_encfs"))
        .arg("-d")
        .arg("-S")
        .arg("--otel-endpoint")
        .arg(format!("http://{}", collector.addr))
        .arg(&backing_root)
        .arg(&mount_point)
        .env_remove("RUST_LOG")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&log)?)
        .spawn()
        .context("failed to spawn encfs")?;
    encfs
        .stdin
        .take()
        .context("no stdin")?
        .write_all(format!("{}\n", cfg.password).as_bytes())?;

    let result = (|| -> Result<()> {
        let start = std::time::Instant::now();
        while !live::mountinfo_has_mount(&mount_point)? {
            anyhow::ensure!(
                encfs.try_wait()?.is_none(),
                "encfs exited: {}",
                fs::read_to_string(&log).unwrap_or_default()
            );
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(30),
                "mount did not become ready"
            );
            thread::sleep(Duration::from_millis(50));
        }
        let at_mount = fs::read_to_string(&log)?;
        fs::write(mount_point.join("logged plaintext.txt"), b"logged")?;
        assert_eq!(
            read_all(&mount_point.join("logged plaintext.txt"))?,
            b"logged"
        );
        live::unmount(&mount_point)?;

        let start = std::time::Instant::now();
        let status = loop {
            if let Some(status) = encfs.try_wait()? {
                break status;
            }
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(15),
                "encfs did not exit after unmount"
            );
            thread::sleep(Duration::from_millis(50));
        };
        let at_exit = fs::read_to_string(&log)?;
        anyhow::ensure!(status.success(), "encfs failed ({status}): {at_exit}");
        // Before export started, stderr had the startup events, at DEBUG.
        assert!(at_mount.contains("DEBUG"), "{at_mount}");
        // The filesystem operations' events and spans went elsewhere.
        let added = at_exit
            .strip_prefix(at_mount.as_str())
            .context("stderr was rewritten")?;
        let exported: Vec<_> = added
            .lines()
            .filter(|line| {
                let level = line.split_whitespace().nth(1).unwrap_or_default();
                !matches!(level, "WARN" | "ERROR")
                    && (line.contains(" encfs:") || line.contains(" typed_fuse"))
            })
            .collect();
        assert!(
            exported.is_empty(),
            "logged to stderr while exporting: {exported:#?}"
        );
        assert!(!added.contains("logged plaintext"), "{added}");

        let requests = collector.requests.lock().unwrap();
        let bodies = |path: &str| -> Vec<&[u8]> {
            let request = format!("POST {path} ");
            requests
                .iter()
                .filter(|(line, _)| line.starts_with(&request))
                .map(|(_, body)| body.as_slice())
                .collect()
        };
        let has = |bodies: &[&[u8]], needle: &[u8]| {
            bodies
                .iter()
                .any(|body| body.windows(needle.len()).any(|w| w == needle))
        };
        let (logs, traces) = (bodies("/v1/logs"), bodies("/v1/traces"));
        assert!(
            logs.iter().any(|body| !body.is_empty()),
            "no logs reached the collector: {:?}",
            requests
                .iter()
                .map(|(line, body)| (line.clone(), body.len()))
                .collect::<Vec<_>>()
        );
        // DEBUG events, such as the lookup that found no file to replace.
        assert!(has(&logs, b"DEBUG"), "no DEBUG log records");
        assert!(has(&traces, b"write"), "no write span");
        for bodies in [&logs, &traces] {
            assert!(!has(bodies, b"logged plaintext"), "plaintext name exported");
        }
        Ok(())
    })();
    if live::mountinfo_has_mount(&mount_point).unwrap_or(false) {
        let _ = live::unmount(&mount_point);
    }
    let _ = encfs.kill();
    let _ = encfs.wait();
    let _ = fs::remove_dir_all(&mount_point);
    let _ = fs::remove_dir_all(&backing_root);
    let _ = fs::remove_file(&log);
    result
}

/// `--otel-endpoint` on a daemonized mount: export starts in the daemon,
/// after the fork that would end the exporter's threads, and the spans left
/// at unmount are sent before the daemon exits. They name entries by backing
/// path only.
#[cfg(feature = "telemetry")]
#[test]
#[ignore]
fn live_daemon_exports_traces_to_otel_endpoint() -> Result<()> {
    require_live();
    if !live_enabled() {
        return Ok(());
    }
    live::ensure_live_ready()?;
    let _lock = live::live_lock();

    let collector = Collector::start()?;
    let cfg = load_live_config(live::LiveConfigKind::Standard)?;
    let backing_root = live::init_backing_root(&cfg)?;
    let mount_point = unique_temp_dir("encfs_live_otel")?;
    let log = backing_root.with_extension("stderr");

    let mut encfs = Command::new(env!("CARGO_BIN_EXE_encfs"))
        .arg("-S")
        .arg("--otel-endpoint")
        .arg(format!("http://{}", collector.addr))
        .arg(&backing_root)
        .arg(&mount_point)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(fs::File::create(&log)?)
        .spawn()
        .context("failed to spawn encfs")?;
    encfs
        .stdin
        .take()
        .context("no stdin")?
        .write_all(format!("{}\n", cfg.password).as_bytes())?;
    // The parent exits once the daemon has started exporting.
    let status = encfs.wait()?;
    anyhow::ensure!(
        status.success(),
        "encfs failed ({status}): {}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    let result = (|| -> Result<()> {
        let start = std::time::Instant::now();
        while !live::mountinfo_has_mount(&mount_point)? {
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(30),
                "mount did not become ready"
            );
            thread::sleep(Duration::from_millis(50));
        }
        fs::write(mount_point.join("traced plaintext.txt"), b"traced")?;
        assert_eq!(
            read_all(&mount_point.join("traced plaintext.txt"))?,
            b"traced"
        );
        live::unmount(&mount_point)?;

        let start = std::time::Instant::now();
        loop {
            {
                let requests = collector.requests.lock().unwrap();
                let traces: Vec<_> = requests
                    .iter()
                    .filter(|(line, _)| line.starts_with("POST /v1/traces "))
                    .collect();
                let has = |needle: &[u8]| {
                    traces
                        .iter()
                        .any(|(_, body)| body.windows(needle.len()).any(|w| w == needle))
                };
                if has(b"create") && has(b"write") {
                    assert!(!has(b"traced plaintext"), "plaintext name exported");
                    return Ok(());
                }
            }
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(15),
                "no create and write spans reached the collector; requests: {:?}",
                collector
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(line, body)| (line.clone(), body.len()))
                    .collect::<Vec<_>>()
            );
            thread::sleep(Duration::from_millis(100));
        }
    })();
    if live::mountinfo_has_mount(&mount_point).unwrap_or(false) {
        let _ = live::unmount(&mount_point);
    }
    let _ = fs::remove_dir_all(&mount_point);
    let _ = fs::remove_dir_all(&backing_root);
    let _ = fs::remove_file(&log);
    result
}
