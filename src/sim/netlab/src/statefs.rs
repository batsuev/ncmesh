#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use patchbay::Device;
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};

pub struct StateFs {
    dev: Device,
    dir: PathBuf,
}

fn write_probe(path: &Path) -> Option<ErrorKind> {
    let result = fs::write(path, b"x");
    let _ = fs::remove_file(path);
    result.err().map(|err| err.kind())
}

impl StateFs {
    pub async fn mount(dev: &Device, dir: &Path, size_kib: u32) -> Result<Self> {
        let target = dir.to_path_buf();
        let options = CString::new(format!("size={size_kib}k,mode=0700"))?;
        dev.run_sync(move || {
            mount(
                "tmpfs",
                &target,
                "tmpfs",
                MountFlags::NOSUID | MountFlags::NODEV,
                options.as_c_str(),
            )
            .with_context(|| format!("mount tmpfs on {}", target.display()))
        })?;
        Ok(Self {
            dev: dev.clone(),
            dir: dir.to_path_buf(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub async fn fill(&self) -> Result<()> {
        let dir = self.dir.clone();
        self.dev.run_sync(move || {
            let mut ballast = OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(".ballast"))
                .context("create ballast")?;
            let chunk = [0u8; 4096];
            loop {
                match ballast.write(&chunk) {
                    Ok(0) => bail!("ballast write made no progress"),
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::StorageFull => break,
                    Err(err) => return Err(anyhow!(err).context("write ballast")),
                }
            }
            match write_probe(&dir.join(".probe")) {
                Some(ErrorKind::StorageFull) => Ok(()),
                other => bail!(
                    "{} still takes a write after being filled: {other:?}",
                    dir.display()
                ),
            }
        })
    }

    pub async fn free(&self) -> Result<()> {
        let ballast = self.dir.join(".ballast");
        self.dev.run_sync(move || match fs::remove_file(&ballast) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(anyhow!(err).context("remove ballast")),
        })
    }

    pub async fn set_read_only(&self, read_only: bool) -> Result<()> {
        let dir = self.dir.clone();
        let mut flags = MountFlags::NOSUID | MountFlags::NODEV;
        if read_only {
            flags |= MountFlags::RDONLY;
        }
        self.dev.run_sync(move || {
            mount_remount(&dir, flags, "")
                .with_context(|| format!("remount {} read_only={read_only}", dir.display()))
        })
    }

    pub async fn probe_write(&self) -> Result<Option<ErrorKind>> {
        Self::probe_write_from(&self.dev, &self.dir)
    }

    pub fn probe_write_from(dev: &Device, dir: &Path) -> Result<Option<ErrorKind>> {
        let probe = dir.join(".probe");
        dev.run_sync(move || Ok(write_probe(&probe)))
    }

    pub async fn is_mounted(&self) -> Result<bool> {
        let dir = self.dir.clone();
        self.dev.run_sync(move || {
            let parent = dir.parent().context("state directory has no parent")?;
            Ok(fs::metadata(&dir)?.dev() != fs::metadata(parent)?.dev())
        })
    }
}

impl Drop for StateFs {
    fn drop(&mut self) {
        let dir = self.dir.clone();
        let _ = self.dev.run_sync(move || {
            let _ = unmount(&dir, UnmountFlags::DETACH);
            Ok(())
        });
    }
}
