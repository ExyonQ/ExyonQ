/*
 * Copyright 2026 Antonio Cantallops Alba
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
//! `fstatat(2)` identity helper (Linux).

use std::ffi::CStr;
use std::io;
use std::os::fd::RawFd;

/// Stable file identity used to detect rename-replace / delete / recreate.
#[derive(Debug, Clone, Copy)]
pub struct FileIdentity {
    /// Device id.
    pub dev: u64,
    /// Inode number.
    pub ino: u64,
    /// Size in bytes.
    pub len: u64,
    /// Modification time, seconds part.
    pub mtime_secs: u64,
    /// Modification time, nanoseconds part.
    pub mtime_nsecs: u32,
    /// True when the target is a regular file (`S_IFREG`).
    pub is_regular_file: bool,
}

/// `fstatat(dir_fd, rel, AT_SYMLINK_NOFOLLOW)` with no fd ownership transfer.
pub fn fstatat_no_follow(dir_fd: RawFd, rel: &CStr) -> io::Result<FileIdentity> {
    let mut st: libc::stat = unsafe {
        // SAFETY: `libc::stat` is a plain integer C struct; all-zero is a valid
        // initial value and `fstatat` overwrites it on success.
        std::mem::zeroed()
    };
    let rc = unsafe {
        // SAFETY: `dir_fd` is an open directory fd, `rel` is a valid
        // NUL-terminated path and `st` points to writable storage for the call.
        libc::fstatat(dir_fd, rel.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        len: st.st_size as u64,
        mtime_secs: st.st_mtime as u64,
        mtime_nsecs: st.st_mtime_nsec as u32,
        is_regular_file: (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
    })
}
