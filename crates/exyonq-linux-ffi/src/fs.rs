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
//! Small filesystem helpers (Unix).

use std::ffi::CStr;
use std::io;

/// Create a FIFO at `path` with `mode`.
pub fn mkfifo(path: &CStr, mode: libc::mode_t) -> io::Result<()> {
    let rc = unsafe {
        // SAFETY: `path` is a valid NUL-terminated C string owned by the caller.
        libc::mkfifo(path.as_ptr(), mode)
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
