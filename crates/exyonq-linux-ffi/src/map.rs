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
//! Read-only memory map helper (Unix).

use memmap2::Mmap;
use std::fs::File;
use std::io;

/// Map `file` read-only.
///
/// The caller must keep `file` open and must not truncate it while the map is
/// alive; that is the documented `memmap2` safety requirement.
pub fn map_file_readonly(file: &File) -> io::Result<Mmap> {
    unsafe {
        // SAFETY: `file` is open and the caller upholds the no-truncation
        // contract for the lifetime of the returned mapping.
        Mmap::map(file)
    }
}
