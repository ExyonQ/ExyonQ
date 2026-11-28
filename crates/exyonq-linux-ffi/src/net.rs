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
//! send / write on raw sockets and fds (Linux).

use std::io;
use std::os::fd::RawFd;

const MSG_NOSIGNAL: i32 = 0x4000;

/// Write the full buffer with `send(..., MSG_NOSIGNAL)`, falling back to write loops.
pub fn send_all_nosignal(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let written = unsafe {
            // SAFETY: `fd` open for write; `buf` live for the syscall.
            libc::send(
                fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                MSG_NOSIGNAL,
            )
        };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "send returned 0"));
        }
        buf = &buf[written as usize..];
    }
    Ok(())
}

/// Write every buffer with one `sendmsg` (`MSG_NOSIGNAL`), then continue on a short write.
///
/// `WouldBlock` before any byte is returned as-is so the caller can retry the whole
/// response. `WouldBlock` after a short write is `WriteZero`: some bytes are already
/// on the socket, and retrying the original buffers would duplicate them.
pub fn send_vectored_nosignal(fd: RawFd, bufs: &[&[u8]]) -> io::Result<()> {
    if bufs.is_empty() {
        return Ok(());
    }
    if bufs.len() > 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "send_vectored_nosignal accepts at most two buffers",
        ));
    }
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    let mut sent = 0usize;
    while sent < total {
        let mut iov = [
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
        ];
        let mut n_iov = 0usize;
        let mut skip = sent;
        for buf in bufs {
            if skip >= buf.len() {
                skip -= buf.len();
                continue;
            }
            let start = skip;
            skip = 0;
            iov[n_iov] = libc::iovec {
                iov_base: buf[start..].as_ptr() as *mut libc::c_void,
                iov_len: buf.len() - start,
            };
            n_iov += 1;
        }
        let msg = libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: iov.as_mut_ptr(),
            msg_iovlen: n_iov,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        let n = unsafe {
            // SAFETY: `fd` is open for write; each iov points into a live `buf` slice;
            // `msg` does not carry a control buffer.
            libc::sendmsg(fd, &msg, MSG_NOSIGNAL)
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                if sent == 0 {
                    return Err(err);
                }
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial vectored send",
                ));
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sendmsg returned 0",
            ));
        }
        sent += n as usize;
    }
    Ok(())
}

/// Write the full buffer with `write(2)`.
pub fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let written = unsafe {
            // SAFETY: `fd` open for write; `buf` live for the syscall.
            libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len())
        };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "write returned 0"));
        }
        buf = &buf[written as usize..];
    }
    Ok(())
}

/// One `send(2)` with explicit flags. Retries `EINTR`; returns the byte count
/// (0 allowed) without looping on partial progress.
pub fn send_once_with_flags(fd: RawFd, buf: &[u8], flags: i32) -> io::Result<usize> {
    loop {
        let written = unsafe {
            // SAFETY: `fd` is open for write and `buf` is live for the call;
            // `flags` is forwarded only from callers that build it from
            // MSG_NOSIGNAL/MSG_MORE.
            libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), flags)
        };
        if written < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(written as usize);
    }
}

/// One `send(2)` with `MSG_NOSIGNAL`. Retries `EINTR`; returns the byte count
/// (0 allowed) without looping on partial progress.
pub fn send_once_nosignal(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    send_once_with_flags(fd, buf, MSG_NOSIGNAL)
}

/// Set `SO_SNDBUF` (`send == true`) or `SO_RCVBUF` on a live socket.
pub fn set_socket_buffer(fd: RawFd, send: bool, bytes: i32) -> io::Result<()> {
    let option = if send {
        libc::SO_SNDBUF
    } else {
        libc::SO_RCVBUF
    };
    let rc = unsafe {
        // SAFETY: `fd` is a live socket and `bytes` is a live `c_int` passed
        // with its exact size.
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            &bytes as *const _ as *const libc::c_void,
            std::mem::size_of_val(&bytes) as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Set `SO_LINGER(1, 0)` so a subsequent close sends RST (no TIME-WAIT).
///
/// Best-effort: returns `Ok(())` even when the kernel rejects the option; callers
/// that need hard failure should check the `Result`.
pub fn set_abortive_linger(fd: RawFd) -> io::Result<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        // SAFETY: `fd` is a live socket fd; `linger` is stack-local for the call.
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const _ as *const libc::c_void,
            std::mem::size_of_val(&linger) as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
