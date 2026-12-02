/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Luis Liu. All rights reserved.
 *  Licensed under the MIT License. See License in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

// Thanks to https://github.com/jorangreef/sudo-prompt/blob/master/index.js
// MIT License
//
// Copyright (c) 2015 Joran Dirk Greef
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// ...
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use super::Command;
use anyhow::Result;
use std::env;
use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;
use std::process::{ExitStatus, Output};

use std::ffi::{CStr, CString, OsString, c_void};
use std::io;
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::ptr::{self, NonNull};

use libc::{EINTR, SHUT_WR, fileno, wait};
use security_framework_sys::authorization::{
    AuthorizationCreate, AuthorizationExecuteWithPrivileges, AuthorizationFree, AuthorizationRef,
    errAuthorizationSuccess, kAuthorizationFlagDefaults, kAuthorizationFlagDestroyRights,
};

const ENV_PATH: &str = "PATH";

fn get_exe_path<P: AsRef<Path>>(exe_name: P) -> Option<PathBuf> {
    let exe_name = exe_name.as_ref();
    if exe_name.has_root() {
        return Some(exe_name.into());
    }

    if let Ok(abs_path) = exe_name.canonicalize() {
        if abs_path.is_file() {
            return Some(abs_path);
        }
    }

    env::var_os(ENV_PATH).and_then(|paths| {
        env::split_paths(&paths)
            .filter_map(|dir| {
                let full_path = dir.join(exe_name);
                if full_path.is_file() {
                    Some(full_path)
                } else {
                    None
                }
            })
            .next()
    })
}

macro_rules! make_cstring {
    ($s:expr) => {
        match CString::new($s.as_bytes()) {
            Ok(s) => s,
            Err(_) => {
                return Err(io::Error::new(io::ErrorKind::Other, "null byte in string"));
            }
        }
    };
}

struct Authorization(NonNull<c_void>);

impl Drop for Authorization {
    fn drop(&mut self) {
        // SAFETY: This guard owns a reference returned by AuthorizationCreate.
        unsafe { AuthorizationFree(self.0.as_ptr(), kAuthorizationFlagDestroyRights) };
    }
}

struct CommunicationPipe(NonNull<libc::FILE>);

impl Drop for CommunicationPipe {
    fn drop(&mut self) {
        // SAFETY: This guard owns the stream returned by the authorization API.
        unsafe { libc::fclose(self.0.as_ptr()) };
    }
}

fn gui_runas(prog: &CStr, args: &[CString]) -> io::Result<ExitStatus> {
    let mut argv: Vec<_> = args.iter().map(|arg| arg.as_ptr().cast_mut()).collect();
    argv.push(ptr::null_mut());

    let mut authref: AuthorizationRef = ptr::null_mut();
    // SAFETY: The optional inputs are null and authref is writable.
    let status = unsafe {
        AuthorizationCreate(
            ptr::null(),
            ptr::null(),
            kAuthorizationFlagDefaults,
            &mut authref,
        )
    };
    if status != errAuthorizationSuccess {
        return Err(io::Error::other(format!(
            "AuthorizationCreate failed (OSStatus {status})"
        )));
    }
    let auth = Authorization(
        NonNull::new(authref)
            .ok_or_else(|| io::Error::other("AuthorizationCreate returned no reference"))?,
    );

    let mut pipe = ptr::null_mut();
    // SAFETY: The guard keeps the authorization live, prog and argv contain
    // live C strings, argv ends with null, and pipe is a writable out parameter.
    let status = unsafe {
        AuthorizationExecuteWithPrivileges(
            auth.0.as_ptr(),
            prog.as_ptr(),
            kAuthorizationFlagDefaults,
            argv.as_ptr(),
            &mut pipe,
        )
    };
    if status != errAuthorizationSuccess {
        return Err(io::Error::other(format!(
            "AuthorizationExecuteWithPrivileges failed (OSStatus {status})"
        )));
    }
    let pipe =
        CommunicationPipe(NonNull::new(pipe).ok_or_else(|| {
            io::Error::other("AuthorizationExecuteWithPrivileges returned no pipe")
        })?);

    // SAFETY: The guard keeps the stream (and its descriptor) open.
    let fd = unsafe { fileno(pipe.0.as_ptr()) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: fd is a live descriptor owned by the communication stream.
    if unsafe { libc::shutdown(fd, SHUT_WR) } == -1 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: The stream still owns fd. dup creates a separately owned descriptor.
    let read_fd = unsafe { libc::dup(fd) };
    if read_fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful dup returned a new descriptor owned by this function.
    let mut pipe_file = unsafe { File::from_raw_fd(read_fd) };

    let mut sink = [0_u8; 8192];
    loop {
        match pipe_file.read(&mut sink) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let mut status = 0;
    loop {
        // SAFETY: status points to writable storage for the wait status.
        if unsafe { wait(&mut status) } != -1 {
            return Ok(ExitStatus::from_raw(status));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINTR) {
            return Err(err);
        }
    }
}

fn runas_root_gui(cmd: &Command) -> io::Result<ExitStatus> {
    let exe: OsString = match get_exe_path(&cmd.cmd.get_program()) {
        Some(exe) => exe.into(),
        None => unsafe {
            return Ok(mem::transmute(!0));
        },
    };
    let prog = make_cstring!(exe);
    let mut args = vec![];
    for arg in cmd.cmd.get_args() {
        args.push(make_cstring!(arg))
    }
    gui_runas(&prog, &args)
}

/// The implementation of state check and elevated executing varies on each platform
impl Command {
    /// Check the state the current program running
    ///
    /// Return `true` if the program is running as root, otherwise false
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use elevated_command::Command;
    ///
    /// fn main() {
    ///     let is_elevated = Command::is_elevated();
    ///
    /// }
    /// ```
    pub fn is_elevated() -> bool {
        let uid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };

        match (uid, euid) {
            (0, 0) => true,
            (_, 0) => true,
            (_, _) => false,
        }
    }

    /// Prompting the user with a graphical OS dialog for the root password,
    /// excuting the command with escalated privileges, and return the output
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use elevated_command::Command;
    /// use std::process::Command as StdCommand;
    ///
    /// fn main() {
    ///     let mut cmd = StdCommand::new("path to the application");
    ///     let elevated_cmd = Command::new(cmd);
    ///     let output = elevated_cmd.output().unwrap();
    /// }
    /// ```
    pub fn output(&self) -> Result<Output> {
        let status = runas_root_gui(self)?;
        Ok(Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}
