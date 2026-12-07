/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Luis Liu. All rights reserved.
 *  Licensed under the MIT License. See License in the project root for license information.
 *--------------------------------------------------------------------------------------------*/
use std::process::Command as StdCommand;

/// Wrap of std::process::Command and escalate privileges while executing.
pub struct Command {
    cmd: StdCommand,
}

impl Command {
    pub fn new(cmd: StdCommand) -> Self {
        Self { cmd }
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;
