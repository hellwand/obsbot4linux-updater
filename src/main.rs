// SPDX-License-Identifier: GPL-3.0-or-later

//! obsbot4linux-updater command line interface.

mod cli;

fn main() {
    std::process::exit(cli::run());
}
