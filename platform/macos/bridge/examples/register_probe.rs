//! Packaging verification probe (not shipped in Outpost.app).
//!
//! SMAppService registration is scoped to the calling process's main
//! bundle, so QA copies this binary into a test bundle's
//! `Contents/MacOS/` and runs it there to prove the packaged
//! registration path end-to-end without UI automation:
//!
//! ```text
//! probe status     # prints bundled=<bool> status=<token>
//! probe register   # registers the bundle's LaunchAgent, prints token
//! probe unregister # unregisters, prints token
//! ```
//!
//! Exit code 0 on success (including NotRegistered/NotFound status
//! queries), 1 on error.

use outpost_platform_macos::{Error, background_status, bundled_app};

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let result = match arg.as_str() {
        "status" => {
            println!(
                "bundled={} status={}",
                bundled_app(),
                background_status().as_str()
            );
            Ok(())
        }
        "register" => match outpost_platform_macos::register_background() {
            Ok(status) => {
                println!("registered status={}", status.as_str());
                Ok(())
            }
            Err(err) => Err(err),
        },
        "unregister" => match outpost_platform_macos::unregister_background() {
            Ok(status) => {
                println!("unregistered status={}", status.as_str());
                Ok(())
            }
            Err(err) => Err(err),
        },
        _ => {
            eprintln!("usage: register_probe <status|register|unregister>");
            std::process::exit(2);
        }
    };
    if let Err(err) = result {
        match err {
            Error::Denied(_) => eprintln!("denied"),
            Error::NotBundled => eprintln!("not_bundled"),
            Error::PlistMissing => eprintln!("plist_missing"),
            Error::UnsupportedOs => eprintln!("unsupported"),
            Error::Failed(_) => eprintln!("failed"),
        }
        std::process::exit(1);
    }
}
