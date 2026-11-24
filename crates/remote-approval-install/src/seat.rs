//! The seat role: the dedicated agent, the proxy in front of it, the card plugin, and the SSH
//! settings that forward the proxy to the target hosts.

use std::fs;
use std::io;
use std::path::Path;

use crate::target::remove_empty;
use crate::{Paths, put, remove, run};

const SIGNER_UNIT: &[u8] = include_bytes!("../assets/remote-approval-signer.service");
const PROXY_UNIT: &[u8] = include_bytes!("../assets/remote-approval-proxy.service");
const PLUGIN_ID: &str = layout::CARDS_PLUGIN_ID;
pub const BLOCK_BEGIN: &str = "# >>> remote-approval (managed; remote-approval-install) >>>";
pub const BLOCK_END: &str = "# <<< remote-approval <<<";

/// What the seat forwards to and which keys approve.
#[derive(Debug, Clone, Default)]
pub struct SeatOptions {
    /// SSH host names (as in `~/.ssh/config`) that get the proxy forwarded.
    pub hosts: Vec<String>,
    /// Security-key handle files for the dedicated agent. Empty keeps the existing list.
    pub keys: Vec<String>,
    /// The `auth-cards` plugin directory to link.
    pub cards_plugin: Option<std::path::PathBuf>,
}

/// What the seat install runs to start its services. `enable --now` leaves a running service on
/// the binary it started with, which the install has just replaced, so both are restarted.
pub const START_SERVICES: &[&[&str]] = &[
    &["systemctl", "--user", "daemon-reload"],
    &[
        "systemctl",
        "--user",
        "enable",
        "--now",
        "remote-approval-signer.service",
        "remote-approval-proxy.service",
    ],
    &[
        "systemctl",
        "--user",
        "restart",
        "remote-approval-signer.service",
        "remote-approval-proxy.service",
    ],
];

/// Installs the seat's user part.
///
/// # Errors
///
/// `InvalidInput` for a host name with spaces or a key handle that does not exist; any file
/// error.
pub fn install(p: &Paths, o: &SeatOptions, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    if o.hosts
        .iter()
        .any(|h| h.is_empty() || h.contains(char::is_whitespace))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad host name"));
    }
    let bytes = fs::read(p.bin_dir.join("seat-agent-proxy"))?;
    put(
        &p.user(&format!("{}/seat-agent-proxy", layout::USER_LIB_SUBDIR)),
        &bytes,
        0o755,
        log,
    )?;
    put(
        &p.user(".config/systemd/user/remote-approval-signer.service"),
        SIGNER_UNIT,
        0o644,
        log,
    )?;
    put(
        &p.user(".config/systemd/user/remote-approval-proxy.service"),
        PROXY_UNIT,
        0o644,
        log,
    )?;
    if !o.keys.is_empty() {
        for k in &o.keys {
            if !Path::new(k).is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("no key handle {k}"),
                ));
            }
        }
        let list: String = o.keys.iter().flat_map(|k| [k.as_str(), "\n"]).collect();
        put(
            &p.user(".config/remote-approval/keys"),
            list.as_bytes(),
            0o600,
            log,
        )?;
    }
    if let Some(plugin) = &o.cards_plugin {
        link_plugin(p, plugin, log)?;
    }
    if !o.hosts.is_empty() {
        write_ssh_block(p, &o.hosts, log)?;
    }
    for argv in START_SERVICES {
        run(p, argv, log);
    }
    for h in &o.hosts {
        // ControlMaster auto: an open master decides forwarding, so close it.
        run(p, &["ssh", "-O", "exit", h], log);
    }
    Ok(())
}

fn link_plugin(p: &Paths, plugin: &Path, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let link = p.user(&format!(".config/omarchy/plugins/{PLUGIN_ID}"));
    if fs::read_link(&link).ok().as_deref() != Some(plugin) {
        remove(&link, log)?;
        log(&format!("link {} -> {}", link.display(), plugin.display()));
        if let Some(d) = link.parent() {
            fs::create_dir_all(d)?;
        }
        std::os::unix::fs::symlink(plugin, &link)?;
    }
    edit_shell_json(p, true, log)
}

/// Adds or removes the plugin in `~/.config/omarchy/shell.json`'s `plugins` list.
fn edit_shell_json(p: &Paths, enable: bool, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let path = p.user(".config/omarchy/shell.json");
    let Ok(text) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let mut v: serde_json::Value = serde_json::from_str(&text).map_err(io::Error::other)?;
    let Some(list) = v.get_mut("plugins").and_then(|l| l.as_array_mut()) else {
        return Ok(());
    };
    let present = list
        .iter()
        .any(|e| e.get("id").and_then(|i| i.as_str()) == Some(PLUGIN_ID));
    if present == enable {
        return Ok(());
    }
    if enable {
        list.push(serde_json::json!({ "id": PLUGIN_ID }));
    } else {
        list.retain(|e| e.get("id").and_then(|i| i.as_str()) != Some(PLUGIN_ID));
    }
    let out = serde_json::to_string_pretty(&v).map_err(io::Error::other)? + "\n";
    log(&format!(
        "{} {PLUGIN_ID} in {}",
        if enable { "enable" } else { "disable" },
        path.display()
    ));
    put(&path, out.as_bytes(), 0o644, log)
}

/// The managed block, put first in `~/.ssh/config` so its settings win.
fn write_ssh_block(p: &Paths, hosts: &[String], log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let path = p.user(".ssh/config");
    let text = fs::read_to_string(&path).unwrap_or_default();
    let rest = strip_block(&text);
    let sock = format!(
        "${{XDG_RUNTIME_DIR}}/{}/{}",
        layout::RUNTIME_SUBDIR,
        layout::SEAT_SOCKET
    );
    let block = format!(
        "{BLOCK_BEGIN}\nHost {}\n    IdentityAgent {sock}\n    ForwardAgent {sock}\n{BLOCK_END}\n\n",
        hosts.join(" ")
    );
    put(&path, (block + &rest).as_bytes(), 0o600, log)
}

fn strip_block(text: &str) -> String {
    let Some(start) = text.find(BLOCK_BEGIN) else {
        return text.to_owned();
    };
    let Some(end_rel) = text[start..].find(BLOCK_END) else {
        return text.to_owned();
    };
    let mut end = start + end_rel + BLOCK_END.len();
    while text[end..].starts_with('\n') {
        end += 1;
    }
    format!("{}{}", &text[..start], &text[end..])
}

/// Removes the seat's user part.
///
/// # Errors
///
/// Any file error.
pub fn uninstall(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    run(
        p,
        &[
            "systemctl",
            "--user",
            "disable",
            "--now",
            "remote-approval-proxy.service",
            "remote-approval-signer.service",
        ],
        log,
    );
    let config = p.user(".ssh/config");
    if let Ok(text) = fs::read_to_string(&config) {
        let rest = strip_block(&text);
        if rest != text {
            put(&config, rest.as_bytes(), 0o600, log)?;
        }
    }
    edit_shell_json(p, false, log)?;
    remove(
        &p.user(&format!(".config/omarchy/plugins/{PLUGIN_ID}")),
        log,
    )?;
    for f in [
        ".config/systemd/user/remote-approval-signer.service",
        ".config/systemd/user/remote-approval-proxy.service",
        &format!("{}/seat-agent-proxy", layout::USER_LIB_SUBDIR),
        ".config/remote-approval",
    ] {
        remove(&p.user(f), log)?;
    }
    remove_empty(&p.user(layout::USER_LIB_SUBDIR))?;
    run(p, &["systemctl", "--user", "daemon-reload"], log);
    Ok(())
}
