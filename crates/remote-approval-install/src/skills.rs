//! The agent skills that run `approval-seat`, installed into each agent's skill folder and
//! marked as ours, so only ours are ever replaced or removed.

use std::io;
use std::path::PathBuf;

use crate::{Paths, put, remove};

/// Marks a skill folder as installed by this program, so it is replaced and removed only when ours.
pub const SKILL_MARK: &str = ".installed-by-remote-approval";

/// Where agents read skills: Claude, and Grok through it; and Codex.
pub(crate) const SKILL_HOMES: [&str; 2] = [".claude/skills", ".codex/skills"];

/// The agent skills, each with its files: `seat`, the command the user types, and
/// `approval-seat`, which the agent uses when asked to change or show the seat.
pub(crate) const SKILLS: &[(&str, &[(&str, &str)])] = &[
    (
        "seat",
        &[
            ("SKILL.md", include_str!("../assets/skills/seat/SKILL.md")),
            (
                "agents/openai.yaml",
                include_str!("../assets/skills/seat/agents/openai.yaml"),
            ),
        ],
    ),
    (
        "approval-seat",
        &[(
            "SKILL.md",
            include_str!("../assets/skills/approval-seat/SKILL.md"),
        )],
    ),
];

/// Every skill folder this program owns, in every agent's skill home.
pub(crate) fn dirs(p: &Paths) -> Vec<std::path::PathBuf> {
    SKILL_HOMES
        .iter()
        .flat_map(|home| {
            SKILLS
                .iter()
                .map(move |(name, _)| p.user(&format!("{home}/{name}")))
        })
        .collect()
}

/// A skill folder already there that is not ours, which stops the install.
#[must_use]
pub(crate) fn conflict(p: &Paths) -> Option<PathBuf> {
    dirs(p)
        .into_iter()
        .find(|dir| dir.exists() && !dir.join(SKILL_MARK).is_file())
}

/// Writes every skill into every agent's folder, with our mark.
pub(crate) fn install(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    for home in SKILL_HOMES {
        for (name, files) in SKILLS {
            let dir = p.user(&format!("{home}/{name}"));
            for (file, text) in *files {
                put(&dir.join(file), text.as_bytes(), 0o644, log)?;
            }
            put(&dir.join(SKILL_MARK), b"", 0o644, log)?;
        }
    }
    Ok(())
}

/// Removes our skill folders; anyone else's stay.
pub(crate) fn uninstall(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    for dir in dirs(p) {
        if dir.join(SKILL_MARK).is_file() {
            remove(&dir, log)?;
        }
    }
    Ok(())
}

/// Whether every skill is in every agent's folder, marked as ours.
#[must_use]
pub(crate) fn installed(p: &Paths) -> bool {
    dirs(p).iter().all(|dir| dir.join(SKILL_MARK).is_file())
}
