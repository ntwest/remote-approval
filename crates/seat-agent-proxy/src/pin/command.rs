use std::io::{self, Read};

use super::{Command, LONGEST_COMMAND};

/// The next command line, read a byte at a time so nothing after it is taken.
pub(super) fn read_command(stream: &mut impl Read) -> Command {
    let mut line = [0u8; LONGEST_COMMAND];
    let mut len = 0;
    loop {
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => match line.get_mut(len) {
                Some(slot) => {
                    *slot = byte[0];
                    len += 1;
                }
                None => return Command::Other,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(_) | Err(_) if len == 0 => return Command::End,
            Ok(_) | Err(_) => return Command::Other,
        }
    }
    match line.get(..len) {
        Some(b"FETCH") => Command::Fetch,
        Some(b"PIN") => Command::Pin,
        _ => Command::Other,
    }
}
