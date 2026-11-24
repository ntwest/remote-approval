//! Run one challenge against several seats at once.
//!
//! Every seat gets the same challenge. The first signature the caller's `accept` passes wins;
//! Escape at any seat ends the race as a refusal. A seat that cannot answer, or whose signature
//! `accept` rejects, drops out and the others keep going. When the race ends, every other seat's
//! connection is shut, which closes its card. `race` judges no signature itself: `accept` does.

use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Instant;

use seat::{Outcome, TrustedCredential, ask};

/// One seat in the race and its forwarded agent connection.
#[derive(Debug)]
pub struct Contender {
    pub seat: String,
    pub stream: UnixStream,
}

/// How a race ended. `others` names every other seat with why it did not win, for the log.
#[derive(Debug)]
pub enum Finish {
    /// `seat` signed and `accept` passed it.
    Won {
        seat: String,
        signer: ssh_key::PublicKey,
        signature: Vec<u8>,
        others: Vec<(String, &'static str)>,
    },
    /// The owner said no at `seat`.
    Refused {
        seat: String,
        others: Vec<(String, &'static str)>,
    },
    /// No seat signed: each seat with its reason.
    NoneAnswered(Vec<(String, &'static str)>),
}

/// Asks every contender to sign `challenge` with a key in `trusted`, until `deadline`.
#[must_use]
pub fn race(
    contenders: &[Contender],
    trusted: &[TrustedCredential],
    challenge: &[u8],
    deadline: Instant,
    accept: &(dyn Fn(&ssh_key::PublicKey, &[u8]) -> bool + Sync),
) -> Finish {
    let mut reasons: Vec<Option<&'static str>> = vec![None; contenders.len()];
    let (tx, rx) = mpsc::channel::<(usize, Outcome)>();
    std::thread::scope(|scope| {
        for (i, c) in contenders.iter().enumerate() {
            let tx = tx.clone();
            let stream = c.stream.try_clone();
            scope.spawn(move || {
                let outcome = match stream {
                    Ok(s) => ask(&s, trusted, challenge, deadline),
                    Err(_) => Outcome::CannotAnswer("connection failed"),
                };
                // The race may be over; nobody is listening then.
                let _ = tx.send((i, outcome));
            });
        }
        drop(tx);

        let ended = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok((i, Outcome::Signed { signer, signature })) => {
                    if accept(&signer, &signature) {
                        break Some((i, Some((signer, signature))));
                    }
                    reasons[i] = Some("bad signature");
                }
                Ok((i, Outcome::Refused)) => break Some((i, None)),
                Ok((i, Outcome::CannotAnswer(why))) => reasons[i] = Some(why),
                // Every seat has answered, or the deadline passed.
                Err(_) => break None,
            }
        };

        // Wake every seat still asking: its thread returns and its card closes.
        let winner = ended.as_ref().map(|(i, _)| *i);
        for (i, c) in contenders.iter().enumerate() {
            if Some(i) != winner {
                let _ = c.stream.shutdown(Shutdown::Both);
            }
        }

        let others = |fill: &'static str| -> Vec<(String, &'static str)> {
            contenders
                .iter()
                .enumerate()
                .filter(|(i, _)| Some(*i) != winner)
                .map(|(i, c)| (c.seat.clone(), reasons[i].unwrap_or(fill)))
                .collect()
        };
        match ended {
            Some((i, Some((signer, signature)))) => Finish::Won {
                seat: contenders[i].seat.clone(),
                signer,
                signature,
                others: others("withdrawn"),
            },
            Some((i, None)) => Finish::Refused {
                seat: contenders[i].seat.clone(),
                others: others("withdrawn"),
            },
            None => Finish::NoneAnswered(others("deadline")),
        }
    })
}
