use std::time::{Duration, Instant};

use approval_msg::Challenge;
use race::{Contender, Finish, race};
use seat::testkit::{Mode, spawn};
use trust::testkit::SoftSkKey;
use trust::{CredentialKind, Issued, TrustedCredential, issue, verify};

const NOW: u64 = 1_800_000_000;

fn issued() -> Issued {
    issue(&Challenge {
        host_key_fingerprint: "SHA256:host".to_owned(),
        user: "ntw".to_owned(),
        uid: 1000,
        request_hash: [1; 32],
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        program: "/usr/bin/true".to_owned(),
        argv: vec!["/usr/bin/true".to_owned()],
        reported_chain: vec![],
        nonce: [3; 32],
        expires_unix: NOW + 25,
    })
    .expect("issues")
}

fn trusted(keys: &[&SoftSkKey]) -> Vec<TrustedCredential> {
    keys.iter()
        .map(|k| TrustedCredential {
            kind: CredentialKind::SshSk,
            key: k.public(),
        })
        .collect()
}

struct Run {
    finish: Finish,
    took: Duration,
    agents: Vec<std::thread::JoinHandle<()>>,
}

/// Races `seats` (name, mode) with every key in `keys` trusted, for at most `limit`.
fn run(seats: Vec<(&str, Mode)>, keys: &[&SoftSkKey], limit: Duration) -> Run {
    let list = trusted(keys);
    let iss = issued();
    let mut contenders = Vec::new();
    let mut agents = Vec::new();
    for (name, mode) in seats {
        let (stream, h) = spawn(mode);
        contenders.push(Contender {
            seat: name.to_owned(),
            stream,
        });
        agents.push(h);
    }
    let accept = |k: &ssh_key::PublicKey, sig: &[u8]| verify(&list, &iss, NOW, k, sig).is_ok();
    let start = Instant::now();
    let finish = race(&contenders, &list, iss.bytes(), start + limit, &accept);
    Run {
        finish,
        took: start.elapsed(),
        agents,
    }
}

fn joins_soon(h: &std::thread::JoinHandle<()>) -> bool {
    let until = Instant::now() + Duration::from_secs(3);
    while !h.is_finished() {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

#[test]
fn first_valid_signature_wins_and_others_are_closed() {
    let fast = SoftSkKey::generate();
    let slow = SoftSkKey::generate();
    let want = fast.public();
    let keys = [&fast, &slow];
    let r = run(
        vec![
            (
                "main",
                Mode::SignAfter(Duration::from_millis(50), vec![fast.clone()]),
            ),
            ("laptop", Mode::Silent),
        ],
        &keys,
        Duration::from_secs(5),
    );
    let Finish::Won {
        seat,
        signer,
        others,
        ..
    } = r.finish
    else {
        panic!("expected a win, got {:?}", r.finish);
    };
    assert_eq!(seat, "main");
    assert_eq!(signer.key_data(), want.key_data());
    assert_eq!(others, vec![("laptop".to_owned(), "withdrawn")]);
    // The silent seat's agent sees its connection end.
    for h in r.agents {
        assert!(
            joins_soon(&h),
            "a fake agent never saw its connection close"
        );
    }
}

#[test]
fn a_bad_signature_drops_out_and_others_continue() {
    let a = SoftSkKey::generate();
    let b = SoftSkKey::generate();
    let r = run(
        vec![
            ("main", Mode::KeysNoTouch(vec![a.clone()])),
            (
                "laptop",
                Mode::SignAfter(Duration::from_millis(200), vec![b.clone()]),
            ),
        ],
        &[&a, &b],
        Duration::from_secs(5),
    );
    let Finish::Won { seat, others, .. } = r.finish else {
        panic!("expected a win, got {:?}", r.finish);
    };
    assert_eq!(seat, "laptop");
    assert_eq!(others, vec![("main".to_owned(), "bad signature")]);
}

#[test]
fn escape_at_one_seat_ends_the_race() {
    let a = SoftSkKey::generate();
    let b = SoftSkKey::generate();
    let r = run(
        vec![
            ("main", Mode::RefuseSign(vec![a.clone()])),
            (
                "laptop",
                Mode::SignAfter(Duration::from_secs(2), vec![b.clone()]),
            ),
        ],
        &[&a, &b],
        Duration::from_secs(5),
    );
    let Finish::Refused { seat, others } = r.finish else {
        panic!("expected a refusal, got {:?}", r.finish);
    };
    assert_eq!(seat, "main");
    assert_eq!(others, vec![("laptop".to_owned(), "withdrawn")]);
    assert!(r.took < Duration::from_secs(1), "took {:?}", r.took);
}

#[test]
fn every_seat_cannot_answer_lists_each_reason() {
    let a = SoftSkKey::generate();
    let r = run(
        vec![
            ("main", Mode::FailSign(vec![a.clone()])),
            ("laptop", Mode::Failure),
        ],
        &[&a],
        Duration::from_secs(5),
    );
    let Finish::NoneAnswered(mut why) = r.finish else {
        panic!("expected no answer, got {:?}", r.finish);
    };
    why.sort();
    assert_eq!(
        why,
        vec![
            ("laptop".to_owned(), "no trusted key offered"),
            ("main".to_owned(), "agent refused"),
        ]
    );
}

#[test]
fn a_silent_seat_does_not_hold_the_winner() {
    let a = SoftSkKey::generate();
    let r = run(
        vec![
            ("laptop", Mode::Silent),
            ("main", Mode::Keys(vec![a.clone()])),
        ],
        &[&a],
        Duration::from_secs(10),
    );
    assert!(matches!(r.finish, Finish::Won { ref seat, .. } if seat == "main"));
    assert!(r.took < Duration::from_secs(1), "took {:?}", r.took);
}

#[test]
fn a_silent_seat_runs_into_the_deadline() {
    let r = run(
        vec![("main", Mode::Silent)],
        &[],
        Duration::from_millis(300),
    );
    assert!(r.took < Duration::from_secs(1), "took {:?}", r.took);
    let Finish::NoneAnswered(why) = r.finish else {
        panic!("expected no answer, got {:?}", r.finish);
    };
    assert_eq!(why, vec![("main".to_owned(), "deadline")]);
}

#[test]
fn late_signature_after_a_win_is_ignored() {
    let early = SoftSkKey::generate();
    let late = SoftSkKey::generate();
    let want = early.public();
    let r = run(
        vec![
            (
                "laptop",
                Mode::SignAfter(Duration::from_millis(600), vec![late.clone()]),
            ),
            (
                "main",
                Mode::SignAfter(Duration::from_millis(100), vec![early.clone()]),
            ),
        ],
        &[&early, &late],
        Duration::from_secs(5),
    );
    let Finish::Won { seat, signer, .. } = r.finish else {
        panic!("expected a win, got {:?}", r.finish);
    };
    assert_eq!(seat, "main");
    assert_eq!(signer.key_data(), want.key_data());
    assert!(r.took < Duration::from_millis(500), "took {:?}", r.took);
}

#[test]
fn a_race_of_one_is_seat_ask() {
    let a = SoftSkKey::generate();
    let r = run(
        vec![("main", Mode::Keys(vec![a.clone()]))],
        &[&a],
        Duration::from_secs(5),
    );
    let Finish::Won { seat, others, .. } = r.finish else {
        panic!("expected a win, got {:?}", r.finish);
    };
    assert_eq!(seat, "main");
    assert_eq!(others, Vec::new());
}
