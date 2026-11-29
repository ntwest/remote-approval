//! Whether one sign request may be shown: the parsed request, and the key the seat config allows.
use std::sync::{PoisonError, RwLock};

use classify::{Kind, KnownHosts, Login, Target, classify, login_target};
use machine_config::UserHost;

use crate::Deps;
use crate::binds::Binds;
use crate::card::{self, Dest, Request};
use crate::keys::EnrolledKey;

use super::Front;

/// The request in sign data `data` for key blob `key`, once it may be shown: an approval still
/// valid at `now`, on the forwarded socket; or a login tied to a verified host on this
/// connection, or on the local socket a plain `publickey` login to the host its caller's
/// command line names, through the seat config's `[[host]]` aliases. `None` is logged.
pub(super) fn checked_request(
    data: &[u8],
    key: &[u8],
    binds: &Binds,
    front: &Front,
    now: u64,
    deps: &Deps,
) -> Option<Request> {
    let log = deps.log;
    Some(match classify(data) {
        Kind::Approval(_) if matches!(front, Front::Local(_)) => {
            log("refused: an approval challenge on the local socket");
            return None;
        }
        Kind::Approval(c) => {
            if now >= c.expires_unix {
                log("refused: challenge expired");
                return None;
            }
            Request::Approval(c)
        }
        Kind::Login(l) => {
            let dest = match front {
                Front::Local(c) if l.host_key_blob.is_none() => {
                    let Some(typed) = &c.destination else {
                        log("refused: a plain publickey login from a caller naming no host");
                        return None;
                    };
                    let hosts = deps.hosts.read().unwrap_or_else(PoisonError::into_inner);
                    // An alias the seat config does not list stays as typed.
                    let host = hosts.get(typed).unwrap_or(typed).clone();
                    Dest::Reported {
                        typed: typed.clone(),
                        host,
                    }
                }
                _ => Dest::Verified(verified_target(&l, binds, log)?),
            };
            if key != l.key_blob.as_slice() {
                log("refused: the login names another key than the one asked to sign");
                return None;
            }
            Request::Login(l, dest)
        }
        Kind::Refuse(why) => {
            log(&format!("refused: {why}"));
            return None;
        }
    })
}

/// Where login `l` goes, from the connection's verified binds. `None` is logged.
fn verified_target(l: &Login, binds: &Binds, log: fn(&str)) -> Option<Target> {
    if let Some(why) = binds.failed {
        log(&format!(
            "refused: login on a connection with an unverified hop: {why}"
        ));
        return None;
    }
    login_target(l, &binds.list)
        .map_err(|why| log(&format!("refused: {why}")))
        .ok()
}

/// The listed key with blob `blob`, if the seat config lets it sign `request`: an approval
/// needs the approval purpose; a login needs the login purpose and a `logins` entry naming its
/// user and its destination: any name a verified host's key has in `known_hosts`, or the
/// reported host.
/// `None` is logged.
pub(super) fn allowed_key(
    keys: &RwLock<Vec<EnrolledKey>>,
    blob: &[u8],
    request: &Request,
    known: &KnownHosts,
    log: fn(&str),
) -> Option<EnrolledKey> {
    let keys = keys.read().unwrap_or_else(PoisonError::into_inner);
    let Some(key) = keys
        .iter()
        .find(|k| k.public.to_bytes().is_ok_and(|b| b == blob))
    else {
        log("refused: a key the seat config does not list");
        return None;
    };
    let allowed = match request {
        Request::Approval(_) => key.purposes.approval,
        Request::Login(..) if !key.purposes.login => false,
        Request::Login(l, dest) => {
            let reported;
            let hosts = match dest {
                Dest::Verified(t) => {
                    let fp = card::fingerprint(&t.destination);
                    let names = known.names(&fp);
                    if names.is_empty() {
                        log(&format!(
                            "refused: no known_hosts name for the destination host key {fp}"
                        ));
                        return None;
                    }
                    names
                }
                Dest::Reported { host, .. } => {
                    reported = [host.clone()];
                    &reported[..]
                }
            };
            let named = |uh: &UserHost| hosts.iter().any(|h| uh.matches(&l.user, h));
            if !key.logins.iter().any(named) {
                // The user comes from the far end; Debug escapes anything odd in it. A host
                // with several names lists them all, split by `|`.
                log(&format!(
                    "refused: no logins entry of this key is {:?}@{}",
                    l.user,
                    hosts.join("|")
                ));
                return None;
            }
            true
        }
    };
    if !allowed {
        log("refused: the seat config does not allow this key for this purpose");
        return None;
    }
    // Owned, so the keys can be reloaded while this request waits for its turn and card.
    Some(key.clone())
}
