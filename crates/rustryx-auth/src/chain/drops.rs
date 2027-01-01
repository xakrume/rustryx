//! When the cached principals of each account were last dropped.
//!
//! Emptying a cache forgets what is in it, not what is on its way into it. A request reads the
//! account, resolves its roles and stores the principal a moment later. If the account is
//! disabled in between, the cache is emptied before the principal arrives, and the outdated
//! principal would then be served for as long as an entry lives.
//!
//! So every drop is a numbered moment, every entry carries the moment its authentication
//! started, and an entry counts only while no drop that concerns it is newer. The entry is
//! judged when it is read. A second check after storing it would not do: an authentication may
//! be cancelled at any await, and one cancelled before that check would leave its entry behind.

use std::collections::HashMap;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rustryx_core::ids::UserId;

/// A point in the sequence of drops. Take one before the first read of an authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Moment(u64);

#[derive(Debug)]
struct Log {
    /// The newest drop.
    latest: Moment,
    /// The newest drop that concerned everybody.
    everybody: Moment,
    /// The newest drop of each account since then.
    users: HashMap<UserId, Moment>,
}

/// The sequence of drops. Every write that makes a principal outdated must be committed before
/// its drop is recorded.
#[derive(Debug)]
pub(crate) struct Drops {
    capacity: usize,
    log: RwLock<Log>,
}

impl Drops {
    /// Remembers the drops of at most `capacity` accounts one by one. One more account turns
    /// all of them into a drop of everybody, which costs cache hits and never lets an outdated
    /// principal through.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            log: RwLock::new(Log {
                latest: Moment(0),
                everybody: Moment(0),
                users: HashMap::new(),
            }),
        }
    }

    // A poisoned lock is still usable: no code under it can stop halfway through a change.
    fn read(&self) -> RwLockReadGuard<'_, Log> {
        self.log.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Log> {
        self.log.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn now(&self) -> Moment {
        self.read().latest
    }

    pub(crate) fn drop_user(&self, user: UserId) {
        let mut log = self.write();
        let moment = Moment(log.latest.0 + 1);
        log.latest = moment;
        if log.users.len() >= self.capacity && !log.users.contains_key(&user) {
            log.everybody = moment;
            log.users.clear();
        } else {
            log.users.insert(user, moment);
        }
    }

    pub(crate) fn drop_everybody(&self) {
        let mut log = self.write();
        let moment = Moment(log.latest.0 + 1);
        log.latest = moment;
        log.everybody = moment;
        log.users.clear();
    }

    /// True when nothing read since `started` about `user` was dropped later.
    pub(crate) fn still_current(&self, started: Moment, user: Option<UserId>) -> bool {
        let log = self.read();
        started >= log.everybody
            && user
                .and_then(|user| log.users.get(&user))
                .is_none_or(|dropped| started >= *dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drop_ends_what_started_before_it_and_not_what_starts_after_it() {
        let drops = Drops::new(10);
        let (alice, bob) = (UserId::generate(), UserId::generate());
        let before = drops.now();
        assert!(drops.still_current(before, Some(alice)));
        drops.drop_user(alice);
        assert!(!drops.still_current(before, Some(alice)));
        assert!(drops.still_current(before, Some(bob)));
        assert!(drops.still_current(before, None));
        assert!(drops.still_current(drops.now(), Some(alice)));
    }

    #[test]
    fn a_drop_of_everybody_ends_every_earlier_start() {
        let drops = Drops::new(10);
        let alice = UserId::generate();
        drops.drop_user(alice);
        let before = drops.now();
        drops.drop_everybody();
        for user in [Some(alice), Some(UserId::generate()), None] {
            assert!(!drops.still_current(before, user));
            assert!(drops.still_current(drops.now(), user));
        }
    }

    #[test]
    fn must_not_forget_a_drop_when_more_accounts_are_dropped_than_fit() {
        let drops = Drops::new(3);
        let users: Vec<UserId> = (0..10).map(|_| UserId::generate()).collect();
        let before = drops.now();
        for user in &users {
            drops.drop_user(*user);
            assert!(drops.read().users.len() <= 3);
        }
        for user in &users {
            assert!(!drops.still_current(before, Some(*user)));
            assert!(drops.still_current(drops.now(), Some(*user)));
        }
    }

    #[test]
    fn dropping_a_known_account_again_costs_the_others_nothing() {
        let drops = Drops::new(1);
        let alice = UserId::generate();
        drops.drop_user(alice);
        let before = drops.now();
        drops.drop_user(alice);
        assert!(!drops.still_current(before, Some(alice)));
        assert!(drops.still_current(before, Some(UserId::generate())));
    }
}
