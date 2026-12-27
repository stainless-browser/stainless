//! Two messages between a new device and a paired one. Only in memory, as they last for minutes.

use crate::Refusal;
use actix_web::web::Bytes;
use serde::Deserialize;
use stainless_sync::Id;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Someone may have closed the window with the first code and asked for another one.
const MAX_PER_GROUP: usize = 5;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// From the new device.
    Request,
    /// From the paired one.
    Answer,
}

struct Mailbox {
    group: Id,
    end: Instant,
    messages: [Option<Bytes>; 2],
    news: Arc<Notify>,
}

/// By the ID that only the two devices can know.
#[derive(Default)]
pub struct Mailboxes(HashMap<Id, Mailbox>);

impl Mailboxes {
    fn remove_old(&mut self, now: Instant) {
        self.0.retain(|_, mailbox| mailbox.end > now);
    }

    /// Only a member can open one, so that others cannot fill the memory.
    pub fn open(&mut self, group: Id, id: Id, now: Instant) -> Result<(), Refusal> {
        self.remove_old(now);
        if self.0.contains_key(&id) {
            return Err(Refusal::Exists);
        }
        let of_group = self.0.values().filter(|mailbox| mailbox.group == group);
        if of_group.count() >= MAX_PER_GROUP {
            return Err(Refusal::TooManyRequests);
        }
        let mailbox = Mailbox {
            group,
            end: now + LIFETIME,
            messages: [None, None],
            news: Arc::default(),
        };
        self.0.insert(id, mailbox);
        Ok(())
    }

    /// Takes one message for each side.
    pub fn put(
        &mut self,
        id: &Id,
        side: Side,
        message: Bytes,
        now: Instant,
    ) -> Result<(), Refusal> {
        self.remove_old(now);
        let mailbox = self.0.get_mut(id).ok_or(Refusal::NotFound)?;
        let place = &mut mailbox.messages[side as usize];
        // The same one again is fine: the answer to the first try could be lost.
        if place.as_ref().is_some_and(|known| *known != message) {
            return Err(Refusal::Exists);
        }
        *place = Some(message);
        mailbox.news.notify_waiters();
        Ok(())
    }

    /// The message, if it is there, and what tells about a new one.
    pub fn get(
        &mut self,
        id: &Id,
        side: Side,
        now: Instant,
    ) -> Result<(Option<Bytes>, Arc<Notify>), Refusal> {
        self.remove_old(now);
        let mailbox = self.0.get(id).ok_or(Refusal::NotFound)?;
        let message = mailbox.messages[side as usize].clone();
        Ok((message, Arc::clone(&mailbox.news)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailboxes_end_and_are_few() {
        let mut mailboxes = Mailboxes::default();
        let now = Instant::now();
        let id = |number| [number; 16];
        for number in 0..5 {
            mailboxes.open(id(1), id(number), now).unwrap();
        }
        assert!(matches!(
            mailboxes.open(id(1), id(5), now),
            Err(Refusal::TooManyRequests)
        ));
        mailboxes.open(id(2), id(5), now).unwrap();
        assert!(matches!(
            mailboxes.open(id(2), id(5), now),
            Err(Refusal::Exists)
        ));

        let late = now + LIFETIME;
        let message = Bytes::from_static(b"message");
        mailboxes
            .put(&id(0), Side::Request, message.clone(), now)
            .unwrap();
        assert!(mailboxes.get(&id(0), Side::Request, late).is_err());
        assert!(mailboxes.put(&id(5), Side::Answer, message, late).is_err());
        assert!(mailboxes.0.is_empty());
        mailboxes.open(id(1), id(0), late).unwrap();
    }
}
