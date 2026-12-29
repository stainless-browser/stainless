//! A device of Stainless sync without a browser, to try a server and as an example for other
//! clients. It syncs short texts. docs/sync-protocol.md describes what it sends.

mod http;
mod state;

pub use http::Server;
pub use state::{Folder, Item, State, id_of};

use anyhow::{Context, Result, anyhow, bail, ensure};
use http::Reply;
use reqwest::Method;
use stainless_sync::{
    Change, Entry, Error, Group, GroupKeys, Id, JoinAnswer, JoinRequest, Kind, Page, PairingCode,
    Position, Progress, RecoveryKey, Role, Sealed, SecretKeys, decode_list, from_hex, to_hex,
};
use state::Pending;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// As long as the server keeps a mailbox.
const PAIRING_TIME: Duration = Duration::from_secs(10 * 60);
const WAIT_SECONDS: u64 = 30;

pub struct Device {
    folder: Folder,
    server: Server,
    state: State,
    keys: SecretKeys,
    group: Group,
    progress: Progress,
    /// Not yet during a recovery. Then nothing is saved.
    is_member: bool,
}

fn new_secret() -> Result<Zeroizing<[u8; 32]>> {
    let mut secret = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(secret.as_mut_slice())
        .map_err(|_| anyhow!("No random numbers are available"))?;
    Ok(secret)
}

fn parse_entries(list: &[u8]) -> Result<Vec<Entry>> {
    let entries = decode_list(list)?;
    Ok(entries
        .iter()
        .map(|entry| Entry::from_bytes(entry))
        .collect::<stainless_sync::Result<_>>()?)
}

impl Device {
    pub fn open(folder: Folder, certificate: Option<&[u8]>) -> Result<Self> {
        let state = folder.load()?;
        let server = Server::new(&state.server, certificate)?;
        Self::new(folder, server, state)
    }

    fn new(folder: Folder, server: Server, state: State) -> Result<Self> {
        Ok(Self {
            keys: state.keys()?,
            group: state.group()?,
            progress: state.progress()?,
            folder,
            server,
            state,
            is_member: true,
        })
    }

    fn set_up(
        folder: Folder,
        server: Server,
        secret: &[u8; 32],
        entries: &[Entry],
    ) -> Result<Self> {
        let state = State::new(&server, secret, entries);
        folder.save(&state)?;
        Self::new(folder, server, state)
    }

    /// Makes a group with this device. `keep` must store the recovery key before it returns.
    pub fn create(
        folder: Folder,
        server: Server,
        invitation: &str,
        keep: impl FnOnce(&RecoveryKey) -> Result<()>,
    ) -> Result<Self> {
        folder.ensure_new()?;
        let secret = new_secret()?;
        let recovery = RecoveryKey::generate()?;
        keep(&recovery)?;
        let keys = SecretKeys::from_device_secret(&secret)?;
        let (_, entry) = Group::create(&keys, &recovery.keys()?, http::unix_seconds())?;
        server.create_group(invitation, entry.to_bytes())?;
        Self::set_up(folder, server, &secret, &[entry])
    }

    /// Joins with the code of a paired device, which has to agree.
    pub fn join(folder: Folder, server: Server, code: &PairingCode, name: &str) -> Result<Self> {
        folder.ensure_new()?;
        let secret = new_secret()?;
        let keys = SecretKeys::from_device_secret(&secret)?;
        let request = code.seal_request(&JoinRequest::new(&keys, name)?)?;
        server.put_message(&code.mailbox(), "request", request)?;
        let answer = wait_for(&server, code, "answer")?;
        let answer = code.open_answer(&answer)?;
        let list = server.request(&keys, Method::GET, "/v1/entries", Vec::new())?;
        let entries = parse_entries(&list.done()?)?;
        answer.check(&Group::replay(&entries)?, &keys.id())?;
        Self::set_up(folder, server, &secret, &entries)
    }

    /// Joins with the recovery key and removes all other devices.
    pub fn recover(folder: Folder, server: Server, recovery: &RecoveryKey) -> Result<Self> {
        folder.ensure_new()?;
        let recovery = recovery.keys()?;
        let list = server.request(&recovery, Method::GET, "/v1/entries", Vec::new())?;
        let entries = parse_entries(&list.done()?)?;
        ensure!(
            Group::replay(&entries)?.is_member(&recovery.id()),
            "The server showed a list without this recovery key"
        );

        // Reads everything with the recovery key first. Once the old devices are removed, their
        // snapshots count for nobody.
        let secret = new_secret()?;
        let state = State::new(&server, &secret, &entries);
        let keys = SecretKeys::from_device_secret(&secret)?;
        let mut device = Self {
            keys: recovery,
            group: state.group()?,
            progress: Progress::default(),
            folder,
            server,
            state,
            is_member: false,
        };
        device.receive(0)?;

        let removed: Vec<_> = device
            .devices()
            .into_iter()
            .map(|(id, _)| (id, device.state.last_batch(&id)))
            .collect();
        device.change(&Change {
            add_devices: &[keys.member().clone()],
            remove_devices: &removed,
            new_recovery: None,
        })?;
        device.keys = keys;
        device.is_member = true;
        device.save()?;
        device.replace_snapshots()?;
        Ok(device)
    }

    pub fn id(&self) -> Id {
        self.keys.id()
    }

    /// The devices of the group, with the time when each was added.
    pub fn devices(&self) -> Vec<(Id, u64)> {
        self.group
            .members()
            .filter(|(member, _)| member.role == Role::Device)
            .map(|(member, added)| (member.id(), added))
            .collect()
    }

    /// All texts of a kind.
    pub fn items(&self, kind: Kind) -> &[Item] {
        self.state
            .items
            .get(&(kind as u8))
            .map_or(&[], Vec::as_slice)
    }

    fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.server
            .request(&self.keys, Method::GET, path, Vec::new())?
            .done()
    }

    fn post(&self, path: &str, body: Vec<u8>) -> Result<Reply> {
        self.server.request(&self.keys, Method::POST, path, body)
    }

    fn save(&mut self) -> Result<()> {
        if !self.is_member {
            return Ok(());
        }
        self.state.set_progress(&self.progress);
        self.folder.save(&self.state)
    }

    fn read_entries(&mut self) -> Result<()> {
        let path = format!("/v1/entries?from={}", self.state.entries.len());
        for entry in parse_entries(&self.get(&path)?)? {
            self.add_entry(&entry)?;
        }
        self.save()?;
        ensure!(
            !self.is_member || self.group.is_member(&self.id()),
            "Another device removed this one"
        );
        Ok(())
    }

    fn add_entry(&mut self, entry: &Entry) -> Result<()> {
        self.group.apply(entry)?;
        self.state.entries.push(to_hex(&entry.to_bytes()));
        Ok(())
    }

    fn apply(&mut self, sealed: &[u8]) -> Result<()> {
        let keys = GroupKeys::unlock(&self.group, &self.keys)?;
        let sealed = Sealed::from_bytes(sealed)?;
        let opened = sealed.check(&self.group)?.open(&keys)?;
        match &opened.position {
            Position::Batch { number, .. } => self.state.saw_batch(&opened.author, *number),
            Position::Snapshot(covers) => {
                for (device, &number) in covers {
                    self.state.saw_batch(device, number);
                }
            }
        }
        if self.progress.is_new(&opened)?
            && let Some((kind, content)) = &opened.content
        {
            let items = serde_json::from_slice(content).context("A device sent damaged data")?;
            self.state.add_items(*kind, items);
        }
        self.progress.advance(&opened);
        Ok(())
    }

    /// Fetches everything new. With `wait`, waits up to that many seconds for it.
    pub fn receive(&mut self, wait: u64) -> Result<()> {
        self.read_entries()?;
        let mut wait = wait;
        loop {
            let entries = self.state.entries.len();
            let page = fetch_page(&self.server, &self.keys, self.state.position, entries, wait)?;
            // The new data can be from a device that was added while this one waited.
            self.read_entries()?;
            wait = 0;
            for snapshot in page.snapshots {
                let snapshot = fetch_snapshot(&self.server, &self.keys, snapshot)?;
                self.apply(&snapshot).context(
                    "Cannot use a snapshot. Try again once another device made a new one",
                )?;
            }
            for batch in page.batches {
                match self.apply(&batch.sealed) {
                    // Its device was removed after the server sent this, and it does not count.
                    Err(_) if self.is_from_removed(&batch.sealed) => {}
                    result => result?,
                }
            }
            ensure!(
                page.more == 0 || page.position > self.state.position,
                "The server sent the same data again"
            );
            self.state.position = page.position;
            self.save()?;
            if page.more == 0 {
                return Ok(());
            }
        }
    }

    fn is_from_removed(&self, sealed: &[u8]) -> bool {
        let sealed = Sealed::from_bytes(sealed);
        sealed.is_ok_and(|sealed| sealed.check(&self.group).err() == Some(Error::NotAMember))
    }

    fn seal(&self, kind: Kind, position: &Position, items: &[Item]) -> Result<Vec<u8>> {
        let keys = GroupKeys::unlock(&self.group, &self.keys)?;
        let content = serde_json::to_vec(items)?;
        let sealed = Sealed::new(&self.group, &keys, &self.keys, kind, position, &content)?;
        Ok(sealed.to_bytes())
    }

    /// Sends a text to the other devices.
    pub fn send(&mut self, kind: Kind, text: &str) -> Result<()> {
        self.send_pending()?;
        self.receive(0)?;
        let number = self.state.last_batch(&self.id()) + 1;
        let previous = self.progress.applied(kind, &self.id());
        let item = Item {
            device: to_hex(&self.id()),
            number,
            text: text.to_owned(),
        };
        let position = Position::Batch { number, previous };
        let sealed = self.seal(kind, &position, std::slice::from_ref(&item))?;
        self.state.pending = Some(Pending {
            kind: kind as u8,
            number,
            previous,
            item,
            sealed: to_hex(&sealed),
        });
        // Saved first: if the answer gets lost, the same batch goes out again.
        self.save()?;
        self.send_pending()?;
        self.receive(0)
    }

    /// Sends what may not have arrived.
    pub fn send_pending(&mut self) -> Result<()> {
        let Some(pending) = self.state.pending.clone() else {
            return Ok(());
        };
        let sealed = from_hex(&pending.sealed).context("The saved batch is damaged")?;
        let reply = self.post("/v1/batches", sealed)?;
        if reply.is_outdated() {
            // A new key, or a snapshot has it already.
            self.receive(0)?;
            let kind = Kind::from_number(pending.kind).context("The saved batch is damaged")?;
            if self.progress.applied(kind, &self.id()) < pending.number {
                let position = Position::Batch {
                    number: pending.number,
                    previous: pending.previous,
                };
                let sealed = self.seal(kind, &position, &[pending.item])?;
                self.post("/v1/batches", sealed)?.done()?;
            }
        } else {
            reply.done()?;
        }
        self.state.pending = None;
        self.save()
    }

    /// Replaces the batches of a kind on the server.
    pub fn send_snapshot(&mut self, kind: Kind) -> Result<()> {
        self.receive(0)?;
        let covers: BTreeMap<_, _> = self
            .progress
            .iter()
            .filter(|((other, _), _)| *other == kind)
            .map(|((_, device), number)| (device, number))
            .collect();
        if covers.is_empty() {
            return Ok(());
        }
        let snapshot = self.seal(kind, &Position::Snapshot(covers), self.items(kind))?;
        self.post("/v1/snapshots", snapshot)?.done()?;
        Ok(())
    }

    /// After a device was removed, with the new key.
    fn replace_snapshots(&mut self) -> Result<()> {
        for kind in (0..=u8::MAX).filter_map(Kind::from_number) {
            self.send_snapshot(kind)?;
        }
        Ok(())
    }

    fn change(&mut self, change: &Change) -> Result<()> {
        let keys = GroupKeys::unlock(&self.group, &self.keys)?;
        let entry = self
            .group
            .next_entry(&self.keys, &keys, change, http::unix_seconds())?;
        self.post("/v1/entries", entry.to_bytes())?.done()?;
        self.add_entry(&entry)?;
        self.save()
    }

    /// Opens the mailbox of a code, which the user then enters on the new device.
    pub fn offer(&self) -> Result<PairingCode> {
        let code = PairingCode::generate()?;
        self.post("/v1/pairing", code.mailbox().to_vec())?.done()?;
        Ok(code)
    }

    /// Waits for the new device, and adds it if `agree` says yes to its name.
    pub fn add(
        &mut self,
        code: &PairingCode,
        agree: impl FnOnce(&str) -> Result<bool>,
    ) -> Result<bool> {
        let request = wait_for(&self.server, code, "request")?;
        let request = code.open_request(&request)?;
        if !agree(&request.name)? {
            return Ok(false);
        }
        self.receive(0)?;
        self.change(&Change {
            add_devices: &[request.member],
            ..Change::default()
        })?;
        let answer = code.seal_answer(&JoinAnswer::new(&self.group))?;
        self.server.put_message(&code.mailbox(), "answer", answer)?;
        Ok(true)
    }

    /// Removes another device. It keeps what it has, and gets nothing new.
    pub fn remove(&mut self, device: &Id) -> Result<()> {
        self.receive(0)?;
        ensure!(*device != self.id(), "Remove this device from another one");
        self.change(&Change {
            remove_devices: &[(*device, self.state.last_batch(device))],
            ..Change::default()
        })?;
        self.replace_snapshots()
    }
}

fn wait_for(server: &Server, code: &PairingCode, side: &str) -> Result<Vec<u8>> {
    let end = Instant::now() + PAIRING_TIME;
    while Instant::now() < end {
        if let Some(message) = server.read_message(&code.mailbox(), side, WAIT_SECONDS)? {
            return Ok(message);
        }
    }
    bail!("The other device did not answer in time")
}

fn fetch_page(
    server: &Server,
    keys: &SecretKeys,
    after: u64,
    entries: usize,
    wait: u64,
) -> Result<Page> {
    let path = format!("/v1/batches?after={after}&entries={entries}&wait={wait}");
    let page = server.request(keys, Method::GET, &path, Vec::new())?;
    Ok(Page::from_bytes(&page.done()?)?)
}

fn fetch_snapshot(server: &Server, keys: &SecretKeys, snapshot: u64) -> Result<Vec<u8>> {
    let path = format!("/v1/snapshots/{snapshot}");
    server.request(keys, Method::GET, &path, Vec::new())?.done()
}
