use crate::crypto::{self, hpke};
use crate::*;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

const NOW: u64 = 1_800_000_000;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

fn device() -> SecretKeys {
    SecretKeys::from_device_secret(&crypto::random().unwrap()).unwrap()
}

fn recovery(byte: u8) -> SecretKeys {
    SecretKeys::from_recovery_key(&[byte; 32]).unwrap()
}

/// Two devices and a recovery key.
struct Fixture {
    group: Group,
    entries: Vec<Entry>,
    first: SecretKeys,
    second: SecretKeys,
    recovery: SecretKeys,
}

impl Fixture {
    fn new() -> Self {
        let (first, second, recovery) = (device(), device(), recovery(1));
        let (group, entry) = Group::create(&first, &recovery, NOW).unwrap();
        let mut fixture = Self {
            group,
            entries: vec![entry],
            first,
            second,
            recovery,
        };
        let added = [fixture.second.member().clone()];
        let entry = fixture.next(
            &fixture.first,
            &Change {
                add_devices: &added,
                ..Change::default()
            },
        );
        fixture.add(entry.unwrap());
        fixture
    }

    fn next(&self, author: &SecretKeys, change: &Change) -> Result<Entry> {
        let keys = GroupKeys::unlock(&self.group, author)?;
        self.group.next_entry(author, &keys, change, NOW)
    }

    fn add(&mut self, entry: Entry) {
        self.group.apply(&entry).unwrap();
        self.entries.push(entry);
    }

    fn remove_second(&self, last_batch: u64) -> Entry {
        let removed = [(self.second.id(), last_batch)];
        let change = Change {
            remove_devices: &removed,
            ..Change::default()
        };
        self.next(&self.first, &change).unwrap()
    }

    fn seal(&self, author: &SecretKeys, kind: Kind, position: Position, data: &[u8]) -> Sealed {
        let keys = GroupKeys::unlock(&self.group, author).unwrap();
        Sealed::new(&self.group, &keys, author, kind, &position, data).unwrap()
    }

    fn open(&self, reader: &SecretKeys, sealed: &Sealed) -> Result<Opened> {
        let keys = GroupKeys::unlock(&self.group, reader)?;
        sealed.check(&self.group)?.open(&keys)
    }
}

fn batch(number: u64, previous: u64) -> Position {
    Position::Batch { number, previous }
}

#[derive(Deserialize)]
struct Vectors {
    devices: Vec<DeviceVector>,
    recovery_keys: Vec<RecoveryVector>,
    group: String,
    entries: Vec<String>,
    head: String,
    group_keys: Vec<String>,
    data: Vec<DataVector>,
    pairing: PairingVector,
    request: RequestVector,
}

#[derive(Deserialize)]
struct RequestVector {
    server: String,
    method: String,
    path: String,
    body: String,
    unix_seconds: u64,
    authorization: String,
    page: String,
}

#[derive(Deserialize)]
struct PairingVector {
    code: String,
    mailbox: String,
    name: String,
    request: String,
    answer: String,
}

#[derive(Deserialize)]
struct DeviceVector {
    id: String,
    seeds: [String; 2],
}

#[derive(Deserialize)]
struct RecoveryVector {
    id: String,
    key: String,
    text: String,
}

#[derive(Deserialize)]
struct DataVector {
    sealed: String,
    kind: u8,
    content: String,
    author: String,
    after_entries: usize,
}

/// tests/vectors.py made these without this code.
#[test]
fn reads_the_vectors_of_another_program() {
    let vectors: Vectors = serde_json::from_str(include_str!("../tests/vectors.json")).unwrap();
    let mut members: Vec<_> = vectors
        .devices
        .iter()
        .map(|vector| {
            let [sign, agree] = vector.seeds.each_ref().map(|seed| fixed(seed).into());
            let keys = SecretKeys::derive(Role::Device, &sign, &agree).unwrap();
            assert_eq!(keys.id(), fixed(&vector.id));
            keys
        })
        .collect();
    for vector in &vectors.recovery_keys {
        let key = RecoveryKey::from_text(&vector.text).unwrap();
        assert_eq!(*key.to_text(), vector.text);
        let keys = key.keys().unwrap();
        let same = SecretKeys::from_recovery_key(&fixed(&vector.key)).unwrap();
        assert_eq!(keys.member(), same.member());
        assert_eq!(keys.id(), fixed(&vector.id));
        members.push(keys);
    }
    let [first, second, third, recovery, new_recovery] = members.as_slice() else {
        panic!("The vectors have five members");
    };

    let entries: Vec<_> = vectors
        .entries
        .iter()
        .map(|entry| Entry::from_bytes(&hex(entry)).unwrap())
        .collect();
    let group = Group::replay(&entries).unwrap();
    assert_eq!(group.id(), &fixed(&vectors.group));
    assert_eq!(group.head(), (3, fixed(&vectors.head)));
    let mut current: Vec<_> = group.members().map(|(member, _)| member.id()).collect();
    let mut expected = [third.id(), new_recovery.id()];
    current.sort();
    expected.sort();
    assert_eq!(current, expected);

    for (member, last_epoch) in [
        (first, 1),
        (recovery, 1),
        (second, 2),
        (third, 3),
        (new_recovery, 3),
    ] {
        let keys = GroupKeys::unlock(&group, member).unwrap();
        for (epoch, expected) in (1..).zip(&vectors.group_keys) {
            if epoch <= last_epoch {
                assert_eq!(keys.get(epoch).unwrap().as_slice(), hex(expected));
            } else {
                assert_eq!(keys.get(epoch), Err(Error::NoKey));
            }
        }
    }

    let keys = GroupKeys::unlock(&group, third).unwrap();
    let mut refused = Vec::new();
    for (index, vector) in vectors.data.iter().enumerate() {
        let sealed = Sealed::from_bytes(&hex(&vector.sealed)).unwrap();
        let then = Group::replay(&entries[..vector.after_entries]).unwrap();
        let opened = sealed.check(&then).unwrap().open(&keys).unwrap();
        assert_eq!(opened.author, fixed(&vector.author));
        let (kind, content) = opened.content.unwrap();
        assert_eq!(kind as u8, vector.kind);
        assert_eq!(*content, hex(&vector.content));
        match sealed.check(&group) {
            Ok(_) => {}
            Err(Error::NotAMember) => refused.push(index),
            Err(error) => panic!("{error}"),
        }
    }
    // The batch after the last one that counts, and the snapshot of a removed device.
    assert_eq!(refused, [2, 4]);

    let vector = &vectors.pairing;
    let code = PairingCode::from_text(&vector.code).unwrap();
    assert_eq!(*code.to_text(), vector.code);
    assert_eq!(code.mailbox(), fixed(&vector.mailbox));
    let request = code.open_request(&hex(&vector.request)).unwrap();
    assert_eq!(request, JoinRequest::new(third, &vector.name).unwrap());
    let answer = code.open_answer(&hex(&vector.answer)).unwrap();
    assert_eq!(answer, JoinAnswer::new(&group));
    assert_eq!(answer.check(&group, &third.id()), Ok(()));

    let vector = &vectors.request;
    let authorization = Authorization::from_header(&vector.authorization).unwrap();
    assert_eq!(authorization.member(), &third.id());
    let request = Request {
        server: &vector.server,
        method: &vector.method,
        path: &vector.path,
        body: &hex(&vector.body),
    };
    assert_eq!(
        authorization.check(&group, &request, vector.unix_seconds),
        Ok(())
    );
    let page = Page {
        snapshots: vec![7],
        batches: vec![StoredBatch {
            position: 12,
            sealed: b"synthetic batch".to_vec(),
        }],
        more: 1,
        position: 12,
    };
    assert_eq!(page.to_bytes(), hex(&vector.page));
}

/// From the test vectors of RFC 9180, for the suite in use.
#[test]
fn hpke_follows_the_rfc() {
    let key = hpke::derive_private_key(&hex(
        "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3",
    ))
    .unwrap();
    assert_eq!(
        key.as_slice(),
        hex("317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2")
    );
    let mut sealed = hex(concat!(
        "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e",
        "0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
        "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d2917424",
        "65e902cd216f8908da49f8f96f",
    ));
    let info = b"Ode on a Grecian Urn";
    let opened = hpke::open(&key, info, b"Count-0", &sealed).unwrap();
    assert_eq!(opened.as_slice(), b"Beauty is truth, truth beauty");

    assert_eq!(
        hpke::open(&key, info, b"Count-1", &sealed),
        Err(Error::Damaged)
    );
    assert_eq!(
        hpke::open(&key, info, b"Count-0", &sealed[..64]),
        Err(Error::Damaged)
    );
    // A point that is not on the curve.
    sealed[64] ^= 1;
    assert_eq!(
        hpke::open(&key, info, b"Count-0", &sealed),
        Err(Error::Damaged)
    );
}

#[test]
fn devices_read_each_other() {
    let fixture = Fixture::new();
    for (author, reader) in [
        (&fixture.first, &fixture.second),
        (&fixture.second, &fixture.first),
    ] {
        for size in [0, 1, 511, 512, 5000, MAX_BATCH] {
            let data = vec![0; size];
            let sealed = fixture.seal(author, Kind::Bookmarks, batch(1, 0), &data);
            let sealed = Sealed::from_bytes(&sealed.to_bytes()).unwrap();
            let opened = fixture.open(reader, &sealed).unwrap();
            assert_eq!(opened.author, author.id());
            assert_eq!(opened.content.unwrap(), (Kind::Bookmarks, data.into()));
        }
    }
    let keys = GroupKeys::unlock(&fixture.group, &fixture.first).unwrap();
    for (position, limit) in [
        (batch(1, 0), MAX_BATCH),
        (Position::Snapshot(BTreeMap::new()), MAX_SNAPSHOT),
    ] {
        let data = vec![0; limit + 1];
        let sealed = Sealed::new(
            &fixture.group,
            &keys,
            &fixture.first,
            Kind::Vault,
            &position,
            &data,
        );
        assert_eq!(sealed, Err(Error::TooLarge));
    }
}

#[test]
fn the_server_sees_neither_content_nor_kind() {
    let fixture = Fixture::new();
    let marker = b"https://synthetic.example/";
    let names: Vec<_> = [Kind::Bookmarks, Kind::Settings]
        .into_iter()
        .map(|kind| {
            let sealed = fixture.seal(&fixture.first, kind, batch(1, 0), marker);
            let bytes = sealed.to_bytes();
            assert!(!bytes.windows(marker.len()).any(|window| window == marker));
            sealed.check(&fixture.group).unwrap().kind_name().to_vec()
        })
        .collect();
    assert_ne!(names[0], names[1]);

    let size = |length| {
        let data = vec![1; length];
        fixture
            .seal(&fixture.first, Kind::Bookmarks, batch(1, 0), &data)
            .to_bytes()
            .len()
    };
    assert_eq!(size(0), size(511));
    assert_eq!(size(10_000), size(10_100));
}

#[test]
fn any_changed_byte_is_refused() {
    let fixture = Fixture::new();
    let mut before = Group::replay(&fixture.entries[..1]).unwrap();
    let entry = fixture.entries[1].to_bytes();
    let sealed = fixture.seal(&fixture.first, Kind::Bookmarks, batch(1, 0), b"synthetic");
    let sealed = sealed.to_bytes();
    let flips = |bytes: &[u8]| {
        let bytes = bytes.to_vec();
        (0..bytes.len()).flat_map(move |index| {
            [1, 0x80].map(|bit| {
                let mut changed = bytes.clone();
                changed[index] ^= bit;
                changed
            })
        })
    };
    for changed in flips(&entry) {
        let result = Entry::from_bytes(&changed).and_then(|entry| before.apply(&entry));
        assert!(result.is_err());
        assert_eq!(before.head().0, 0);
    }
    for changed in flips(&sealed) {
        let result = Sealed::from_bytes(&changed)
            .and_then(|sealed| sealed.check(&fixture.group).map(|_| ()));
        assert!(result.is_err());
    }
    for bytes in [&entry, &sealed] {
        for length in 0..bytes.len() {
            assert!(Entry::from_bytes(&bytes[..length]).is_err());
            assert!(Sealed::from_bytes(&bytes[..length]).is_err());
        }
        let longer = [bytes.as_slice(), &[0]].concat();
        assert!(Entry::from_bytes(&longer).is_err());
        assert!(Sealed::from_bytes(&longer).is_err());
    }
}

#[test]
fn cbor_has_one_form_only() {
    assert_eq!(crypto::decode::<Vec<u64>>(&[0x81, 0x05]), Ok(vec![5]));
    for other in [
        // A longer number, a longer length, no length and something after the end.
        [0x81, 0x18, 0x05].as_slice(),
        &[0x98, 0x01, 0x05],
        &[0x9f, 0x05, 0xff],
        &[0x81, 0x05, 0x00],
    ] {
        assert_eq!(crypto::decode::<Vec<u64>>(other), Err(Error::Damaged));
    }
    assert_eq!(
        crypto::decode_versioned::<(u64, u64)>(&[0x82, 0x02, 0x00]),
        Err(Error::NewerVersion)
    );
}

#[test]
fn a_removed_device_gets_nothing_new() {
    let mut fixture = Fixture::new();
    let old = fixture.seal(&fixture.second, Kind::Bookmarks, batch(1, 0), b"old");
    let late = fixture.seal(&fixture.second, Kind::Bookmarks, batch(2, 1), b"late");
    let covers = BTreeMap::from([(fixture.second.id(), 1)]);
    let own_snapshot = Position::Snapshot(covers.clone());
    let own_snapshot = fixture.seal(&fixture.second, Kind::Bookmarks, own_snapshot, b"");
    let too_much = Position::Snapshot(BTreeMap::from([(fixture.second.id(), 2)]));
    let too_much = fixture.seal(&fixture.first, Kind::Bookmarks, too_much, b"");

    fixture.add(fixture.remove_second(1));
    assert_eq!(fixture.group.epoch(), 2);
    assert!(!fixture.group.is_member(&fixture.second.id()));

    // It has all ciphertext and its keys.
    let new = fixture.seal(&fixture.first, Kind::Bookmarks, batch(1, 0), b"new");
    assert_eq!(fixture.open(&fixture.second, &new), Err(Error::NoKey));
    assert!(fixture.open(&fixture.first, &new).is_ok());

    // What it sent before counts, but nothing after that.
    assert!(fixture.open(&fixture.first, &old).is_ok());
    for refused in [&late, &own_snapshot] {
        assert_eq!(
            fixture.open(&fixture.first, refused),
            Err(Error::NotAMember)
        );
    }
    assert_eq!(fixture.open(&fixture.first, &too_much), Err(Error::Damaged));
    let snapshot = fixture.seal(
        &fixture.first,
        Kind::Bookmarks,
        Position::Snapshot(covers),
        b"",
    );
    assert!(fixture.open(&fixture.recovery, &snapshot).is_ok());

    // It cannot change the list, or come back with the same keys.
    let change = Change {
        add_devices: &[device().member().clone()],
        ..Change::default()
    };
    let error = fixture.next(&fixture.second, &change).unwrap_err();
    assert_eq!(error, Error::NoKey);
    let change = Change {
        add_devices: &[fixture.second.member().clone()],
        ..Change::default()
    };
    let error = fixture.next(&fixture.first, &change).unwrap_err();
    assert_eq!(error, Error::NotAllowed);
}

#[test]
fn the_recovery_key_brings_back_a_group_without_devices() {
    let mut fixture = Fixture::new();
    let sealed = fixture.seal(&fixture.first, Kind::Bookmarks, batch(1, 0), b"kept");
    let (new, other_recovery) = (device(), recovery(2));

    let added = [new.member().clone()];
    let removed = [(fixture.first.id(), 1), (fixture.second.id(), 0)];
    let alone = Change {
        remove_devices: &removed[..1],
        ..Change::default()
    };
    let error = fixture.next(&fixture.recovery, &alone).unwrap_err();
    assert_eq!(error, Error::NotAllowed);

    let change = Change {
        add_devices: &added,
        remove_devices: &removed,
        ..Change::default()
    };
    fixture.add(fixture.next(&fixture.recovery, &change).unwrap());
    let opened = fixture.open(&new, &sealed).unwrap();
    assert_eq!(opened.content.unwrap().1.as_slice(), b"kept");

    // The new device replaces the recovery key, and the old one opens nothing new.
    let change = Change {
        new_recovery: Some(&other_recovery),
        ..Change::default()
    };
    fixture.add(fixture.next(&new, &change).unwrap());
    let sealed = fixture.seal(&new, Kind::Bookmarks, batch(1, 0), b"new");
    assert_eq!(fixture.open(&fixture.recovery, &sealed), Err(Error::NoKey));
    assert!(fixture.open(&other_recovery, &sealed).is_ok());
    assert!(!fixture.group.is_member(&fixture.recovery.id()));
}

#[test]
fn the_server_cannot_change_the_list() {
    let mut fixture = Fixture::new();
    let entries = fixture.entries.clone();
    let removal = fixture.remove_second(0);

    // Left out, repeated, swapped.
    let error = |entries: &[&Entry]| Group::replay(entries.iter().copied()).unwrap_err();
    assert_eq!(error(&[]), Error::MissingEntries);
    assert_eq!(error(&[&entries[1]]), Error::MissingEntries);
    assert_eq!(error(&[&entries[0], &removal]), Error::MissingEntries);
    assert_eq!(
        error(&[&entries[0], &entries[1], &entries[1]]),
        Error::NotNext
    );

    // Another list for the same group.
    let mut other = Group::replay(&entries[..1]).unwrap();
    let keys = GroupKeys::unlock(&other, &fixture.first).unwrap();
    let added = [device().member().clone()];
    let change = Change {
        add_devices: &added,
        ..Change::default()
    };
    let entry = other
        .next_entry(&fixture.first, &keys, &change, NOW)
        .unwrap();
    other.apply(&entry).unwrap();
    assert_eq!(fixture.group.apply(&entry), Err(Error::Forked));
    let sealed = fixture.seal(&fixture.first, Kind::Bookmarks, batch(1, 0), b"");
    assert_eq!(sealed.check(&other).unwrap_err(), Error::Forked);
    fixture.add(removal);
    assert_eq!(other.apply(&fixture.entries[2]), Err(Error::Forked));
    let sealed = fixture.seal(&fixture.first, Kind::Bookmarks, batch(1, 0), b"");
    assert_eq!(sealed.check(&other).unwrap_err(), Error::MissingEntries);

    // Another group.
    let stranger = Fixture::new();
    assert_eq!(
        fixture.group.apply(&stranger.entries[1]),
        Err(Error::OtherGroup)
    );
    let sealed = stranger.seal(&stranger.first, Kind::Bookmarks, batch(1, 0), b"");
    assert_eq!(sealed.check(&fixture.group).unwrap_err(), Error::OtherGroup);
}

/// Otherwise the server could invite someone with only the recovery key to a group of its own.
#[test]
fn a_group_needs_the_signature_of_its_recovery_key() {
    let owner = Fixture::new();
    let server = device();
    let (_, entry) = Group::create(&server, &recovery(9), NOW).unwrap();
    let mut parts: (
        minicbor::bytes::ByteVec,
        minicbor::bytes::ByteVec,
        minicbor::bytes::ByteVec,
    ) = minicbor::decode(&entry.to_bytes()).unwrap();
    // The server knows only the public keys.
    let own = crypto::encode(recovery(9).member());
    let stolen = crypto::encode(owner.recovery.member());
    let content = parts.0.to_vec();
    let at = content
        .windows(own.len())
        .position(|window| window == own)
        .unwrap();
    let content = [&content[..at], &stolen, &content[at + own.len()..]].concat();
    let message = [b"Stainless sync entry 1".as_slice(), &content].concat();
    parts.0 = content.into();
    parts.1 = server.sign(&message).unwrap().to_vec().into();
    let forged = Entry::from_bytes(&minicbor::to_vec(&parts).unwrap()).unwrap();
    assert_eq!(Group::replay([&forged]).unwrap_err(), Error::BadSignature);
}

#[test]
fn unusual_changes_are_refused() {
    let fixture = Fixture::new();
    let first = fixture.first.id();
    let second = fixture.second.id();
    let member = fixture.first.member().clone();
    let nobody = [0; 16];
    let removed: [&[(Id, u64)]; 4] = [
        &[],
        &[(first, 0)],
        &[(nobody, 0)],
        &[(second, 0), (second, 0)],
    ];
    for remove_devices in removed {
        let change = Change {
            remove_devices,
            ..Change::default()
        };
        assert_eq!(
            fixture.next(&fixture.first, &change),
            Err(Error::NotAllowed)
        );
    }
    let mut same_keys = device().member().clone();
    same_keys.agree = same_keys.sign;
    let mut off_curve = device().member().clone();
    off_curve.sign[64] ^= 1;
    let too_many: Vec<_> = (0..MAX_MEMBERS)
        .map(|_| device().member().clone())
        .collect();
    for add_devices in [
        [member].as_slice(),
        &[same_keys],
        &[recovery(3).member().clone()],
        &too_many,
    ] {
        let change = Change {
            add_devices,
            ..Change::default()
        };
        assert!(fixture.next(&fixture.first, &change).is_err());
    }
    assert_eq!(off_curve.validate(), Err(Error::NotAllowed));
    let too_long = vec![0; MAX_ENTRY + 1];
    assert_eq!(Entry::from_bytes(&too_long), Err(Error::TooLarge));

    let keys = GroupKeys::unlock(&fixture.group, &fixture.first).unwrap();
    for position in [
        batch(1, 1),
        Position::Snapshot(BTreeMap::from([(first, 0)])),
        Position::Snapshot(BTreeMap::from([(nobody, 1)])),
        Position::Snapshot(BTreeMap::from([(fixture.recovery.id(), 1)])),
    ] {
        let sealed = Sealed::new(
            &fixture.group,
            &keys,
            &fixture.first,
            Kind::Bookmarks,
            &position,
            b"",
        );
        assert!(sealed.is_err());
    }
    // The recovery key sends no data.
    let sealed = Sealed::new(
        &fixture.group,
        &keys,
        &fixture.recovery,
        Kind::Bookmarks,
        &batch(1, 0),
        b"",
    );
    assert_eq!(sealed, Err(Error::NotAMember));
}

/// The largest entry has the most members and removes one.
#[test]
fn a_full_group_fits_in_an_entry() {
    let mut fixture = Fixture::new();
    let devices: Vec<_> = (3..MAX_MEMBERS)
        .map(|_| device().member().clone())
        .collect();
    let change = Change {
        add_devices: &devices,
        ..Change::default()
    };
    fixture.add(fixture.next(&fixture.first, &change).unwrap());
    assert_eq!(fixture.group.members().count(), MAX_MEMBERS);
    fixture.add(fixture.remove_second(0));
    let entries: Vec<_> = fixture
        .entries
        .iter()
        .map(|entry| Entry::from_bytes(&entry.to_bytes()).unwrap())
        .collect();
    assert_eq!(
        Group::replay(&entries).unwrap().head(),
        fixture.group.head()
    );
}

#[test]
fn progress_notices_missing_and_repeated_batches() {
    let fixture = Fixture::new();
    let (first, second) = (fixture.first.id(), fixture.second.id());
    let opened = |kind, position| {
        let sealed = fixture.seal(&fixture.first, kind, position, b"");
        fixture.open(&fixture.second, &sealed).unwrap()
    };
    let one = opened(Kind::Bookmarks, batch(1, 0));
    let settings = opened(Kind::Settings, batch(2, 0));
    let three = opened(Kind::Bookmarks, batch(3, 1));
    let five = opened(Kind::Bookmarks, batch(5, 3));

    let mut progress = Progress::default();
    assert_eq!(progress.is_new(&three), Err(Error::MissingBatches));
    // Another kind does not matter.
    assert_eq!(progress.is_new(&settings), Ok(true));
    assert_eq!(progress.is_new(&one), Ok(true));
    progress.advance(&one);
    assert_eq!(progress.is_new(&one), Ok(false));
    assert_eq!(progress.is_new(&five), Err(Error::MissingBatches));

    // A snapshot fills the gap.
    let covers = BTreeMap::from([(first, 3), (second, 4)]);
    let snapshot = opened(Kind::Bookmarks, Position::Snapshot(covers));
    assert_eq!(progress.is_new(&snapshot), Ok(true));
    progress.advance(&snapshot);
    assert_eq!(progress.is_new(&snapshot), Ok(false));
    assert_eq!(progress.applied(Kind::Bookmarks, &second), 4);
    assert_eq!(progress.applied(Kind::Settings, &first), 0);
    assert_eq!(progress.is_new(&three), Ok(false));
    assert_eq!(progress.is_new(&five), Ok(true));
    let denies = opened(Kind::Bookmarks, batch(6, 1));
    assert_eq!(progress.is_new(&denies), Err(Error::Damaged));

    // An older snapshot takes nothing back.
    let older = Position::Snapshot(BTreeMap::from([(first, 1)]));
    progress.advance(&opened(Kind::Bookmarks, older));
    assert_eq!(progress.applied(Kind::Bookmarks, &first), 3);
}

#[test]
fn requests_work_once_here_and_now() {
    let mut fixture = Fixture::new();
    let request = Request {
        server: "https://sync.example",
        method: "POST",
        path: "/v1/batches",
        body: b"body",
    };
    let sent = Authorization::new(&fixture.second, &request, NOW).unwrap();
    let header = sent.to_header();
    let received = Authorization::from_header(&header).unwrap();
    assert_eq!(received, sent);
    let check = |request, now| received.check(&fixture.group, &request, now);
    assert_eq!(check(Request { ..request }, NOW + 300), Ok(()));
    assert_eq!(
        check(Request { ..request }, NOW + 301),
        Err(Error::WrongTime)
    );
    for changed in [
        Request {
            server: "https://other.example",
            ..request
        },
        Request {
            method: "GET",
            ..request
        },
        Request {
            path: "/v1/batches?after=1",
            ..request
        },
        Request {
            body: b"",
            ..request
        },
    ] {
        assert_eq!(check(changed, NOW), Err(Error::BadSignature));
    }
    for damaged in [
        "",
        "Basic 00",
        &header[..header.len() - 1],
        &format!("{header}é"),
    ] {
        assert_eq!(Authorization::from_header(damaged), Err(Error::Damaged));
    }

    fixture.add(fixture.remove_second(0));
    let result = received.check(&fixture.group, &request, NOW);
    assert_eq!(result, Err(Error::NotAMember));
}

#[test]
fn pairing_codes_are_read_as_people_type_them() {
    for _ in 0..50 {
        let code = PairingCode::generate().unwrap();
        let text = code.to_text();
        assert_eq!(text.len(), 32);
        let typed = text.to_lowercase().replace('-', " ").replace('0', "o");
        let typed = typed.replace('1', "l");
        let read = PairingCode::from_text(&typed).unwrap();
        assert_eq!(*read.to_text(), *text);
    }
    let text = PairingCode::generate().unwrap().to_text();
    let wrong_end = format!("{}Z", &text[..text.len() - 1]);
    for wrong in [
        "",
        &text[1..],
        &format!("{}0", *text),
        &text.replace('-', "U"),
        &wrong_end,
    ] {
        assert_eq!(PairingCode::from_text(wrong).err(), Some(Error::Damaged));
    }
}

#[test]
fn the_server_cannot_join_or_send_someone_elsewhere() {
    let mut fixture = Fixture::new();
    let code = PairingCode::generate().unwrap();
    let new = device();
    let request = JoinRequest::new(&new, " Synthetic Mac ").unwrap();
    assert_eq!(request.name, "Synthetic Mac");
    let sealed = code.seal_request(&request).unwrap();
    assert_eq!(code.open_request(&sealed), Ok(request));
    let other = PairingCode::generate().unwrap();
    assert_eq!(other.open_request(&sealed), Err(Error::Damaged));
    // A message cannot be sent back as the other one.
    assert_eq!(code.open_answer(&sealed), Err(Error::Damaged));
    for index in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert!(code.open_request(&changed).is_err());
    }
    for name in ["", " ", "two\nlines", &"x".repeat(MAX_DEVICE_NAME + 1)] {
        assert_eq!(JoinRequest::new(&new, name), Err(Error::NotAllowed));
    }
    let longest = JoinRequest::new(&new, &"x".repeat(MAX_DEVICE_NAME)).unwrap();
    assert!(code.seal_request(&longest).unwrap().len() <= MAX_PAIRING);
    // The recovery key joins in another way.
    assert_eq!(
        JoinRequest::new(&recovery(1), "name"),
        Err(Error::NotAllowed)
    );

    let before = fixture.group.clone();
    let added = [new.member().clone()];
    let change = Change {
        add_devices: &added,
        ..Change::default()
    };
    fixture.add(fixture.next(&fixture.first, &change).unwrap());
    let answer = JoinAnswer::new(&fixture.group);
    assert_eq!(answer.check(&fixture.group, &new.id()), Ok(()));
    assert_eq!(answer.check(&before, &new.id()), Err(Error::MissingEntries));
    let stranger = device().id();
    let result = answer.check(&fixture.group, &stranger);
    assert_eq!(result, Err(Error::NotAMember));
    // The same start and then another list, and another group.
    let mut forked = before;
    let change = Change {
        remove_devices: &[(fixture.second.id(), 0)],
        ..Change::default()
    };
    let keys = GroupKeys::unlock(&forked, &fixture.first).unwrap();
    let entry = forked
        .next_entry(&fixture.first, &keys, &change, NOW)
        .unwrap();
    forked.apply(&entry).unwrap();
    assert_eq!(answer.check(&forked, &new.id()), Err(Error::Forked));
    let other = Fixture::new().group;
    assert_eq!(answer.check(&other, &new.id()), Err(Error::OtherGroup));
}

#[test]
fn a_mistyped_recovery_key_is_noticed() {
    let text = RecoveryKey::generate().unwrap().to_text();
    assert_eq!(text.len(), 14 * 5 - 1);
    assert!(RecoveryKey::from_text(&text.to_lowercase()).is_ok());
    for (index, character) in text
        .char_indices()
        .filter(|(_, character)| *character != '-')
    {
        let other = if character == '7' { "8" } else { "7" };
        let mut typed = text.to_string();
        typed.replace_range(index..=index, other);
        let error = RecoveryKey::from_text(&typed).err();
        assert_eq!(error, Some(Error::Damaged));
    }
    assert!(RecoveryKey::from_text(&text[5..]).is_err());
}

/// The browser's C++ code is tested with a copy of them.
#[test]
fn the_browser_has_the_same_vectors() {
    let patches = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chromium/patches");
    let patch = std::fs::read_to_string(patches.join("0104-sync-format.patch")).unwrap();
    let added = include_str!("../tests/vectors.json")
        .lines()
        .map(|line| format!("+{line}\n"))
        .collect::<String>();
    assert!(patch.contains(&format!("@@\n{added}")));
}
