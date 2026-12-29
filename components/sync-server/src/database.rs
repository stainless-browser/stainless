//! SQLite and PostgreSQL behind the few things that the store needs, with the same queries. They
//! have parameters as `?1` and only signed numbers and bytes as values.

use anyhow::{Context, Result, anyhow, bail, ensure};
use rusqlite::OpenFlags;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_postgres_rustls::MakeRustlsConnect;

/// Each one starts from the version before. The number of them is the version of the database.
const MIGRATIONS: [&str; 2] = [
    include_str!("schema.sql"),
    "ALTER TABLE members ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;",
];
const WAIT: Duration = Duration::from_secs(10);
/// Numbers that other programs in the same PostgreSQL database hopefully do not use.
const SETUP_LOCK: i64 = 0x5374_6e6c_5379_0001;
const SERVER_LOCK: i64 = 0x5374_6e6c_5379_0002;

#[derive(Clone, Copy)]
pub enum Value<'a> {
    Number(i64),
    Bytes(&'a [u8]),
}

impl From<i64> for Value<'_> {
    fn from(value: i64) -> Self {
        Self::Number(value)
    }
}

impl<'a> From<&'a [u8]> for Value<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self::Bytes(value)
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for Value<'a> {
    fn from(value: &'a [u8; N]) -> Self {
        Self::Bytes(value)
    }
}

impl<'a> From<&'a Vec<u8>> for Value<'a> {
    fn from(value: &'a Vec<u8>) -> Self {
        Self::Bytes(value)
    }
}

/// The parameters of a query.
macro_rules! values {
    ($($value:expr),* $(,)?) => { &[$($crate::database::Value::from($value)),*] };
}
pub(crate) use values;

enum Cell {
    Null,
    Number(i64),
    Bytes(Vec<u8>),
}

pub struct Row(Vec<Cell>);

impl Row {
    fn take(&mut self, column: usize) -> Result<Cell> {
        let cell = self.0.get_mut(column).context("A column is missing")?;
        Ok(std::mem::replace(cell, Cell::Null))
    }

    pub fn number(&mut self, column: usize) -> Result<i64> {
        self.optional_number(column)?
            .context("The database has no number where one is needed")
    }

    pub fn optional_number(&mut self, column: usize) -> Result<Option<i64>> {
        match self.take(column)? {
            Cell::Number(number) => Ok(Some(number)),
            Cell::Null => Ok(None),
            Cell::Bytes(_) => bail!("The database has bytes instead of a number"),
        }
    }

    pub fn bytes(&mut self, column: usize) -> Result<Vec<u8>> {
        match self.take(column)? {
            Cell::Bytes(bytes) => Ok(bytes),
            _ => bail!("The database has no bytes where they are needed"),
        }
    }

    pub fn array<const N: usize>(&mut self, column: usize) -> Result<[u8; N]> {
        self.bytes(column)?
            .try_into()
            .map_err(|_| anyhow!("The database has an ID of a wrong length"))
    }
}

/// A database, or a transaction in it.
pub trait Queries {
    fn query(&mut self, sql: &str, values: &[Value]) -> Result<Vec<Row>>;

    /// Returns how many rows it changed.
    fn execute(&mut self, sql: &str, values: &[Value]) -> Result<u64>;

    fn row(&mut self, sql: &str, values: &[Value]) -> Result<Option<Row>> {
        Ok(self.query(sql, values)?.into_iter().next())
    }

    /// The number in the only row and column.
    fn number(&mut self, sql: &str, values: &[Value]) -> Result<i64> {
        self.row(sql, values)?
            .context("The database misses a row")?
            .number(0)
    }
}

pub enum Database {
    Sqlite {
        path: PathBuf,
        connection: rusqlite::Connection,
    },
    Postgres(Box<Postgres>),
}

pub enum Transaction<'a> {
    Sqlite(rusqlite::Transaction<'a>),
    Postgres(postgres::Transaction<'a>),
}

impl Database {
    pub fn open_file(path: &Path) -> Result<Self> {
        // SQLite would let others on the computer read a new file.
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?;
        let mut connection = rusqlite::Connection::open(path)?;
        connection.busy_timeout(WAIT)?;
        // Give space back, and overwrite what was deleted. The first works only before the tables.
        connection.pragma_update(None, "auto_vacuum", "FULL")?;
        connection.pragma_update(None, "secure_delete", true)?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        let transaction = connection.transaction()?;
        let version = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        for migration in missing_migrations(version)? {
            transaction.execute_batch(migration)?;
        }
        transaction.pragma_update(None, "user_version", latest_version()?)?;
        transaction.commit()?;
        Ok(Self::Sqlite {
            path: path.into(),
            connection,
        })
    }

    pub fn connect(address: &str) -> Result<Self> {
        Ok(Self::Postgres(Box::new(Postgres::connect(address)?)))
    }

    pub fn transaction(&mut self) -> Result<Transaction<'_>> {
        Ok(match self {
            Self::Sqlite { connection, .. } => Transaction::Sqlite(connection.transaction()?),
            Self::Postgres(postgres) => Transaction::Postgres(postgres.client()?.transaction()?),
        })
    }

    /// The file, if there is one.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Sqlite { path, .. } => Some(path),
            Self::Postgres(_) => None,
        }
    }

    pub fn size(&mut self) -> Result<i64> {
        let query = match self {
            Self::Sqlite { .. } => {
                "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size"
            }
            Self::Postgres(_) => "SELECT pg_database_size(current_database())",
        };
        self.number(query, &[])
    }

    /// Two servers would not know of each other's changes, so only one can use a database.
    /// PostgreSQL knows who does. A file is only on one computer, where the port is taken.
    pub fn lock_for_server(&mut self) -> Result<()> {
        match self {
            Self::Sqlite { .. } => Ok(()),
            Self::Postgres(postgres) => {
                postgres.serves = true;
                postgres.lock()
            }
        }
    }

    /// Connects again after PostgreSQL stopped. Returns whether that was necessary: then something
    /// else could have changed the database.
    pub fn reconnect(&mut self) -> Result<bool> {
        match self {
            Self::Sqlite { .. } => Ok(false),
            Self::Postgres(postgres) => postgres.reconnect(),
        }
    }

    /// Removes deleted data from the log of SQLite too. PostgreSQL does it when it cleans up.
    pub fn forget_deleted(&mut self) -> Result<()> {
        if let Self::Sqlite { connection, .. } = self {
            connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        Ok(())
    }
}

impl Transaction<'_> {
    pub fn commit(self) -> Result<()> {
        match self {
            Self::Sqlite(transaction) => transaction.commit()?,
            Self::Postgres(transaction) => transaction.commit()?,
        }
        Ok(())
    }
}

impl Queries for Database {
    fn query(&mut self, sql: &str, values: &[Value]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite { connection, .. } => sqlite_query(connection, sql, values),
            Self::Postgres(postgres) => postgres_query(postgres.client()?, sql, values),
        }
    }

    fn execute(&mut self, sql: &str, values: &[Value]) -> Result<u64> {
        match self {
            Self::Sqlite { connection, .. } => sqlite_execute(connection, sql, values),
            Self::Postgres(postgres) => postgres_execute(postgres.client()?, sql, values),
        }
    }
}

impl Queries for Transaction<'_> {
    fn query(&mut self, sql: &str, values: &[Value]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(transaction) => sqlite_query(transaction, sql, values),
            Self::Postgres(transaction) => postgres_query(transaction, sql, values),
        }
    }

    fn execute(&mut self, sql: &str, values: &[Value]) -> Result<u64> {
        match self {
            Self::Sqlite(transaction) => sqlite_execute(transaction, sql, values),
            Self::Postgres(transaction) => postgres_execute(transaction, sql, values),
        }
    }
}

fn latest_version() -> Result<u32> {
    Ok(u32::try_from(MIGRATIONS.len())?)
}

fn missing_migrations(version: u32) -> Result<&'static [&'static str]> {
    MIGRATIONS
        .get(usize::try_from(version)?..)
        .with_context(|| format!("A newer server made it (version {version})"))
}

/// Copies a database file to an empty or new file, while a server uses it. The copy has nothing
/// that was deleted before.
pub fn back_up(database: &Path, file: &Path) -> Result<()> {
    let to = file
        .to_str()
        .context("The path of the backup is not UTF-8")?;
    rusqlite::Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|database| {
            database.busy_timeout(WAIT)?;
            database.execute("VACUUM INTO ?1", [to])
        })
        .with_context(|| format!("Cannot copy the database {}", database.display()))?;
    Ok(())
}

impl rusqlite::ToSql for Value<'_> {
    fn to_sql(&self, parameter: rusqlite::types::Assign) -> rusqlite::Result<()> {
        match self {
            Self::Number(number) => number.to_sql(parameter),
            Self::Bytes(bytes) => bytes.to_sql(parameter),
        }
    }
}

impl rusqlite::types::FromSql for Cell {
    fn column_result(value: rusqlite::types::ValueRef) -> rusqlite::types::FromSqlResult<Self> {
        use rusqlite::types::{FromSqlError, ValueRef};
        match value {
            ValueRef::Null => Ok(Self::Null),
            ValueRef::Integer(number) => Ok(Self::Number(number)),
            ValueRef::Blob(bytes) => Ok(Self::Bytes(bytes.into())),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

fn sqlite_query(
    connection: &rusqlite::Connection,
    sql: &str,
    values: &[Value],
) -> Result<Vec<Row>> {
    let mut statement = connection.prepare_cached(sql)?;
    let columns = statement.column_count();
    let rows = statement.query_map(rusqlite::params_from_iter(values), |row| {
        (0..columns)
            .map(|column| row.get(column))
            .collect::<rusqlite::Result<_>>()
            .map(Row)
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn sqlite_execute(connection: &rusqlite::Connection, sql: &str, values: &[Value]) -> Result<u64> {
    let mut statement = connection.prepare_cached(sql)?;
    let changed = statement.execute(rusqlite::params_from_iter(values))?;
    Ok(u64::try_from(changed)?)
}

pub struct Postgres {
    config: postgres::Config,
    tls: MakeRustlsConnect,
    /// None only after connecting again failed.
    client: Option<postgres::Client>,
    serves: bool,
}

impl Postgres {
    fn connect(address: &str) -> Result<Self> {
        use rustls_platform_verifier::ConfigVerifierExt;
        // The error could have the password.
        let mut config: postgres::Config = address
            .parse()
            .map_err(|_| anyhow!("The address of the PostgreSQL database is wrong"))?;
        config
            .application_name("stainless-sync-server")
            .connect_timeout(WAIT);
        let tls = rustls::ClientConfig::with_platform_verifier()
            .context("Cannot read the certificates of this computer")?;
        let mut postgres = Self {
            config,
            tls: MakeRustlsConnect::new(tls),
            client: None,
            serves: false,
        };
        postgres.reconnect()?;
        Ok(postgres)
    }

    fn client(&mut self) -> Result<&mut postgres::Client> {
        self.client
            .as_mut()
            .context("There is no connection to PostgreSQL")
    }

    fn reconnect(&mut self) -> Result<bool> {
        if self
            .client
            .as_ref()
            .is_some_and(|client| !client.is_closed())
        {
            return Ok(false);
        }
        self.disconnect();
        let mut client = self
            .config
            .connect(self.tls.clone())
            .context("Cannot connect to PostgreSQL")?;
        prepare(&mut client).context("Cannot use the PostgreSQL database")?;
        self.client = Some(client);
        if self.serves {
            self.lock().inspect_err(|_| self.disconnect())?;
        }
        Ok(true)
    }

    fn lock(&mut self) -> Result<()> {
        // It ends with the connection.
        let row = self
            .client()?
            .query_one("SELECT pg_try_advisory_lock($1)", &[&SERVER_LOCK])?;
        ensure!(
            row.try_get::<_, bool>(0)?,
            "Another sync server uses this database"
        );
        Ok(())
    }

    /// The client waits for PostgreSQL when it ends, which is not possible on a thread that answers
    /// requests.
    fn disconnect(&mut self) {
        if let Some(client) = self.client.take()
            && std::thread::spawn(move || drop(client)).join().is_err()
        {
            eprintln!("Cannot close the connection to PostgreSQL");
        }
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        self.disconnect();
    }
}

fn prepare(client: &mut postgres::Client) -> Result<()> {
    let mut transaction = client.transaction()?;
    transaction.execute("SELECT pg_advisory_xact_lock($1)", &[&SETUP_LOCK])?;
    transaction.batch_execute(
        "CREATE TABLE IF NOT EXISTS stainless_sync_version (version BIGINT NOT NULL)",
    )?;
    let version: i64 = transaction
        .query_opt("SELECT version FROM stainless_sync_version", &[])?
        .map_or(Ok(0), |row| row.try_get(0))?;
    let missing = missing_migrations(u32::try_from(version)?)?;
    if !missing.is_empty() {
        for migration in missing {
            transaction.batch_execute(&postgres_schema(migration))?;
        }
        transaction.execute("DELETE FROM stainless_sync_version", &[])?;
        transaction.execute(
            "INSERT INTO stainless_sync_version (version) VALUES ($1)",
            &[&i64::from(latest_version()?)],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

/// The same tables with the words of PostgreSQL.
fn postgres_schema(sqlite: &str) -> String {
    [
        (
            "INTEGER PRIMARY KEY AUTOINCREMENT",
            "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY",
        ),
        (" INTEGER", " BIGINT"),
        (" BLOB", " BYTEA"),
        (") STRICT, WITHOUT ROWID;", ");"),
        (") STRICT;", ");"),
    ]
    .into_iter()
    .fold(sqlite.to_owned(), |schema, (from, to)| {
        schema.replace(from, to)
    })
}

fn postgres_values<'a>(values: &'a [Value]) -> Vec<&'a (dyn postgres::types::ToSql + Sync)> {
    values
        .iter()
        .map(|value| match value {
            Value::Number(number) => number as &(dyn postgres::types::ToSql + Sync),
            Value::Bytes(bytes) => bytes,
        })
        .collect()
}

fn postgres_query(
    client: &mut impl postgres::GenericClient,
    sql: &str,
    values: &[Value],
) -> Result<Vec<Row>> {
    client
        .query(&sql.replace('?', "$"), &postgres_values(values))?
        .iter()
        .map(|row| {
            let cells = row.columns().iter().enumerate().map(|(index, column)| {
                Ok(if *column.type_() == postgres::types::Type::BYTEA {
                    row.try_get::<_, Option<Vec<u8>>>(index)?.map(Cell::Bytes)
                } else {
                    row.try_get::<_, Option<i64>>(index)?.map(Cell::Number)
                }
                .unwrap_or(Cell::Null))
            });
            Ok(Row(cells.collect::<Result<_>>()?))
        })
        .collect()
}

fn postgres_execute(
    client: &mut impl postgres::GenericClient,
    sql: &str,
    values: &[Value],
) -> Result<u64> {
    Ok(client.execute(&sql.replace('?', "$"), &postgres_values(values))?)
}
