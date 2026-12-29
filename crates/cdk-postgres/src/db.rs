use std::fmt;

use cdk_common::database::Error;
use cdk_sql_common::run_db_operation;
use cdk_sql_common::stmt::{Column, Statement};
use futures_util::{pin_mut, TryFutureExt, TryStreamExt};
use tokio_postgres::error::{DbError, SqlState};
use tokio_postgres::{Client, Error as PgError, Statement as PgStatement};

use crate::value::PgValue;

/// A PostgreSQL error of the mint database. Its text is the text of the PostgreSQL error, for
/// example "db error", because a mint response can contain it. Its debug text, which the logs use,
/// adds the source chain. A server error in the chain has only its severity, its SQLSTATE code and
/// its message, because its detail, hint and context can contain row values. Neither text contains
/// the parameters of a query or the connection string. The error has no source, because the text
/// of a server error contains its detail.
pub(crate) struct PgErrorChain(pub(crate) PgError);

impl fmt::Display for PgErrorChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for PgErrorChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut source = std::error::Error::source(&self.0);
        while let Some(error) = source {
            if let Some(db) = error.downcast_ref::<DbError>() {
                let (severity, code, message) = (db.severity(), db.code().code(), db.message());
                write!(f, ": {severity} {code}: {message}")?;
            } else {
                write!(f, ": {error}")?;
            }
            source = error.source();
        }
        Ok(())
    }
}

impl std::error::Error for PgErrorChain {}

#[inline(always)]
fn to_pgsql_error(err: PgErrorChain) -> Error {
    if let Some(err) = err.0.as_db_error() {
        let code = err.code().to_owned();
        if code == SqlState::INTEGRITY_CONSTRAINT_VIOLATION || code == SqlState::UNIQUE_VIOLATION {
            return Error::Duplicate;
        }

        if code == SqlState::T_R_DEADLOCK_DETECTED {
            return Error::Locked;
        }
    }

    Error::Database(Box::new(err))
}

#[inline(always)]
pub async fn pg_batch(conn: &Client, statement: Statement) -> Result<(), Error> {
    let (sql, _placeholder_values) = statement.to_sql()?;

    run_db_operation(
        &sql,
        conn.batch_execute(&sql).map_err(PgErrorChain),
        to_pgsql_error,
    )
    .await
}

// A failed prepare is logged like a failed query.
async fn pg_prepare(conn: &Client, sql: &str) -> Result<PgStatement, Error> {
    run_db_operation(sql, conn.prepare(sql).map_err(PgErrorChain), to_pgsql_error).await
}

#[inline(always)]
pub async fn pg_execute(conn: &Client, statement: Statement) -> Result<usize, Error> {
    let (sql, placeholder_values) = statement.to_sql()?;
    let prepared_statement = pg_prepare(conn, &sql).await?;

    run_db_operation(
        &sql,
        async {
            conn.execute_raw(
                &prepared_statement,
                placeholder_values
                    .iter()
                    .map(|x| x.into())
                    .collect::<Vec<PgValue>>(),
            )
            .await
            .map(|x| x as usize)
        }
        .map_err(PgErrorChain),
        to_pgsql_error,
    )
    .await
}

#[inline(always)]
pub async fn pg_fetch_one(
    conn: &Client,
    statement: Statement,
) -> Result<Option<Vec<Column>>, Error> {
    let (sql, placeholder_values) = statement.to_sql()?;
    let prepared_statement = pg_prepare(conn, &sql).await?;

    run_db_operation(
        &sql,
        async {
            let stream = conn
                .query_raw(
                    &prepared_statement,
                    placeholder_values
                        .iter()
                        .map(|x| x.into())
                        .collect::<Vec<PgValue>>(),
                )
                .await?;

            pin_mut!(stream);

            stream
                .try_next()
                .await?
                .map(|row| {
                    (0..row.len())
                        .map(|i| row.try_get::<_, PgValue>(i).map(|value| value.into()))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
        }
        .map_err(PgErrorChain),
        to_pgsql_error,
    )
    .await
}

#[inline(always)]
pub async fn pg_fetch_all(conn: &Client, statement: Statement) -> Result<Vec<Vec<Column>>, Error> {
    let (sql, placeholder_values) = statement.to_sql()?;
    let prepared_statement = pg_prepare(conn, &sql).await?;

    run_db_operation(
        &sql,
        async {
            let stream = conn
                .query_raw(
                    &prepared_statement,
                    placeholder_values
                        .iter()
                        .map(|x| x.into())
                        .collect::<Vec<PgValue>>(),
                )
                .await?;

            pin_mut!(stream);

            let mut rows = vec![];
            while let Some(row) = stream.try_next().await? {
                rows.push(
                    (0..row.len())
                        .map(|i| row.try_get::<_, PgValue>(i).map(|value| value.into()))
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }

            Ok(rows)
        }
        .map_err(PgErrorChain),
        to_pgsql_error,
    )
    .await
}

#[inline(always)]
pub async fn pg_pluck(conn: &Client, statement: Statement) -> Result<Option<Column>, Error> {
    let (sql, placeholder_values) = statement.to_sql()?;
    let prepared_statement = pg_prepare(conn, &sql).await?;

    run_db_operation(
        &sql,
        async {
            let stream = conn
                .query_raw(
                    &prepared_statement,
                    placeholder_values
                        .iter()
                        .map(|x| x.into())
                        .collect::<Vec<PgValue>>(),
                )
                .await?;

            pin_mut!(stream);

            stream
                .try_next()
                .await?
                .map(|row| row.try_get::<_, PgValue>(0).map(|value| value.into()))
                .transpose()
        }
        .map_err(PgErrorChain),
        to_pgsql_error,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::task::Poll;
    use std::time::Duration;

    use cdk_common::database::Error;
    use cdk_sql_common::database::{ConnectionWithTransaction, DatabaseExecutor};
    use cdk_sql_common::pool::Pool;
    use cdk_sql_common::stmt::query;

    use crate::{PgConfig, PgConnectionPool, PostgresConnection};

    const SECRET: &str = "m3-secret-value";

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    // Collects the log of this thread. A `tokio::test` runs each task on this thread.
    fn capture_log() -> (Log, tracing::subscriber::DefaultGuard) {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    fn database_url() -> String {
        std::env::var("CDK_MINTD_DATABASE_URL")
            .or_else(|_| std::env::var("PG_DB_URL"))
            .unwrap_or(
                "host=localhost user=cdk_user password=cdk_password dbname=cdk_mint port=5432"
                    .to_owned(),
            )
    }

    fn pool_in_new_schema(name: &str) -> (Arc<Pool<PgConnectionPool>>, String) {
        let schema = format!("{name}_{}", uuid::Uuid::new_v4().simple());
        let url = format!("{} schema={schema}", database_url());
        (Pool::new(PgConfig::from(url.as_str())), schema)
    }

    #[tokio::test]
    async fn query_error_log_has_the_source_chain_without_values() {
        let (pool, schema) = pool_in_new_schema("db_error_query");
        let conn = pool.get().await.unwrap();
        let create = "CREATE TABLE secret_row (id INTEGER PRIMARY KEY, secret TEXT CHECK (length(secret) < 5))";
        conn.batch(query(create).unwrap()).await.unwrap();
        let (log, guard) = capture_log();
        let insert = query("INSERT INTO secret_row (id, secret) VALUES (:id, :secret)")
            .unwrap()
            .bind("id", 1i64)
            .bind("secret", SECRET);
        let err = conn.execute(insert).await.unwrap_err();
        drop(guard);
        let log = log.text();
        let chain = r#"db error: ERROR 23514: new row for relation "secret_row" violates check constraint "secret_row_secret_check""#;
        assert!(log.contains(chain), "{log}");
        // The detail of this server error has the row, with the bound parameter.
        assert!(!log.contains(SECRET), "{log}");
        assert!(!log.contains("Failing row"), "{log}");
        // The mint logs a database error with its debug text, and a response contains its text.
        let debug = format!("{err:?}");
        assert!(debug.contains(chain), "{debug}");
        assert!(
            !debug.contains(SECRET) && !debug.contains("Failing row"),
            "{debug}"
        );
        assert_eq!(err.to_string(), "db error");
        assert!(std::error::Error::source(&err).is_none());
        let drop_schema = format!("DROP SCHEMA \"{schema}\" CASCADE");
        conn.batch(query(&drop_schema).unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn prepare_error_log_has_the_source_chain() {
        let (pool, schema) = pool_in_new_schema("db_error_prepare");
        let conn = pool.get().await.unwrap();
        let (log, guard) = capture_log();
        let insert = query("INSERT INTO missing_table (id) VALUES (:id)")
            .unwrap()
            .bind("id", 1i64);
        assert!(conn.execute(insert).await.is_err());
        drop(guard);
        let log = log.text();
        let chain = r#"db error: ERROR 42P01: relation "missing_table" does not exist"#;
        assert!(log.contains(chain), "{log}");
        let drop_schema = format!("DROP SCHEMA \"{schema}\" CASCADE");
        conn.batch(query(&drop_schema).unwrap()).await.unwrap();
    }

    // The next user of the connection must not be inside the transaction of a caller that went away.
    #[tokio::test]
    async fn dropped_transaction_does_not_stay_open_in_the_pool() {
        let schema = format!("db_dropped_{}", uuid::Uuid::new_v4().simple());
        let url = format!("{} schema={schema}", database_url());
        // With one connection, the next user always gets the connection of the transaction.
        let config = PgConfig::new(&url, None, Some(1), None);
        let pool = Pool::<PgConnectionPool>::new(config);
        let create = "CREATE TABLE written (id TEXT PRIMARY KEY)";
        let conn = pool.get().await.unwrap();
        conn.batch(query(create).unwrap()).await.unwrap();
        drop(conn);

        for step in ["begin", "commit", "rollback"] {
            for waits in 0.. {
                let conn = pool.get().await.unwrap();
                let mut statement: Pin<Box<dyn Future<Output = Result<(), Error>>>> =
                    if step == "begin" {
                        Box::pin(async { ConnectionWithTransaction::new(conn).await.map(drop) })
                    } else {
                        let tx = ConnectionWithTransaction::new(conn).await.unwrap();
                        write(&tx, &format!("{step} {waits}")).await.unwrap();
                        if step == "commit" {
                            Box::pin(tx.commit())
                        } else {
                            Box::pin(tx.rollback())
                        }
                    };
                let mut left = waits;
                let end = std::future::poll_fn(|cx| match statement.as_mut().poll(cx) {
                    Poll::Ready(end) => Poll::Ready(Some(end)),
                    Poll::Pending if left == 0 => Poll::Ready(None),
                    Poll::Pending => {
                        left -= 1;
                        Poll::Pending
                    }
                })
                .await;
                drop(statement);

                let conn = pool.get().await.unwrap();
                let before = rows(&*conn).await;
                write(&*conn, &format!("next {step} {waits}"))
                    .await
                    .unwrap();
                conn.batch(query("ROLLBACK").unwrap()).await.unwrap();
                let after = rows(&*conn).await;
                assert_eq!(after, before + 1, "{step}, drop at wait {waits}");
                if let Some(end) = end {
                    end.unwrap();
                    assert!(waits > 0, "{step}: no statement was dropped");
                    break;
                }
            }
        }

        let conn = pool.get().await.unwrap();
        let drop_schema = format!("DROP SCHEMA \"{schema}\" CASCADE");
        conn.batch(query(&drop_schema).unwrap()).await.unwrap();

        async fn write(db: &impl DatabaseExecutor, id: &str) -> Result<usize, Error> {
            let insert = query("INSERT INTO written (id) VALUES (:id)")?.bind("id", id.to_owned());
            db.execute(insert).await
        }

        async fn rows(db: &impl DatabaseExecutor) -> usize {
            let all = query("SELECT id FROM written").unwrap();
            db.fetch_all(all).await.unwrap().len()
        }
    }

    // The test does not use the test database, because its server can accept any password.
    #[tokio::test]
    async fn connection_error_log_has_the_source_chain_without_password() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let refused = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap_err();
        let (log, guard) = capture_log();
        let url = format!("host=127.0.0.1 port={port} user=m3 password={SECRET} sslmode=disable");
        let config = PgConfig::from(url.as_str());
        let stale = Arc::new(AtomicBool::new(false));
        let conn = PostgresConnection::new(config, Duration::from_secs(10), stale);
        assert!(conn.inner().await.is_err());
        drop(guard);
        let log = log.text();
        let chain = format!("PostgreSQL connection failed: error connecting to server: {refused}");
        assert!(log.contains(&chain), "{log}");
        assert!(!log.contains(SECRET), "{log}");
    }
}
