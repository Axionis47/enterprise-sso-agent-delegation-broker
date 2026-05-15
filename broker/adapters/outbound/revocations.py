from contextlib import closing
import json

import psycopg2


class PostgresRevocations:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def create_table(self) -> None:
        with closing(psycopg2.connect(self.dsn)) as connection, connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS delegation_revocations (
                        kind text NOT NULL,
                        reference text NOT NULL,
                        PRIMARY KEY (kind, reference)
                    )
                """)

    def revoke_session(self, session: str) -> None:
        self.insert("session", session)

    def revoke_grant(self, key: tuple[str, str, str]) -> None:
        self.insert("grant", json.dumps(key))

    def insert(self, kind: str, reference: str) -> None:
        with closing(psycopg2.connect(self.dsn)) as connection, connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO delegation_revocations VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (kind, reference),
                )

    def contains(self, session: str, grant: tuple[str, str, str]) -> bool:
        with closing(psycopg2.connect(self.dsn)) as connection, connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT EXISTS (SELECT 1 FROM delegation_revocations "
                    "WHERE (kind, reference) IN (('session', %s), ('grant', %s)))",
                    (session, json.dumps(grant)),
                )
                return cursor.fetchone()[0]
