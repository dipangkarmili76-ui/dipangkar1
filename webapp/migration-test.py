import sqlite3
import unittest
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MIGRATION = ROOT / "migrations" / "0001_initial.sql"
WRANGLER_CONFIG = ROOT / "wrangler.toml"


class D1SchemaTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.db.executescript(MIGRATION.read_text(encoding="utf-8"))
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.execute(
            "INSERT INTO users(id,name,email,role,salt,password_hash,created_at) "
            "VALUES(?,?,?,?,?,?,unixepoch())",
            ("user-1", "Test Owner", "owner@example.test", "admin", "salt", "hash"),
        )

    def tearDown(self):
        self.db.close()

    def test_expected_tables_and_indexes_exist(self):
        tables = {
            row["name"]
            for row in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertTrue(
            {"users", "sessions", "chats", "messages", "usage", "auth_limits"} <= tables
        )
        indexes = {
            row["name"]
            for row in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        self.assertIn("chats_user_updated_idx", indexes)
        self.assertIn("messages_chat_id_idx", indexes)
        self.assertIn("auth_limits_updated_idx", indexes)

    def test_email_uniqueness_is_case_insensitive(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO users(id,name,email,role,salt,password_hash,created_at) "
                "VALUES('user-2','Other','OWNER@EXAMPLE.TEST','user','salt','hash',unixepoch())"
            )

    def test_user_deletion_cascades_to_sessions_chats_messages_and_usage(self):
        self.db.execute(
            "INSERT INTO sessions(token_hash,user_id,expires_at,created_at) "
            "VALUES('token-hash','user-1',unixepoch()+1000,unixepoch())"
        )
        self.db.execute(
            "INSERT INTO chats(id,user_id,title,created_at,updated_at,message_count) "
            "VALUES('chat-1','user-1','New chat',unixepoch(),unixepoch(),0)"
        )
        self.db.execute(
            "INSERT INTO messages(chat_id,role,content,created_at) "
            "VALUES('chat-1','user','hello',unixepoch())"
        )
        self.db.execute(
            "INSERT INTO usage(user_id,day,messages) VALUES('user-1','2026-12-30',1)"
        )
        self.db.execute("DELETE FROM users WHERE id='user-1'")
        for table in ("sessions", "chats", "messages", "usage"):
            count = self.db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
            self.assertEqual(count, 0, f"{table} rows should cascade")

    def test_daily_quota_upsert_is_atomic_and_enforces_limit(self):
        reservation_sql = (
            "INSERT INTO usage(user_id,day,messages) VALUES(?,?,1) "
            "ON CONFLICT(user_id,day) DO UPDATE SET messages=messages+1 "
            "WHERE usage.messages < ? RETURNING messages"
        )
        values = []
        for _ in range(20):
            row = self.db.execute(
                reservation_sql, ("user-1", "2026-12-30", 20)
            ).fetchone()
            self.assertIsNotNone(row)
            values.append(row["messages"])
        self.assertEqual(values, list(range(1, 21)))
        blocked = self.db.execute(
            reservation_sql, ("user-1", "2026-12-30", 20)
        ).fetchone()
        self.assertIsNone(blocked)

    def test_authentication_window_upsert_increments_atomically(self):
        sql = (
            "INSERT INTO auth_limits(scope,hits,updated_at) VALUES(?,1,unixepoch()) "
            "ON CONFLICT(scope) DO UPDATE SET "
            "hits=auth_limits.hits+1,updated_at=unixepoch() RETURNING hits"
        )
        hits = [
            self.db.execute(sql, ("ip-hash:minute-1",)).fetchone()["hits"]
            for _ in range(3)
        ]
        self.assertEqual(hits, [1, 2, 3])

    def test_message_role_constraint_rejects_arbitrary_roles(self):
        self.db.execute(
            "INSERT INTO chats(id,user_id,title,created_at,updated_at,message_count) "
            "VALUES('chat-1','user-1','New chat',unixepoch(),unixepoch(),0)"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO messages(chat_id,role,content,created_at) "
                "VALUES('chat-1','system','not allowed',unixepoch())"
            )


class WranglerConfigTests(unittest.TestCase):
    def test_worker_config_has_asset_and_d1_bindings_and_cleanup_cron(self):
        config = tomllib.loads(WRANGLER_CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(config["name"], "dipangkar-web")
        self.assertEqual(config["main"], "worker.js")
        self.assertTrue((ROOT / config["assets"]["directory"]).is_dir())
        self.assertEqual(config["assets"]["binding"], "ASSETS")
        self.assertEqual(config["d1_databases"][0]["binding"], "DB")
        self.assertEqual(config["d1_databases"][0]["database_name"], "dipangkar-db")
        self.assertEqual(config["d1_databases"][0]["database_id"], "REPLACE_WITH_D1_DATABASE_ID")
        self.assertEqual(config["d1_databases"][0]["migrations_dir"], "migrations")
        self.assertIn("17 * * * *", config["triggers"]["crons"])
        self.assertEqual(config["vars"]["ALLOW_REGISTRATION"], "false")
        self.assertEqual(config["vars"]["MAX_DAILY_MESSAGES_PER_USER"], "20")


if __name__ == "__main__":
    unittest.main(verbosity=2)
