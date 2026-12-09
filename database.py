import os
import sqlite3
from contextlib import contextmanager, closing


@contextmanager
def connect_db(database_path):
    database_directory = os.path.dirname(os.path.abspath(database_path))
    os.makedirs(database_directory, exist_ok=True)
    connection = sqlite3.connect(database_path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db(database_path):
    database_directory = os.path.dirname(os.path.abspath(database_path))
    os.makedirs(database_directory, exist_ok=True)
    with closing(sqlite3.connect(database_path, timeout=30)) as db:
        db.executescript(
            """
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS monitored_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                added_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitored_folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_path TEXT NOT NULL UNIQUE,
                folder_name TEXT NOT NULL DEFAULT '',
                added_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS folder_inventory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id INTEGER NOT NULL REFERENCES monitored_folders(id) ON DELETE CASCADE,
                file_path TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                UNIQUE(folder_id, relative_path)
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                total_checked INTEGER NOT NULL,
                unchanged_count INTEGER NOT NULL,
                modified_count INTEGER NOT NULL,
                missing_count INTEGER NOT NULL,
                new_count INTEGER NOT NULL,
                error_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS scan_details (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                file_path TEXT NOT NULL,
                display_path TEXT NOT NULL DEFAULT '',
                previous_hash TEXT,
                current_hash TEXT,
                status TEXT NOT NULL,
                message TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_scan_details_path_id
                ON scan_details(file_path, id DESC);
            """
        )
        folder_columns = {
            row[1] for row in db.execute("PRAGMA table_info(monitored_folders)")
        }
        if "folder_name" not in folder_columns:
            db.execute(
                "ALTER TABLE monitored_folders "
                "ADD COLUMN folder_name TEXT NOT NULL DEFAULT ''"
            )
        scan_detail_columns = {
            row[1] for row in db.execute("PRAGMA table_info(scan_details)")
        }
        if "display_path" not in scan_detail_columns:
            db.execute(
                "ALTER TABLE scan_details "
                "ADD COLUMN display_path TEXT NOT NULL DEFAULT ''"
            )
        db.commit()
