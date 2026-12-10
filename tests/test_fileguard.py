import hashlib
import os
import re
import sqlite3
import socket
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

from app import PROJECT_ROOT, app as default_app, create_app, ensure_port_available
from database import connect_db, init_db
from integrity import hash_file


class FileGuardWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = self.temp_dir.name
        self.database_path = os.path.join(self.root, "test.db")
        self.files_dir = os.path.join(self.root, "watched")
        os.makedirs(self.files_dir)
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key",
                "DATABASE": self.database_path,
            }
        )
        self.client = self.app.test_client()

    @staticmethod
    def browser_file(relative_path, content):
        content_bytes = content.encode("utf-8")
        return {
            "relative_path": relative_path,
            "sha256": hashlib.sha256(content_bytes).hexdigest(),
            "size": len(content_bytes),
        }

    @staticmethod
    def folder_snapshot(folder_path, windows_paths=False):
        snapshot = []
        for current_dir, _, file_names in os.walk(folder_path):
            for file_name in file_names:
                file_path = os.path.join(current_dir, file_name)
                relative_path = os.path.relpath(file_path, folder_path).replace(
                    os.sep, "/"
                )
                if windows_paths:
                    relative_path = relative_path.replace("/", "\\")
                digest, size = hash_file(file_path)
                snapshot.append(
                    {
                        "relative_path": relative_path,
                        "sha256": digest,
                        "size": size,
                    }
                )
        return sorted(snapshot, key=lambda record: record["relative_path"])

    def add_browser_folder(self, name, files):
        return self.client.post(
            "/monitor/add-folder",
            json={"folder_name": name, "files": files},
        )

    def test_hashing_uses_sha256_and_streams_file_content(self):
        path = os.path.join(self.root, "hash.txt")
        with open(path, "wb") as file_handle:
            file_handle.write(b"fileguard")
        digest, size = hash_file(path)
        self.assertEqual(
            digest,
            "ccd3585eb15160d5345cc5b0908b1ba25fb4baab9c37d4d5114a2985a79840f7",
        )
        self.assertEqual(size, 9)

    def test_browser_folder_scan_detects_changes_and_saves_results(self):
        first = self.browser_file("nested/unchanged.txt", "stable")
        removed = self.browser_file("removed.txt", "will disappear")
        response = self.add_browser_folder("watched", [first, removed])
        self.assertEqual(response.status_code, 201)
        folder_id = self._folder_id()

        with connect_db(self.database_path) as db:
            folder_baseline_count = db.execute(
                "SELECT COUNT(*) FROM folder_inventory"
            ).fetchone()[0]
        self.assertEqual(folder_baseline_count, 3)

        current = [
            self.browser_file("nested/unchanged.txt", "changed"),
            self.browser_file("nested/new.txt", "new file"),
        ]
        result_response = self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": current}
        )
        self.assertEqual(result_response.status_code, 200)
        scan_url = result_response.get_json()["redirect"]
        details_response = self.client.get(scan_url)
        self.assertEqual(details_response.status_code, 200)
        self.assertIn(b"nested/unchanged.txt", details_response.data)
        self.assertIn(b"nested/new.txt", details_response.data)

        with connect_db(self.database_path) as db:
            scan = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            statuses = {
                row["file_path"]: row["status"]
                for row in db.execute(
                    "SELECT file_path, status FROM scan_details WHERE scan_id = ?",
                    (scan["id"],),
                )
            }
            saved_hash = db.execute(
                "SELECT sha256 FROM folder_inventory WHERE relative_path = ?",
                ("nested/unchanged.txt",),
            ).fetchone()["sha256"]
        self.assertEqual(statuses["watched/nested/unchanged.txt"], "MODIFIED")
        self.assertEqual(statuses["watched/removed.txt"], "MISSING")
        self.assertEqual(statuses["watched/nested/new.txt"], "NEW")
        self.assertEqual(scan["modified_count"], 1)
        self.assertEqual(scan["missing_count"], 1)
        self.assertEqual(scan["new_count"], 1)
        self.assertEqual(saved_hash, first["sha256"])

        history = self.client.get("/history")
        self.assertEqual(history.status_code, 200)
        self.assertIn(b"View details", history.data)
        self.assertIn(b"Scan History", history.data)

        baseline_response = self.client.post(
            "/monitor/baseline",
            json={"type": "folder", "id": folder_id, "files": current},
        )
        self.assertEqual(baseline_response.status_code, 200)
        self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": current}
        )
        with connect_db(self.database_path) as db:
            latest_status = db.execute(
                "SELECT status FROM scan_details WHERE file_path = ? "
                "ORDER BY id DESC LIMIT 1",
                ("watched/nested/unchanged.txt",),
            ).fetchone()["status"]
        self.assertEqual(latest_status, "UNCHANGED")

    def test_all_scan_statuses_render_with_distinct_labels_and_filters(self):
        baseline = [
            self.browser_file("unchanged.txt", "same"),
            self.browser_file("modified.txt", "before"),
            self.browser_file("missing.txt", "removed"),
        ]
        self.assertEqual(self.add_browser_folder("colors", baseline).status_code, 201)
        current = [
            self.browser_file("unchanged.txt", "same"),
            self.browser_file("modified.txt", "after"),
            self.browser_file("new.txt", "added"),
        ]
        scan_response = self.client.post(
            "/scan",
            json={
                "type": "folder",
                "id": self._folder_id(),
                "files": current,
            },
        )
        self.assertEqual(scan_response.status_code, 200)

        results = self.client.get(scan_response.get_json()["redirect"])
        self.assertEqual(results.status_code, 200)
        stylesheet_response = self.client.get("/static/css/style.css")
        stylesheet = stylesheet_response.data
        stylesheet_response.close()
        colors = {
            "UNCHANGED": "green",
            "NEW": "blue",
            "MODIFIED": "orange",
            "MISSING": "red",
        }
        for status in ("UNCHANGED", "NEW", "MODIFIED", "MISSING"):
            status_bytes = status.encode("ascii")
            self.assertIn(b'data-result-status="' + status_bytes + b'"', results.data)
            status_slug = status.lower().encode("ascii")
            color = colors[status].encode("ascii")
            dot_rule = (
                b".status-"
                + status_slug
                + b" { background: var(--"
                + color
                + b"); }"
            )
            badge_rule = (
                b".status-pill.status-"
                + status_slug
                + b" { background: var(--"
                + color
                + b"-soft); color: var(--"
                + color
                + b"); }"
            )
            row_rule = (
                b".result-"
                + status_slug
                + b" td { background: var(--"
                + color
                + b"-soft); }"
            )
            self.assertIn(b'class="result-' + status_slug + b'"', results.data)
            self.assertIn(b'class="status-pill status-' + status_slug + b'"', results.data)
            self.assertIn(b'data-result-filter="' + status_bytes + b'"', results.data)
            self.assertIn(dot_rule, stylesheet)
            self.assertIn(badge_rule, stylesheet)
            self.assertIn(row_rule, stylesheet)
        self.assertIn(b"4 item(s) checked", results.data)
        summary = re.search(
            rb'<section class="result-summary-grid".*?</section>',
            results.data,
            re.DOTALL,
        )
        self.assertIsNotNone(summary)
        self.assertEqual(summary.group().count(b'<article class="result-summary'), 4)
        self.assertIn(b"FILE NAME", results.data)
        self.assertIn(b"RELATIVE PATH", results.data)
        self.assertIn(b"No files match this status", results.data)

        dashboard = self.client.get("/")
        self.assertIn(b"metric-icon icon-orange", dashboard.data)
        self.assertIn(b"metric-icon icon-red", dashboard.data)
        self.assertIn(b"metric-icon icon-blue", dashboard.data)
        history = self.client.get("/history")
        self.assertIn(b"count-orange", history.data)
        self.assertIn(b"count-red", history.data)
        self.assertIn(b"count-blue", history.data)
        monitor = self.client.get("/monitor")
        for status in ("UNCHANGED", "NEW", "MODIFIED", "MISSING"):
            self.assertIn(
                b'class="status-pill status-' + status.lower().encode("ascii") + b'"',
                monitor.data,
            )

    def test_nested_physical_folder_statuses_and_summary_counts(self):
        nested_dir = os.path.join(self.files_dir, "nested", "deep")
        os.makedirs(nested_dir)
        stable_path = os.path.join(nested_dir, "stable.txt")
        removed_path = os.path.join(self.files_dir, "remove.txt")
        kept_path = os.path.join(self.files_dir, "keep.txt")
        with open(stable_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("original")
        with open(removed_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("will be removed")
        with open(kept_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("unchanged")

        baseline = self.folder_snapshot(self.files_dir, windows_paths=True)
        added = self.add_browser_folder("watched", baseline)
        self.assertEqual(added.status_code, 201)
        folder_id = self._folder_id()
        scan_picker = self.client.get("/scan")
        self.assertIn(b"same folder from your computer", scan_picker.data)
        self.assertIn(b"fresh selection for every scan", scan_picker.data)
        self.assertIn(b"Scan Folder", scan_picker.data)
        self.assertIn(b"data-scan-progress", scan_picker.data)
        self.assertIn(b"Folder watched added", scan_picker.data)
        status_fields = {
            "UNCHANGED": "unchanged_count",
            "NEW": "new_count",
            "MODIFIED": "modified_count",
            "MISSING": "missing_count",
        }

        def scan_and_verify(expected_file_statuses):
            scan_response = self.client.post(
                "/scan",
                json={
                    "type": "folder",
                    "id": folder_id,
                    "files": self.folder_snapshot(self.files_dir),
                },
            )
            self.assertEqual(scan_response.status_code, 200)
            scan_page = self.client.get(scan_response.get_json()["redirect"])
            self.assertEqual(scan_page.status_code, 200)
            self.assertIn(b"Integrity check complete for watched.", scan_page.data)

            with connect_db(self.database_path) as db:
                scan = db.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
                ).fetchone()
                details = db.execute(
                    "SELECT file_path, status, message FROM scan_details "
                    "WHERE scan_id = ?",
                    (scan["id"],),
                ).fetchall()

            displayed_file_statuses = {
                detail["file_path"][len("watched/") :]: detail["status"]
                for detail in details
                if detail["message"] != "Folder"
            }
            self.assertEqual(len(details), len(expected_file_statuses))
            self.assertTrue(all(detail["message"] != "Folder" for detail in details))
            self.assertEqual(displayed_file_statuses, expected_file_statuses)
            for detail in details:
                self.assertNotIn("\\", detail["file_path"])
                self.assertNotIn(":", detail["file_path"])

            actual_status_counts = {
                status: sum(1 for detail in details if detail["status"] == status)
                for status in status_fields
            }
            stored_status_counts = {
                status: scan[field] for status, field in status_fields.items()
            }
            self.assertEqual(actual_status_counts, stored_status_counts)
            self.assertEqual(scan["total_checked"], len(details))
            self.assertEqual(scan_page.data.count(b"data-result-row"), len(details))

            summary = re.search(
                rb'<section class="result-summary-grid".*?</section>',
                scan_page.data,
                re.DOTALL,
            )
            self.assertIsNotNone(summary)
            summary_counts = [
                int(value)
                for value in re.findall(rb"<strong>(\d+)</strong>", summary.group())
            ]
            self.assertEqual(
                summary_counts,
                [
                    stored_status_counts["UNCHANGED"],
                    stored_status_counts["NEW"],
                    stored_status_counts["MODIFIED"],
                    stored_status_counts["MISSING"],
                ],
            )
            for status in status_fields:
                self.assertIn(
                    b'data-result-filter="' + status.encode("ascii") + b'"',
                    scan_page.data,
                )
            return scan_page.data

        unchanged_statuses = {
            "nested/deep/stable.txt": "UNCHANGED",
            "remove.txt": "UNCHANGED",
            "keep.txt": "UNCHANGED",
        }
        unchanged_page = scan_and_verify(unchanged_statuses)
        for path in unchanged_statuses:
            self.assertIn(
                b'data-result-status="UNCHANGED"', unchanged_page
            )
            self.assertIn(path.encode("ascii"), unchanged_page)

        new_path = os.path.join(self.files_dir, "nested", "new.txt")
        with open(new_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("new file")
        new_statuses = dict(unchanged_statuses)
        new_statuses["nested/new.txt"] = "NEW"
        new_page = scan_and_verify(new_statuses)
        self.assertIn(b'data-result-status="NEW"', new_page)
        self.assertIn(b"nested/new.txt", new_page)

        with open(stable_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("changed content")
        modified_statuses = dict(new_statuses)
        modified_statuses["nested/deep/stable.txt"] = "MODIFIED"
        modified_page = scan_and_verify(modified_statuses)
        self.assertIn(b'data-result-status="MODIFIED"', modified_page)
        self.assertIn(b"nested/deep/stable.txt", modified_page)

        os.remove(removed_path)
        missing_statuses = dict(modified_statuses)
        missing_statuses["remove.txt"] = "MISSING"
        missing_page = scan_and_verify(missing_statuses)
        self.assertIn(b'data-result-status="MISSING"', missing_page)
        self.assertIn(b"remove.txt", missing_page)

    def test_new_nested_items_remain_new_until_browser_baseline_update(self):
        initial = [
            self.browser_file("first.txt", "one"),
            self.browser_file("second.txt", "two"),
        ]
        self.assertEqual(self.add_browser_folder("watched", initial).status_code, 201)
        folder_id = self._folder_id()
        self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": initial}
        )
        with connect_db(self.database_path) as db:
            initial = db.execute(
                "SELECT file_path, status FROM scan_details "
                "WHERE scan_id = (SELECT MAX(id) FROM scans)"
            ).fetchall()
        self.assertEqual(
            {row["file_path"]: row["status"] for row in initial},
            {"watched/first.txt": "UNCHANGED", "watched/second.txt": "UNCHANGED"},
        )

        current = [
            self.browser_file("first.txt", "one"),
            self.browser_file("second.txt", "two"),
            self.browser_file("third.txt", "three"),
            self.browser_file("nested/inside.txt", "inside"),
        ]
        result = self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": current}
        )
        self.assertEqual(result.status_code, 200)
        result_page = self.client.get(result.get_json()["redirect"])
        self.assertIn(b"third.txt", result_page.data)
        with connect_db(self.database_path) as db:
            first_result = {
                row["file_path"]: row["status"]
                for row in db.execute(
                    "SELECT file_path, status FROM scan_details "
                    "WHERE scan_id = (SELECT MAX(id) FROM scans)"
                )
            }
        self.assertEqual(first_result["watched/first.txt"], "UNCHANGED")
        self.assertEqual(first_result["watched/second.txt"], "UNCHANGED")
        self.assertEqual(first_result["watched/third.txt"], "NEW")
        self.assertEqual(first_result["watched/nested/inside.txt"], "NEW")

        self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": current}
        )
        with connect_db(self.database_path) as db:
            repeated = db.execute(
                "SELECT COUNT(*) FROM scan_details "
                "WHERE scan_id = (SELECT MAX(id) FROM scans) AND file_path = ? "
                "AND status = 'NEW'",
                ("watched/third.txt",),
            ).fetchone()[0]
        self.assertEqual(repeated, 1)

        monitor = self.client.get("/monitor")
        self.assertIn(b"third.txt", monitor.data)
        self.assertIn(b"inside.txt", monitor.data)
        self.assertIn(b"nested", monitor.data)

        self.client.post(
            "/monitor/baseline",
            json={"type": "folder", "id": folder_id, "files": current},
        )
        self.client.post(
            "/scan", json={"type": "folder", "id": folder_id, "files": current}
        )
        with connect_db(self.database_path) as db:
            promoted = db.execute(
                "SELECT status FROM scan_details WHERE file_path = ? "
                "ORDER BY id DESC LIMIT 1",
                ("watched/third.txt",),
            ).fetchone()["status"]
        self.assertEqual(promoted, "UNCHANGED")

    def test_browser_file_checks_and_empty_or_invalid_selections(self):
        digest = hashlib.sha256(b"original").hexdigest()
        response = self.client.post(
            "/monitor/add-file",
            json={"file_name": "single.txt", "sha256": digest, "size": 8},
        )
        self.assertEqual(response.status_code, 201)
        with connect_db(self.database_path) as db:
            file_record = db.execute(
                "SELECT id, file_path, sha256 FROM monitored_files"
            ).fetchone()

        changed = self.browser_file("single.txt", "changed")
        scan = self.client.post(
            "/scan",
            json={"type": "file", "id": file_record["id"], "files": [changed]},
        )
        self.assertEqual(scan.status_code, 200)
        scan_url = scan.get_json()["redirect"]
        self.assertIn(b"single.txt", self.client.get(scan_url).data)
        with connect_db(self.database_path) as db:
            detail = db.execute(
                "SELECT status FROM scan_details WHERE scan_id = "
                "(SELECT MAX(id) FROM scans)"
            ).fetchone()
        self.assertEqual(detail["status"], "MODIFIED")

        update = self.client.post(
            "/monitor/baseline",
            json={"type": "file", "id": file_record["id"], "files": [changed]},
        )
        self.assertEqual(update.status_code, 200)
        self.client.post(
            "/monitor/remove-file/" + str(file_record["id"])
        )
        removed_file_results = self.client.get(scan_url)
        self.assertIn(b"single.txt", removed_file_results.data)
        self.assertNotIn(b"browser-file:", removed_file_results.data)
        empty_response = self.client.post(
            "/monitor/add-folder",
            json={"folder_name": "empty", "files": []},
        )
        self.assertEqual(empty_response.status_code, 400)
        self.assertIn("No files were selected", empty_response.get_json()["error"])
        invalid = self.client.post(
            "/monitor/add-folder",
            json={
                "folder_name": "bad",
                "files": [self.browser_file("../outside.txt", "x")],
            },
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertIn("invalid relative path", invalid.get_json()["error"])
        absolute_windows_path = self.client.post(
            "/monitor/add-folder",
            json={
                "folder_name": "absolute",
                "files": [self.browser_file(r"C:\outside.txt", "x")],
            },
        )
        self.assertEqual(absolute_windows_path.status_code, 400)
        self.assertIn(
            "invalid relative path", absolute_windows_path.get_json()["error"]
        )

    def _folder_id(self):
        with connect_db(self.database_path) as db:
            return db.execute(
                "SELECT id FROM monitored_folders ORDER BY id DESC LIMIT 1"
            ).fetchone()["id"]

    def test_existing_database_gets_browser_metadata_columns(self):
        legacy_path = os.path.join(self.root, "legacy.db")
        with closing(sqlite3.connect(legacy_path)) as db:
            db.executescript(
                """
                CREATE TABLE monitored_folders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    folder_path TEXT NOT NULL UNIQUE,
                    added_at TEXT NOT NULL
                );
                CREATE TABLE scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scanned_at TEXT NOT NULL,
                    total_checked INTEGER NOT NULL,
                    unchanged_count INTEGER NOT NULL,
                    modified_count INTEGER NOT NULL,
                    missing_count INTEGER NOT NULL,
                    new_count INTEGER NOT NULL,
                    error_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE scan_details (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    file_path TEXT NOT NULL,
                    previous_hash TEXT,
                    current_hash TEXT,
                    status TEXT NOT NULL,
                    message TEXT
                );
                INSERT INTO monitored_folders (folder_path, added_at)
                VALUES ('C:\\old\\folder', 'test');
                """
            )
        init_db(legacy_path)
        with closing(sqlite3.connect(legacy_path)) as db:
            folder_columns = {
                row[1] for row in db.execute("PRAGMA table_info(monitored_folders)")
            }
            detail_columns = {
                row[1] for row in db.execute("PRAGMA table_info(scan_details)")
            }
            existing_folder = db.execute(
                "SELECT folder_path, folder_name FROM monitored_folders"
            ).fetchone()
        self.assertIn("folder_name", folder_columns)
        self.assertIn("display_path", detail_columns)
        self.assertEqual(existing_folder, ("C:\\old\\folder", ""))

    def test_theme_controls_and_local_storage_script_are_available(self):
        for path in ("/", "/monitor", "/results", "/history"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn(b"data-theme-toggle", response.data)
        script = self.client.get("/static/js/main.js")
        self.assertEqual(script.status_code, 200)
        self.assertIn(b"fileguard-theme", script.data)
        script.close()

    def test_flask_uses_project_assets_and_detects_port_conflicts(self):
        self.assertEqual(self.app.root_path, PROJECT_ROOT)
        self.assertEqual(self.app.template_folder, os.path.join(PROJECT_ROOT, "templates"))
        self.assertEqual(self.app.static_folder, os.path.join(PROJECT_ROOT, "static"))
        self.assertIn(b"FileGuard", self.client.get("/").data)
        from wsgi import application

        self.assertIs(application, default_app)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            occupied_port = listener.getsockname()[1]
            with self.assertRaisesRegex(SystemExit, "already in use"):
                ensure_port_available("127.0.0.1", occupied_port)

    def test_production_environment_uses_persistent_database_and_secure_settings(self):
        persistent_database = os.path.join(self.root, "persistent", "fileguard.db")
        production_environment = {
            "FILEGUARD_ENV": "production",
            "FILEGUARD_SECRET_KEY": "test-production-secret",
            "FILEGUARD_DATABASE": persistent_database,
        }
        with patch.dict(os.environ, production_environment):
            production_app = create_app()
            self.assertEqual(production_app.config["SECRET_KEY"], "test-production-secret")
            self.assertEqual(production_app.config["DATABASE"], persistent_database)
            self.assertTrue(production_app.config["SESSION_COOKIE_SECURE"])
            self.assertTrue(production_app.config["SESSION_COOKIE_HTTPONLY"])
            self.assertEqual(production_app.config["SESSION_COOKIE_SAMESITE"], "Lax")
            self.assertFalse(production_app.config["DEBUG"])
            with connect_db(persistent_database) as db:
                db.execute(
                    "INSERT INTO monitored_files "
                    "(file_name, file_path, sha256, file_size, added_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    ("kept.txt", os.path.join(self.root, "kept.txt"), "a" * 64, 1, "test"),
                )

            create_app()
            with connect_db(persistent_database) as db:
                saved_count = db.execute(
                    "SELECT COUNT(*) FROM monitored_files WHERE file_name = ?",
                    ("kept.txt",),
                ).fetchone()[0]
            self.assertEqual(saved_count, 1)

    def test_production_requires_configured_secret_key(self):
        with patch.dict(os.environ, {"FILEGUARD_ENV": "production"}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "FILEGUARD_SECRET_KEY"):
                create_app()


if __name__ == "__main__":
    unittest.main()
