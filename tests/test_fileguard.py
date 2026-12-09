import os
import socket
import tempfile
import unittest
from unittest.mock import patch

from app import PROJECT_ROOT, app as default_app, create_app, ensure_port_available
from database import connect_db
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

    def test_file_and_folder_scan_detect_changes_and_persist_history(self):
        direct_path = os.path.join(self.root, "direct.txt")
        unchanged_path = os.path.join(self.files_dir, "unchanged.txt")
        removed_path = os.path.join(self.files_dir, "removed.txt")
        with open(direct_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("original")
        with open(unchanged_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("stable")
        with open(removed_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("will disappear")

        self.assertEqual(
            self.client.post("/monitor/add-file", data={"path": direct_path}).status_code,
            302,
        )
        self.assertEqual(
            self.client.post("/monitor/add-folder", data={"path": self.files_dir}).status_code,
            302,
        )
        with connect_db(self.database_path) as db:
            file_baseline = db.execute(
                "SELECT sha256 FROM monitored_files WHERE file_path = ?", (direct_path,)
            ).fetchone()["sha256"]
            folder_baseline_count = db.execute(
                "SELECT COUNT(*) FROM folder_inventory"
            ).fetchone()[0]
        self.assertEqual(folder_baseline_count, 2)

        first_scan = self.client.post("/scan", follow_redirects=True)
        self.assertIn(b"Unchanged", first_scan.data)
        with open(direct_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("changed")
        os.remove(removed_path)
        new_path = os.path.join(self.files_dir, "new.txt")
        with open(new_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("new file")

        result_response = self.client.post("/scan", follow_redirects=True)
        self.assertEqual(result_response.status_code, 200)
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
                "SELECT sha256 FROM monitored_files WHERE file_path = ?", (direct_path,)
            ).fetchone()["sha256"]
        self.assertEqual(statuses[direct_path], "MODIFIED")
        self.assertEqual(statuses[unchanged_path], "UNCHANGED")
        self.assertEqual(statuses[removed_path], "MISSING")
        self.assertEqual(statuses[new_path], "NEW")
        self.assertEqual(scan["modified_count"], 1)
        self.assertEqual(scan["missing_count"], 1)
        self.assertEqual(scan["new_count"], 1)
        self.assertEqual(saved_hash, file_baseline)

        details = self.client.get("/results/" + str(scan["id"]))
        self.assertEqual(details.status_code, 200)
        self.assertIn(b"PREVIOUS HASH", details.data)
        history = self.client.get("/history")
        self.assertEqual(history.status_code, 200)
        self.assertIn(b"View details", history.data)
        self.assertIn(b"Scan History", history.data)

        self.client.post("/monitor/baseline")
        self.client.post("/scan")
        with connect_db(self.database_path) as db:
            latest_status = db.execute(
                "SELECT status FROM scan_details WHERE file_path = ? "
                "ORDER BY id DESC LIMIT 1",
                (direct_path,),
            ).fetchone()["status"]
            new_file_status = db.execute(
                "SELECT status FROM scan_details WHERE file_path = ? "
                "ORDER BY id DESC LIMIT 1",
                (new_path,),
            ).fetchone()["status"]
        self.assertEqual(latest_status, "UNCHANGED")
        self.assertEqual(new_file_status, "UNCHANGED")

    def test_new_files_and_nested_folders_remain_new_until_baseline_update(self):
        first_path = os.path.join(self.files_dir, "first.txt")
        second_path = os.path.join(self.files_dir, "second.txt")
        for path, content in ((first_path, "one"), (second_path, "two")):
            with open(path, "w", encoding="utf-8") as file_handle:
                file_handle.write(content)

        self.client.post("/monitor/add-folder", data={"path": self.files_dir})
        self.client.post("/scan")
        with connect_db(self.database_path) as db:
            initial = db.execute(
                "SELECT file_path, status FROM scan_details "
                "WHERE scan_id = (SELECT MAX(id) FROM scans)"
            ).fetchall()
        self.assertEqual(
            {row["file_path"]: row["status"] for row in initial},
            {first_path: "UNCHANGED", second_path: "UNCHANGED"},
        )

        third_path = os.path.join(self.files_dir, "third.txt")
        with open(third_path, "w", encoding="utf-8") as file_handle:
            file_handle.write("three")
        result = self.client.post("/scan", follow_redirects=True)
        self.assertIn(b"third.txt", result.data)
        with connect_db(self.database_path) as db:
            first_result = {
                row["file_path"]: row["status"]
                for row in db.execute(
                    "SELECT file_path, status FROM scan_details "
                    "WHERE scan_id = (SELECT MAX(id) FROM scans)"
                )
            }
            saved_inventory = db.execute(
                "SELECT COUNT(*) FROM folder_inventory WHERE file_path = ?",
                (third_path,),
            ).fetchone()[0]
        self.assertEqual(first_result[first_path], "UNCHANGED")
        self.assertEqual(first_result[second_path], "UNCHANGED")
        self.assertEqual(first_result[third_path], "NEW")
        self.assertEqual(saved_inventory, 0)

        self.client.post("/scan")
        with connect_db(self.database_path) as db:
            repeated = db.execute(
                "SELECT COUNT(*) FROM scan_details "
                "WHERE scan_id = (SELECT MAX(id) FROM scans) AND file_path = ?",
                (third_path,),
            ).fetchone()[0]
            repeated_status = db.execute(
                "SELECT status FROM scan_details "
                "WHERE scan_id = (SELECT MAX(id) FROM scans) AND file_path = ?",
                (third_path,),
            ).fetchone()["status"]
        self.assertEqual(repeated, 1)
        self.assertEqual(repeated_status, "NEW")

        nested_folder = os.path.join(self.files_dir, "nested")
        os.makedirs(nested_folder)
        nested_file = os.path.join(nested_folder, "inside.txt")
        with open(nested_file, "w", encoding="utf-8") as file_handle:
            file_handle.write("inside")
        nested_results = self.client.post("/scan", follow_redirects=True)
        self.assertIn(b"Folder", nested_results.data)
        self.assertIn(b"status-pill status-new", nested_results.data)
        self.assertIn(b"result-new", nested_results.data)
        with connect_db(self.database_path) as db:
            statuses = {
                row["file_path"]: row["status"]
                for row in db.execute(
                    "SELECT file_path, status FROM scan_details "
                    "WHERE scan_id = (SELECT MAX(id) FROM scans)"
                )
            }
        self.assertEqual(statuses[first_path], "UNCHANGED")
        self.assertEqual(statuses[second_path], "UNCHANGED")
        self.assertEqual(statuses[third_path], "NEW")
        self.assertEqual(statuses[nested_folder], "NEW")
        self.assertEqual(statuses[nested_file], "NEW")

        monitor = self.client.get("/monitor")
        self.assertIn(b"third.txt", monitor.data)
        self.assertIn(b"inside.txt", monitor.data)
        self.assertIn(b"nested", monitor.data)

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
