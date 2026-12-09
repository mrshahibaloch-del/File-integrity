import os
import secrets
import socket
from datetime import datetime, timezone

from flask import Flask, flash, redirect, render_template, request, url_for

from database import connect_db, init_db
from integrity import hash_file, scan_folder


PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", 5000))


def ensure_port_available(host=HOST, port=PORT):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        try:
            server_socket.bind((host, port))
        except OSError as exc:
            raise SystemExit(
                "FileGuard cannot start because "
                + host
                + ":"
                + str(port)
                + " is already in use. Stop the existing local service and retry; "
                "FileGuard will not attach to or replace another application."
            ) from exc


def create_app(test_config=None):
    app = Flask(
        __name__,
        static_folder=os.path.join(PROJECT_ROOT, "static"),
        template_folder=os.path.join(PROJECT_ROOT, "templates"),
        instance_path=os.path.join(PROJECT_ROOT, "instance"),
    )
    environment = os.environ.get("FILEGUARD_ENV", "development").strip().lower()
    if environment == "prod":
        environment = "production"
    database_path = os.environ.get("FILEGUARD_DATABASE")
    if database_path:
        database_path = os.path.expanduser(database_path)
        if not os.path.isabs(database_path):
            database_path = os.path.join(PROJECT_ROOT, database_path)
    else:
        database_path = os.path.join(app.instance_path, "fileguard.db")
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("FILEGUARD_SECRET_KEY")
        or os.environ.get("FILEGUARD_SECRET"),
        DATABASE=database_path,
        ENVIRONMENT=environment,
        DEBUG=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=environment == "production",
    )
    if test_config:
        app.config.update(test_config)

    app.config["DEBUG"] = False
    if app.config["ENVIRONMENT"] == "production":
        app.config["SESSION_COOKIE_SECURE"] = True
    configured_database = os.path.expanduser(os.fspath(app.config["DATABASE"]))
    if not os.path.isabs(configured_database):
        configured_database = os.path.join(PROJECT_ROOT, configured_database)
    app.config["DATABASE"] = os.path.abspath(configured_database)
    if not app.config["SECRET_KEY"]:
        if app.config["ENVIRONMENT"] == "production":
            raise RuntimeError(
                "FILEGUARD_SECRET_KEY must be configured for production."
            )
        app.config["SECRET_KEY"] = secrets.token_urlsafe(32)

    os.makedirs(app.instance_path, exist_ok=True)
    init_db(app.config["DATABASE"])
    app.jinja_env.filters["path_basename"] = lambda path: os.path.basename(
        path.replace("\\", "/")
    )

    def now_utc():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def canonical_path(raw_path):
        if not raw_path or len(raw_path) > 4096:
            raise ValueError("Enter a valid path (up to 4096 characters).")
        return os.path.realpath(os.path.expanduser(raw_path.strip()))

    @app.get("/")
    def dashboard():
        with connect_db(app.config["DATABASE"]) as db:
            total_files = db.execute(
                "SELECT COUNT(DISTINCT file_path) FROM ("
                "SELECT file_path FROM monitored_files UNION ALL "
                "SELECT file_path FROM folder_inventory WHERE sha256 != '')"
            ).fetchone()[0]
            latest = db.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
            ).fetchone()
            activity = db.execute(
                "SELECT d.*, s.scanned_at FROM scan_details d "
                "JOIN scans s ON s.id = d.scan_id "
                "ORDER BY d.id DESC LIMIT 6"
            ).fetchall()
        return render_template(
            "dashboard.html",
            total_files=total_files,
            latest=latest,
            activity=activity,
        )

    @app.get("/monitor")
    def monitor():
        with connect_db(app.config["DATABASE"]) as db:
            files = db.execute(
                "SELECT mf.*, d.status AS status FROM monitored_files mf "
                "LEFT JOIN scan_details d ON d.id = ("
                " SELECT d2.id FROM scan_details d2 "
                " WHERE d2.file_path = mf.file_path ORDER BY d2.id DESC LIMIT 1)"
                " ORDER BY mf.file_name COLLATE NOCASE"
            ).fetchall()
            folders = db.execute(
                "SELECT f.*, COALESCE(SUM(CASE WHEN i.sha256 != '' THEN 1 ELSE 0 END), 0) "
                "AS file_count, COUNT(i.id) AS item_count FROM monitored_folders f "
                "LEFT JOIN folder_inventory i ON i.folder_id = f.id "
                "GROUP BY f.id ORDER BY f.folder_path COLLATE NOCASE"
            ).fetchall()
            inventory = db.execute(
                "SELECT i.file_path, i.file_name, i.file_size, i.sha256, f.folder_path, "
                "d.status AS status FROM folder_inventory i "
                "JOIN monitored_folders f ON f.id = i.folder_id "
                "LEFT JOIN scan_details d ON d.id = ("
                " SELECT d2.id FROM scan_details d2 "
                " WHERE d2.file_path = i.file_path ORDER BY d2.id DESC LIMIT 1)"
                " ORDER BY i.file_path COLLATE NOCASE"
            ).fetchall()
            latest_scan = db.execute(
                "SELECT id FROM scans ORDER BY id DESC LIMIT 1"
            ).fetchone()
            new_items = []
            if latest_scan:
                new_items = db.execute(
                    "SELECT file_path, message FROM scan_details "
                    "WHERE scan_id = ? AND status = 'NEW' ORDER BY file_path",
                    (latest_scan["id"],),
                ).fetchall()
        monitored_roots = [folder["folder_path"] for folder in folders]
        known_paths = {item["file_path"] for item in inventory}
        for item in new_items:
            try:
                is_in_monitored_folder = any(
                    os.path.commonpath((item["file_path"], root)) == root
                    and item["file_path"] != root
                    for root in monitored_roots
                )
            except ValueError:
                is_in_monitored_folder = False
            if is_in_monitored_folder and item["file_path"] not in known_paths:
                inventory.append(
                    {
                        "file_path": item["file_path"],
                        "file_name": os.path.basename(item["file_path"]),
                        "file_size": None,
                        "sha256": None,
                        "folder_path": None,
                        "status": "NEW",
                        "is_discovered": True,
                        "is_folder": item["message"] == "Folder",
                    }
                )
        return render_template(
            "monitor.html", files=files, folders=folders, inventory=inventory
        )

    @app.post("/monitor/add-file")
    def add_file():
        try:
            path = canonical_path(request.form.get("path", ""))
            if not os.path.isfile(path):
                raise ValueError("That path is not a file.")
            digest, size = hash_file(path)
            with connect_db(app.config["DATABASE"]) as db:
                db.execute(
                    "INSERT INTO monitored_files "
                    "(file_name, file_path, sha256, file_size, added_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (os.path.basename(path), path, digest, size, now_utc()),
                )
            flash("File added and its original SHA-256 baseline saved.", "success")
        except ValueError as exc:
            flash(str(exc), "error")
        except OSError as exc:
            flash("The file could not be read: " + str(exc), "error")
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                flash("That file is already being monitored.", "error")
            else:
                raise
        return redirect(url_for("monitor"))

    @app.post("/monitor/add-folder")
    def add_folder():
        try:
            path = canonical_path(request.form.get("path", ""))
            if not os.path.isdir(path):
                raise ValueError("That path is not a folder.")
            entries, errors = scan_folder(path)
            file_count = sum(1 for entry in entries if entry["kind"] == "file")
            with connect_db(app.config["DATABASE"]) as db:
                cursor = db.execute(
                    "INSERT INTO monitored_folders (folder_path, added_at) "
                    "VALUES (?, ?)",
                    (path, now_utc()),
                )
                folder_id = cursor.lastrowid
                db.executemany(
                    "INSERT INTO folder_inventory "
                    "(folder_id, file_path, relative_path, file_name, sha256, file_size) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            folder_id,
                            entry["path"],
                            os.path.relpath(entry["path"], path),
                            os.path.basename(entry["path"]),
                            entry["sha256"] or "",
                            entry["size"],
                        )
                        for entry in entries
                    ],
                )
            if errors:
                flash(
                    "Folder added with "
                    + str(file_count)
                    + " readable files. Some items could not be read; see scan results.",
                    "warning",
                )
            else:
                flash(
                    "Folder added; its "
                    + str(file_count)
                    + " file(s) are saved as the baseline.",
                    "success",
                )
        except ValueError as exc:
            flash(str(exc), "error")
        except OSError as exc:
            flash("The folder could not be scanned: " + str(exc), "error")
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                flash("That folder is already being monitored.", "error")
            else:
                raise
        return redirect(url_for("monitor"))

    @app.post("/monitor/remove-file/<int:file_id>")
    def remove_file(file_id):
        with connect_db(app.config["DATABASE"]) as db:
            db.execute("DELETE FROM monitored_files WHERE id = ?", (file_id,))
        flash("File removed from monitoring.", "success")
        return redirect(url_for("monitor"))

    @app.post("/monitor/remove-folder/<int:folder_id>")
    def remove_folder(folder_id):
        with connect_db(app.config["DATABASE"]) as db:
            db.execute("DELETE FROM monitored_folders WHERE id = ?", (folder_id,))
        flash("Folder and its saved inventory removed from monitoring.", "success")
        return redirect(url_for("monitor"))

    @app.post("/monitor/baseline")
    def update_baseline():
        refreshed = 0
        problems = []
        with connect_db(app.config["DATABASE"]) as db:
            files = db.execute(
                "SELECT id, file_path FROM monitored_files"
            ).fetchall()
            for record in files:
                try:
                    digest, size = hash_file(record["file_path"])
                    db.execute(
                        "UPDATE monitored_files SET sha256 = ?, file_size = ? WHERE id = ?",
                        (digest, size, record["id"]),
                    )
                    refreshed += 1
                except OSError as exc:
                    problems.append(record["file_path"] + ": " + str(exc))

            folders = db.execute(
                "SELECT id, folder_path FROM monitored_folders"
            ).fetchall()
            for folder in folders:
                try:
                    entries, errors = scan_folder(folder["folder_path"])
                    if errors:
                        problems.extend(errors)
                        continue
                    db.execute(
                        "DELETE FROM folder_inventory WHERE folder_id = ?",
                        (folder["id"],),
                    )
                    db.executemany(
                        "INSERT INTO folder_inventory "
                        "(folder_id, file_path, relative_path, file_name, sha256, file_size) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (
                                folder["id"],
                                entry["path"],
                                os.path.relpath(entry["path"], folder["folder_path"]),
                                os.path.basename(entry["path"]),
                                entry["sha256"] or "",
                                entry["size"],
                            )
                            for entry in entries
                        ],
                    )
                    refreshed += sum(1 for entry in entries if entry["kind"] == "file")
                except OSError as exc:
                    problems.append(folder["folder_path"] + ": " + str(exc))
        if problems:
            flash(
                "Updated " + str(refreshed) + " baseline item(s); "
                + str(len(problems))
                + " item(s) were left unchanged because they could not be read.",
                "warning",
            )
        else:
            flash("Baseline updated for " + str(refreshed) + " item(s).", "success")
        return redirect(url_for("monitor"))

    @app.post("/scan")
    def scan_now():
        with connect_db(app.config["DATABASE"]) as db:
            file_records = db.execute(
                "SELECT file_path, sha256 FROM monitored_files"
            ).fetchall()
            folder_records = db.execute(
                "SELECT id, folder_path FROM monitored_folders"
            ).fetchall()
            folder_paths = {folder["id"]: folder["folder_path"] for folder in folder_records}
            legacy_files = db.execute(
                "SELECT folder_id, relative_path FROM folder_inventory "
                "WHERE sha256 != ''"
            ).fetchall()
            for record in legacy_files:
                relative_dir = os.path.dirname(record["relative_path"])
                while relative_dir and relative_dir != os.curdir:
                    folder_path = folder_paths[record["folder_id"]]
                    dir_path = os.path.join(folder_path, relative_dir)
                    db.execute(
                        "INSERT OR IGNORE INTO folder_inventory "
                        "(folder_id, file_path, relative_path, file_name, sha256, file_size) "
                        "VALUES (?, ?, ?, ?, '', 0)",
                        (
                            record["folder_id"],
                            dir_path,
                            relative_dir,
                            os.path.basename(relative_dir),
                        ),
                    )
                    parent_dir = os.path.dirname(relative_dir)
                    if parent_dir == relative_dir:
                        break
                    relative_dir = parent_dir
            inventory_records = db.execute(
                "SELECT file_path, sha256 FROM folder_inventory"
            ).fetchall()

            baseline = {}
            for record in file_records + inventory_records:
                baseline.setdefault(record["file_path"], record["sha256"])

            current = {}
            scan_errors = []
            for folder in folder_records:
                entries, errors = scan_folder(folder["folder_path"])
                for entry in entries:
                    current.setdefault(entry["path"], entry)
                scan_errors.extend(errors)

            details = []
            for path, previous_hash in baseline.items():
                entry = current.get(path)
                if previous_hash == "":
                    if entry is None:
                        status, current_hash, message = "MISSING", None, "Folder"
                    else:
                        status, current_hash, message = "UNCHANGED", "", "Folder"
                elif entry is None:
                    if not os.path.exists(path):
                        status, current_hash, message = "MISSING", None, None
                    else:
                        try:
                            current_hash, size = hash_file(path)
                            entry = {"sha256": current_hash, "size": size}
                            status = (
                                "UNCHANGED" if current_hash == previous_hash else "MODIFIED"
                            )
                            message = None
                        except OSError as exc:
                            status, current_hash, message = "ERROR", None, str(exc)
                else:
                    current_hash = entry["sha256"]
                    status = (
                        "UNCHANGED" if current_hash == previous_hash else "MODIFIED"
                    )
                    message = None
                details.append(
                    (path, previous_hash, current_hash, status, message)
                )

            for path, entry in current.items():
                if path not in baseline:
                    details.append(
                        (
                            path,
                            None,
                            entry["sha256"] if entry["kind"] == "file" else None,
                            "NEW",
                            "Folder" if entry["kind"] == "folder" else None,
                        )
                    )

            detail_paths = {detail[0] for detail in details}
            for error in scan_errors:
                if error["path"] not in detail_paths:
                    details.append((error["path"], None, None, "ERROR", error["message"]))
                    detail_paths.add(error["path"])

            counts = {
                status: sum(1 for detail in details if detail[3] == status)
                for status in ("UNCHANGED", "MODIFIED", "MISSING", "NEW", "ERROR")
            }
            cursor = db.execute(
                "INSERT INTO scans "
                "(scanned_at, total_checked, unchanged_count, modified_count, "
                "missing_count, new_count, error_count) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    now_utc(),
                    len(details),
                    counts["UNCHANGED"],
                    counts["MODIFIED"],
                    counts["MISSING"],
                    counts["NEW"],
                    counts["ERROR"],
                ),
            )
            scan_id = cursor.lastrowid
            db.executemany(
                "INSERT INTO scan_details "
                "(scan_id, file_path, previous_hash, current_hash, status, message) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (scan_id, path, previous, current_hash, status, message)
                    for path, previous, current_hash, status, message in details
                ],
            )
        return redirect(url_for("scan_results", scan_id=scan_id))

    @app.get("/results")
    @app.get("/results/<int:scan_id>")
    def scan_results(scan_id=None):
        with connect_db(app.config["DATABASE"]) as db:
            if scan_id is None:
                scan = db.execute(
                    "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
                ).fetchone()
            else:
                scan = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            details = []
            if scan:
                details = db.execute(
                    "SELECT * FROM scan_details WHERE scan_id = ? "
                    "ORDER BY CASE status WHEN 'MODIFIED' THEN 1 WHEN 'MISSING' THEN 2 "
                    "WHEN 'NEW' THEN 3 WHEN 'ERROR' THEN 4 ELSE 5 END, file_path",
                    (scan["id"],),
                ).fetchall()
        if scan_id is not None and not scan:
            flash("That scan record could not be found.", "error")
            return redirect(url_for("scan_history"))
        return render_template("results.html", scan=scan, details=details)

    @app.get("/history")
    def scan_history():
        with connect_db(app.config["DATABASE"]) as db:
            scans = db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        return render_template("history.html", scans=scans)

    return app


app = create_app()


if __name__ == "__main__":
    ensure_port_available()
    app.run(host=HOST, port=PORT, debug=False, use_reloader=False)
