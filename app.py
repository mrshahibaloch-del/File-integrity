import os
import re
import secrets
import socket
import uuid
from datetime import datetime, timezone

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for

from database import connect_db, init_db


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

    def validate_browser_files(raw_files):
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError(
                "No files were selected. Empty folders cannot be read with the "
                "browser folder picker."
            )
        files = []
        seen_paths = set()
        for item in raw_files:
            if not isinstance(item, dict):
                raise ValueError("The selected file information is invalid.")
            relative_path = item.get("relative_path")
            digest = item.get("sha256")
            size = item.get("size")
            if not isinstance(relative_path, str) or not relative_path:
                raise ValueError("A selected file is missing its relative path.")
            relative_path = relative_path.replace("\\", "/")
            segments = relative_path.split("/")
            if (
                relative_path.startswith("/")
                or any(segment in ("", ".", "..") for segment in segments)
            ):
                raise ValueError("A selected file has an invalid relative path.")
            if relative_path in seen_paths:
                raise ValueError("The selected folder contains duplicate file paths.")
            if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                raise ValueError("A selected file has an invalid SHA-256 hash.")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError("A selected file has an invalid size.")
            seen_paths.add(relative_path)
            files.append(
                {
                    "relative_path": relative_path,
                    "file_name": segments[-1],
                    "sha256": digest.lower(),
                    "size": size,
                }
            )
        return files

    def validate_folder_name(raw_name):
        if not isinstance(raw_name, str):
            raise ValueError("The selected folder name is missing.")
        name = raw_name.strip()
        if not name or name in (".", "..") or "/" in name or "\\" in name:
            raise ValueError("The selected folder name is invalid.")
        return name

    def folder_inventory_for(files):
        inventory = {}
        for entry in files:
            relative_path = entry["relative_path"]
            parent = os.path.dirname(relative_path.replace("/", os.sep))
            while parent and parent != os.curdir:
                relative_dir = parent.replace(os.sep, "/")
                inventory[relative_dir] = {
                    "relative_path": relative_dir,
                    "file_name": relative_dir.rsplit("/", 1)[-1],
                    "sha256": "",
                    "size": 0,
                }
                parent = os.path.dirname(parent)
            inventory[relative_path] = entry
        return inventory

    def browser_request_data():
        if not request.is_json:
            raise ValueError("Select files in your browser before continuing.")
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ValueError("The browser selection data is invalid.")
        return data

    def json_error(message, status=400):
        return jsonify({"error": message}), status

    def scan_display_path(db, path):
        if path.startswith("browser-file:"):
            record = db.execute(
                "SELECT file_name FROM monitored_files WHERE file_path = ?", (path,)
            ).fetchone()
            if record:
                return record["file_name"]
        return path

    def persist_scan(db, details):
        statuses = ("UNCHANGED", "MODIFIED", "MISSING", "NEW", "ERROR")
        counts = {
            status: sum(1 for detail in details if detail[3] == status)
            for status in statuses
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
            "(scan_id, file_path, previous_hash, current_hash, status, message, display_path) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    scan_id,
                    path,
                    previous,
                    current_hash,
                    status,
                    message,
                    scan_display_path(db, path),
                )
                for path, previous, current_hash, status, message in details
            ],
        )
        return scan_id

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
                "SELECT d.id, d.status, d.message, "
                "COALESCE(NULLIF(d.display_path, ''), mf.file_name, d.file_path) "
                "AS file_path, s.scanned_at "
                "FROM scan_details d "
                "JOIN scans s ON s.id = d.scan_id "
                "LEFT JOIN monitored_files mf ON mf.file_path = d.file_path "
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
                "SELECT i.file_path, i.relative_path, i.file_name, i.file_size, i.sha256, "
                "f.folder_path, f.folder_name, "
                "d.status AS status FROM folder_inventory i "
                "JOIN monitored_folders f ON f.id = i.folder_id "
                "LEFT JOIN scan_details d ON d.id = ("
                " SELECT d2.id FROM scan_details d2 "
                " WHERE d2.file_path = i.file_path OR d2.file_path = "
                "COALESCE(NULLIF(f.folder_name, ''), f.folder_path) || '/' || i.relative_path "
                "ORDER BY d2.id DESC LIMIT 1)"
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
        inventory = [
            dict(
                item,
                file_path=(
                    (item["folder_name"] or item["folder_path"])
                    + "/"
                    + item["relative_path"].replace("\\", "/")
                ),
            )
            for item in inventory
        ]
        known_paths = {item["file_path"] for item in inventory}
        for item in new_items:
            is_in_monitored_folder = any(
                item["file_path"].startswith(
                    (folder["folder_name"] or folder["folder_path"]) + "/"
                )
                for folder in folders
            )
            if is_in_monitored_folder and item["file_path"] not in known_paths:
                inventory.append(
                    {
                        "file_path": item["file_path"],
                        "file_name": os.path.basename(
                            item["file_path"].replace("\\", "/")
                        ),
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
            data = browser_request_data()
            name = data.get("file_name")
            if (
                not isinstance(name, str)
                or not name.strip()
                or "/" in name
                or "\\" in name
            ):
                raise ValueError("Choose a valid file in your browser.")
            digest = data.get("sha256")
            size = data.get("size")
            if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                raise ValueError("The selected file has an invalid SHA-256 hash.")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError("The selected file has an invalid size.")
            file_key = "browser-file:" + uuid.uuid4().hex
            with connect_db(app.config["DATABASE"]) as db:
                db.execute(
                    "INSERT INTO monitored_files "
                    "(file_name, file_path, sha256, file_size, added_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (name.strip(), file_key, digest.lower(), size, now_utc()),
                )
            return jsonify(
                {"message": "File added and its SHA-256 baseline saved."}
            ), 201
        except ValueError as exc:
            return json_error(str(exc))
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                return json_error("That file is already being monitored.", 409)
            raise

    @app.post("/monitor/add-folder")
    def add_folder():
        try:
            data = browser_request_data()
            folder_name = validate_folder_name(data.get("folder_name"))
            files = validate_browser_files(data.get("files"))
            folder_key = "browser-folder:" + uuid.uuid4().hex
            inventory = folder_inventory_for(files)
            with connect_db(app.config["DATABASE"]) as db:
                cursor = db.execute(
                    "INSERT INTO monitored_folders "
                    "(folder_path, folder_name, added_at) VALUES (?, ?, ?)",
                    (folder_key, folder_name, now_utc()),
                )
                folder_id = cursor.lastrowid
                db.executemany(
                    "INSERT INTO folder_inventory "
                    "(folder_id, file_path, relative_path, file_name, sha256, file_size) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            folder_id,
                            folder_key + "/" + entry["relative_path"],
                            entry["relative_path"],
                            entry["file_name"],
                            entry["sha256"],
                            entry["size"],
                        )
                        for entry in inventory.values()
                    ],
                )
            return jsonify(
                {
                    "message": "Folder added; "
                    + str(len(files))
                    + " file(s) saved as the baseline.",
                    "file_count": len(files),
                }
            ), 201
        except ValueError as exc:
            return json_error(str(exc))
        except Exception as exc:
            if "UNIQUE constraint failed" in str(exc):
                return json_error("That folder is already being monitored.", 409)
            else:
                raise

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

    @app.get("/monitor/baseline")
    def update_baseline():
        with connect_db(app.config["DATABASE"]) as db:
            folders = db.execute(
                "SELECT id, folder_path, folder_name FROM monitored_folders "
                "ORDER BY folder_name COLLATE NOCASE"
            ).fetchall()
            files = db.execute(
                "SELECT id, file_name FROM monitored_files ORDER BY file_name COLLATE NOCASE"
            ).fetchall()
        return render_template(
            "scan.html",
            folders=folders,
            files=files,
            mode="baseline",
        )

    @app.post("/monitor/baseline")
    def save_browser_baseline():
        try:
            data = browser_request_data()
            item_type = data.get("type")
            records = validate_browser_files(data.get("files"))
            if item_type == "folder":
                folder_id = data.get("id")
                if isinstance(folder_id, bool) or not isinstance(folder_id, int):
                    raise ValueError("Choose a monitored folder.")
                inventory = folder_inventory_for(records)
                with connect_db(app.config["DATABASE"]) as db:
                    folder = db.execute(
                        "SELECT folder_path FROM monitored_folders WHERE id = ?",
                        (folder_id,),
                    ).fetchone()
                    if not folder:
                        raise ValueError("That monitored folder no longer exists.")
                    db.execute(
                        "DELETE FROM folder_inventory WHERE folder_id = ?", (folder_id,)
                    )
                    db.executemany(
                        "INSERT INTO folder_inventory "
                        "(folder_id, file_path, relative_path, file_name, sha256, file_size) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (
                                folder_id,
                                folder["folder_path"] + "/" + record["relative_path"],
                                record["relative_path"],
                                record["file_name"],
                                record["sha256"],
                                record["size"],
                            )
                            for record in inventory.values()
                        ],
                    )
                message = "Folder baseline updated for " + str(len(records)) + " file(s)."
            elif item_type == "file":
                file_id = data.get("id")
                if isinstance(file_id, bool) or not isinstance(file_id, int):
                    raise ValueError("Choose a monitored file.")
                if len(records) != 1:
                    raise ValueError("Select exactly one file to update this baseline.")
                with connect_db(app.config["DATABASE"]) as db:
                    record = db.execute(
                        "SELECT file_name FROM monitored_files WHERE id = ?", (file_id,)
                    ).fetchone()
                    if not record:
                        raise ValueError("That monitored file no longer exists.")
                    if record["file_name"] != records[0]["file_name"]:
                        raise ValueError(
                            "Select the same filename as the monitored file."
                        )
                    db.execute(
                        "UPDATE monitored_files SET sha256 = ?, file_size = ? WHERE id = ?",
                        (records[0]["sha256"], records[0]["size"], file_id),
                    )
                message = "File baseline updated."
            else:
                raise ValueError("Choose a monitored file or folder.")
            return jsonify({"message": message, "redirect": url_for("monitor")})
        except ValueError as exc:
            return json_error(str(exc))

    @app.get("/scan")
    def scan_picker():
        with connect_db(app.config["DATABASE"]) as db:
            folders = db.execute(
                "SELECT id, folder_path, folder_name FROM monitored_folders "
                "ORDER BY folder_name COLLATE NOCASE"
            ).fetchall()
            files = db.execute(
                "SELECT id, file_name FROM monitored_files ORDER BY file_name COLLATE NOCASE"
            ).fetchall()
        return render_template("scan.html", folders=folders, files=files, mode="scan")

    @app.post("/scan")
    def scan_now():
        try:
            data = browser_request_data()
            item_type = data.get("type")
            records = validate_browser_files(data.get("files"))
            details = []
            if item_type == "folder":
                folder_id = data.get("id")
                if isinstance(folder_id, bool) or not isinstance(folder_id, int):
                    raise ValueError("Choose a monitored folder to scan.")
                with connect_db(app.config["DATABASE"]) as db:
                    folder = db.execute(
                        "SELECT folder_path, folder_name FROM monitored_folders WHERE id = ?",
                        (folder_id,),
                    ).fetchone()
                    if not folder:
                        raise ValueError("That monitored folder no longer exists.")
                    baseline_rows = db.execute(
                        "SELECT relative_path, sha256 FROM folder_inventory "
                        "WHERE folder_id = ?",
                        (folder_id,),
                    ).fetchall()
                    baseline = {
                        row["relative_path"].replace("\\", "/"): row["sha256"]
                        for row in baseline_rows
                    }
                    current = {}
                    for record in records:
                        current[record["relative_path"]] = record
                        parent = os.path.dirname(
                            record["relative_path"].replace("/", os.sep)
                        )
                        while parent and parent != os.curdir:
                            relative_dir = parent.replace(os.sep, "/")
                            current.setdefault(
                                relative_dir,
                                {
                                    "relative_path": relative_dir,
                                    "sha256": "",
                                    "size": 0,
                                },
                            )
                            parent = os.path.dirname(parent)

                    root_name = folder["folder_name"] or folder["folder_path"]
                    for relative_path, previous_hash in baseline.items():
                        entry = current.get(relative_path)
                        if previous_hash == "":
                            status = "UNCHANGED" if entry else "MISSING"
                            current_hash = "" if entry else None
                            message = "Folder"
                        elif entry is None:
                            status, current_hash, message = "MISSING", None, None
                        else:
                            current_hash = entry["sha256"]
                            status = (
                                "UNCHANGED"
                                if current_hash == previous_hash
                                else "MODIFIED"
                            )
                            message = None
                        details.append(
                            (
                                root_name + "/" + relative_path,
                                previous_hash or None,
                                current_hash,
                                status,
                                message,
                            )
                        )
                    for relative_path, entry in current.items():
                        if relative_path not in baseline:
                            details.append(
                                (
                                    root_name + "/" + relative_path,
                                    None,
                                    entry["sha256"] or None,
                                    "NEW",
                                    "Folder" if entry["sha256"] == "" else None,
                                )
                            )
                    scan_id = persist_scan(db, details)
            elif item_type == "file":
                file_id = data.get("id")
                if isinstance(file_id, bool) or not isinstance(file_id, int):
                    raise ValueError("Choose a monitored file to scan.")
                if len(records) != 1:
                    raise ValueError("Select exactly one file to scan.")
                with connect_db(app.config["DATABASE"]) as db:
                    baseline = db.execute(
                        "SELECT file_path, file_name, sha256 FROM monitored_files WHERE id = ?",
                        (file_id,),
                    ).fetchone()
                    if not baseline:
                        raise ValueError("That monitored file no longer exists.")
                    selected = records[0]
                    if baseline["file_name"] != selected["file_name"]:
                        raise ValueError("Select the same filename as the monitored file.")
                    status = (
                        "UNCHANGED"
                        if baseline["sha256"] == selected["sha256"]
                        else "MODIFIED"
                    )
                    details.append(
                        (
                            baseline["file_path"],
                            baseline["sha256"],
                            selected["sha256"],
                            status,
                            None,
                        )
                    )
                    scan_id = persist_scan(db, details)
            else:
                raise ValueError("Choose a monitored file or folder to scan.")
            return jsonify(
                {
                    "message": "Integrity check complete.",
                    "redirect": url_for("scan_results", scan_id=scan_id),
                }
            )
        except ValueError as exc:
            return json_error(str(exc))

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
                    "SELECT d.*, COALESCE(NULLIF(d.display_path, ''), mf.file_name, "
                    "d.file_path) AS display_path "
                    "FROM scan_details d LEFT JOIN monitored_files mf "
                    "ON mf.file_path = d.file_path WHERE d.scan_id = ? "
                    "ORDER BY CASE status WHEN 'MODIFIED' THEN 1 WHEN 'MISSING' THEN 2 "
                    "WHEN 'NEW' THEN 3 WHEN 'ERROR' THEN 4 ELSE 5 END, d.file_path",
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
