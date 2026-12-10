# FileGuard

FileGuard is a Flask-based file integrity monitoring website. Select files or folders in your browser, save SHA-256 baselines, and reselect them later to check for modifications, missing items, or newly created files and folders.

The browser reads selected file contents and calculates SHA-256 locally. Only hashes, sizes, relative paths, and scan results are sent to the Flask server; file contents are never uploaded, modified, or deleted. The server cannot access folders on the user's computer, including when FileGuard is deployed on Railway.

## Features

- Dashboard with live monitoring totals and recent scan activity.
- Individual file and recursive folder monitoring.
- Browser-based SHA-256 hashing for selected files and nested folders.
- Detection of unchanged, modified, missing, and new files; new folders and their contents are detected recursively.
- New discoveries stay marked `NEW` until you explicitly update the baseline.
- SQLite scan history with per-item details.
- Scan results with status filters and consistent color-coded summaries.
- Responsive interface with persistent light and dark themes.
- Files are read only after the user selects them in the browser; FileGuard does not scan the whole computer.

## Technology

- Python 3.9+
- Flask and Gunicorn
- HTML5, CSS3, and vanilla JavaScript
- SQLite (`sqlite3`)
- SHA-256 (browser Web Crypto API)

Flask and Gunicorn are listed in [requirements.txt](./requirements.txt). SQLite and the test runner use Python's standard library.

## Installation and local use

Create and activate a virtual environment from the project directory.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS/Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies and run the website:

```text
pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser when using the default local port. The app listens on all network interfaces and uses the `PORT` environment variable when set; otherwise, it defaults to port 5000. Railway starts the app with Gunicorn using the platform-provided port.

By default, the SQLite database is `instance/fileguard.db`. The local database is excluded from Git; back it up separately if needed. A hosted deployment stores its selected filenames, relative paths, hashes, and scan history in its configured database. To choose another persistent location, configure `FILEGUARD_DATABASE`. For production, set `FILEGUARD_ENV=production` and provide a private, persistent `FILEGUARD_SECRET_KEY`; production startup fails if the key is missing. Do not commit `.env` files or secrets.

### Adding and checking monitored locations

On **Monitor Files**, use the file picker or folder picker. The folder picker includes nested files and keeps their relative paths. For a later check, choose **Scan Now**, select the monitored location, and select the corresponding file or folder again. Browsers do not grant a website permanent access to local files, so each check requires a fresh selection. Use **Update Baseline** to explicitly replace a saved baseline with the currently selected content.

An HTML folder picker exposes files, not empty directories. Therefore, a truly empty selected folder is reported as having no files and cannot be added or checked; empty subdirectories are not included in the inventory. The browser's Web Crypto API is used for SHA-256 and requires a secure context (HTTPS, or localhost). Hashing uses the browser's in-memory `SubtleCrypto.digest` API, so very large files may require substantial browser memory. If a browser cannot read a selected file or calculate its hash, the operation reports an error and does not change the baseline.

### How integrity monitoring works

1. When a file is added or a folder baseline is recorded, browser JavaScript reads the selected files and calculates each SHA-256 digest with the Web Crypto API.
2. The hashes and file inventory are saved in SQLite. Folder inventory tracks relative paths, including nested directories that contain selected files.
3. Each check hashes the newly selected file(s) in the browser and compares their digests and relative paths against the saved inventory.
4. Matching hashes are `UNCHANGED`; different hashes are `MODIFIED`; absent baseline items are `MISSING`; and items newly found under a monitored folder are `NEW`.
5. Scan summaries and item-level results are stored in SQLite and can be revisited in Scan History.
6. Newly detected items remain `NEW` on subsequent scans until you explicitly update the baseline.

Scan status colors are consistent across results, dashboard, monitoring, and history: `UNCHANGED` is green, `NEW` is blue, `MODIFIED` is amber, and `MISSING` is red. Scan Results includes filters for each of these statuses.

Unreadable or invalid selections are reported and do not silently replace baseline records. A check only covers the monitored location selected for that check. The server never attempts to resolve a browser-selected path against its own filesystem.

### Railway and other hosted deployments

Railway can persist the SQLite database only when configured with persistent storage; configure `FILEGUARD_DATABASE` to a path on that volume. Browser-selected file content is not sent to or stored on Railway, but metadata, hashes, and scan history are. Local file checks work through the user's browser and require a fresh selection for each scan; server-side scheduled scans cannot inspect a user's computer.

## Tests

Run the workflow tests with:

```text
python -m unittest discover -s tests -v
```

The tests use temporary files and databases and cover file/folder monitoring, SHA-256 comparisons, nested new items, history, WSGI imports, production settings, and baseline persistence.

## Deploy on PythonAnywhere

The WSGI entry point is `wsgi.py`, which exports the Flask application as `application`. PythonAnywhere imports this object; do not run `app.run()` on the hosted site.

1. Upload or clone the project into your PythonAnywhere home directory, for example `~/FileGuard`.
2. In a Bash console, create a virtual environment using the Python version selected for the web app, install the requirements, and create a persistent data directory:

   ```bash
   python3.11 -m venv ~/.virtualenvs/fileguard
   ~/.virtualenvs/fileguard/bin/pip install -r ~/FileGuard/requirements.txt
   mkdir -p ~/fileguard-data
   ~/.virtualenvs/fileguard/bin/python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

   Replace `3.11` with the Python version configured for your web app. Keep the database under your home directory (not `/tmp`) so it remains writable and persistent.
3. In the PythonAnywhere **Web** tab, create a manual Flask web app, select the same Python version, and set its virtualenv to `/home/<username>/.virtualenvs/fileguard`.
4. In the WSGI configuration file linked from the Web tab, set the project directory and environment values before importing the application. Replace `<username>` and paste the generated secret. Keep this secret private and never commit it:

   ```python
   import os
   import sys

   project_dir = os.path.expanduser("~/FileGuard")
   if project_dir not in sys.path:
       sys.path.insert(0, project_dir)

   os.environ["FILEGUARD_ENV"] = "production"
   os.environ["FILEGUARD_SECRET_KEY"] = "paste-your-generated-secret-here"
   os.environ["FILEGUARD_DATABASE"] = os.path.expanduser(
       "~/fileguard-data/fileguard.db"
   )

   from wsgi import application
   ```

   Keep `FILEGUARD_SECRET_KEY` stable across reloads. The configured database directory is created if needed. Database setup uses `CREATE TABLE IF NOT EXISTS` and does not reset existing records.
5. Optionally add a static-files mapping in the Web tab from URL `/static/` to `/home/<username>/FileGuard/static`. Reload the web app and open its PythonAnywhere URL.

**Hosted access limitation:** PythonAnywhere FileGuard can read only files and folders accessible to its server process. It cannot directly monitor files on your personal computer. A copied database preserves records, but local file paths in those records refer to the original machine and are not automatically accessible from PythonAnywhere.
