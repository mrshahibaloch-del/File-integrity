import hashlib
import os


CHUNK_SIZE = 1024 * 1024


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file_handle:
        for chunk in iter(lambda: file_handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest(), os.path.getsize(path)


def scan_folder(folder_path):
    entries = []
    errors = []

    def on_walk_error(error):
        errors.append(
            {
                "path": getattr(error, "filename", folder_path) or folder_path,
                "message": str(error),
            }
        )

    for current_root, dirs, filenames in os.walk(
        folder_path, topdown=True, followlinks=False, onerror=on_walk_error
    ):
        visible_dirs = []
        for name in dirs:
            path = os.path.join(current_root, name)
            if os.path.islink(path):
                continue
            visible_dirs.append(name)
            entries.append({"path": path, "sha256": "", "size": 0, "kind": "folder"})
        dirs[:] = visible_dirs
        for filename in filenames:
            path = os.path.join(current_root, filename)
            if os.path.islink(path):
                continue
            try:
                digest, size = hash_file(path)
                entries.append(
                    {"path": path, "sha256": digest, "size": size, "kind": "file"}
                )
            except OSError as exc:
                errors.append({"path": path, "message": str(exc)})
    return entries, errors
