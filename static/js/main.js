(function () {
  const root = document.documentElement;
  const toggle = document.querySelector("[data-theme-toggle]");
  const label = document.querySelector("[data-theme-label]");

  function applyTheme(theme) {
    root.dataset.theme = theme;
    if (label) label.textContent = theme === "dark" ? "Light mode" : "Dark mode";
    if (toggle) {
      toggle.setAttribute(
        "aria-label",
        theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
    }
  }

  let savedTheme = "light";
  try {
    savedTheme = localStorage.getItem("fileguard-theme") || "light";
  } catch (error) {
    savedTheme = "light";
  }
  applyTheme(savedTheme === "dark" ? "dark" : "light");

  const resultFilters = document.querySelectorAll("[data-result-filter]");
  const resultRows = document.querySelectorAll("[data-result-row]");
  const visibleCount = document.querySelector("[data-visible-count]");
  const filteredEmpty = document.querySelector("[data-filtered-empty]");

  resultFilters.forEach(function (button) {
    button.addEventListener("click", function () {
      const selectedStatus = button.dataset.resultFilter;
      let visibleRows = 0;
      resultFilters.forEach(function (filter) {
        const isActive = filter === button;
        filter.classList.toggle("active", isActive);
        filter.setAttribute("aria-pressed", String(isActive));
      });
      resultRows.forEach(function (row) {
        const isVisible =
          selectedStatus === "ALL" || row.dataset.resultStatus === selectedStatus;
        row.hidden = !isVisible;
        if (isVisible) visibleRows += 1;
      });
      if (visibleCount) visibleCount.textContent = String(visibleRows);
      if (filteredEmpty) filteredEmpty.hidden = visibleRows !== 0;
    });
  });

  if (toggle) {
    toggle.addEventListener("click", function () {
      const nextTheme = root.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(nextTheme);
      try {
        localStorage.setItem("fileguard-theme", nextTheme);
      } catch (error) {
        // The current page still changes theme when persistent storage is unavailable.
      }
    });
  }

  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  document.querySelectorAll("[data-folder-picker]").forEach(function (picker) {
    picker.addEventListener("change", function () {
      const form = picker.closest("form");
      const status = form && form.querySelector("[data-browser-status]");
      const progress = form && form.querySelector("[data-scan-progress]");
      const files = picker.files;
      if (progress) {
        progress.hidden = true;
        progress.value = 0;
      }
      if (!status) return;
      status.removeAttribute("data-state");
      status.removeAttribute("aria-busy");
      if (!files || !files.length) {
        status.textContent = "Choose a non-empty folder to continue.";
        return;
      }
      const path = files[0].webkitRelativePath || "";
      const folderName = path.split("/")[0];
      status.textContent = folderName
        ? "Selected folder \"" + folderName + "\" · " + files.length + " file(s)."
        : "Selected " + files.length + " file(s).";
    });
  });

  function selectedFiles(form, isFolder) {
    const picker = form.querySelector(
      isFolder ? "[data-folder-picker]" : "[data-file-picker]"
    );
    const progress = form.querySelector("[data-scan-progress]");
    if (!picker || !picker.files || !picker.files.length) {
      throw new Error("No files were selected. Choose a file or a non-empty folder.");
    }
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "SHA-256 hashing is unavailable in this browser context. Open FileGuard over HTTPS or use a modern browser."
      );
    }
    const files = Array.from(picker.files);
    if (progress) {
      progress.max = files.length;
      progress.value = 0;
    }
    const rootName = isFolder
      ? (files[0].webkitRelativePath || "").split("/")[0]
      : "";
    if (isFolder && !rootName) {
      throw new Error("The browser did not provide folder-relative file paths.");
    }
    return (async function () {
      const records = [];
      for (let index = 0; index < files.length; index += 1) {
        const file = files[index];
        const browserPath = isFolder ? file.webkitRelativePath : file.name;
        const pathParts = browserPath.split("/");
        const relativePath = isFolder ? pathParts.slice(1).join("/") : file.name;
        if (!relativePath) {
          throw new Error("A selected file is missing its relative path.");
        }
        const status = form.querySelector("[data-browser-status]");
        if (status) {
          status.textContent = isFolder
            ? "Hashing folder \"" +
              rootName +
              "\" · " +
              (index + 1) +
              " of " +
              files.length +
              ": " +
              relativePath
            : "Hashing " + (index + 1) + " of " + files.length + ": " + relativePath;
        }
        let buffer;
        try {
          buffer = await file.arrayBuffer();
        } catch (error) {
          throw new Error("Could not read " + relativePath + ": " + error.message);
        }
        const digestBuffer = await window.crypto.subtle.digest("SHA-256", buffer);
        const digest = Array.from(new Uint8Array(digestBuffer))
          .map(function (byte) {
            return byte.toString(16).padStart(2, "0");
          })
          .join("");
        records.push({
          relative_path: relativePath,
          sha256: digest,
          size: file.size
        });
        if (progress) progress.value = index + 1;
      }
      return { rootName: rootName, records: records };
    })();
  }

  document.querySelectorAll("form[data-browser-action]").forEach(function (form) {
    form.addEventListener("submit", async function (event) {
      if (event.defaultPrevented) return;
      event.preventDefault();
      const action = form.dataset.browserAction;
      const isFolder = action.endsWith("-folder");
      const isAdd = action.startsWith("add-");
      const isBaseline = action.startsWith("baseline-");
      const status = form.querySelector("[data-browser-status]");
      const progress = form.querySelector("[data-scan-progress]");
      const target = form.querySelector("[data-target-id]");
      const submit = form.querySelector('button[type="submit"]');
      if (submit) submit.disabled = true;
      if (status) {
        status.dataset.state = "progress";
        status.setAttribute("aria-busy", "true");
        status.textContent = "Preparing selected file hashes…";
      }
      if (progress) {
        progress.hidden = false;
        progress.max = 1;
        progress.value = 0;
      }
      try {
        const selection = await selectedFiles(form, isFolder);
        const payload = { files: selection.records };
        let targetName = "";
        if (target && target.selectedIndex >= 0) {
          targetName = target.options[target.selectedIndex].textContent.trim();
        }
        const selectedName = isFolder
          ? selection.rootName
          : selection.records[0].relative_path;
        if (status) {
          if (isAdd) {
            status.textContent = "Saving baseline for \"" + selectedName + "\"…";
          } else if (isBaseline) {
            status.textContent = "Updating baseline for \"" + selectedName + "\"…";
          } else if (isFolder) {
            status.textContent =
              "Comparing selected folder \"" +
              selectedName +
              "\" with monitored baseline \"" +
              targetName +
              "\"…";
          } else {
            status.textContent = "Checking \"" + selectedName + "\" against its baseline…";
          }
        }
        if (action === "add-file") {
          payload.file_name = selection.records[0].relative_path;
          if (selection.records.length !== 1) {
            throw new Error("Select exactly one file to add.");
          }
          payload.sha256 = selection.records[0].sha256;
          payload.size = selection.records[0].size;
        } else if (action === "add-folder") {
          payload.folder_name = selection.rootName;
        } else {
          if (!target) throw new Error("Choose a monitored location.");
          payload.id = Number(target.value);
          payload.type = isFolder ? "folder" : "file";
          if (!isFolder && selection.records.length !== 1) {
            throw new Error("Select exactly one file for this monitored location.");
          }
        }
        const endpoint = isAdd
          ? form.action
          : isBaseline
            ? "/monitor/baseline"
            : "/scan";
        let response;
        try {
          response = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
        } catch (error) {
          throw new Error("Could not reach FileGuard. Check your connection and try again.");
        }
        let result;
        try {
          result = await response.json();
        } catch (error) {
          throw new Error(
            response.ok
              ? "FileGuard returned an unreadable response. Please try again."
              : "The request failed (HTTP " +
                  response.status +
                  "). Check the connection and try again."
          );
        }
        if (!response.ok) throw new Error(result.error || "The request could not be completed.");
        if (status) {
          status.dataset.state = "success";
          status.removeAttribute("aria-busy");
          status.textContent = result.message || "Complete.";
        }
        if (isAdd) {
          window.location.assign("/monitor");
        } else {
          window.location.assign(result.redirect);
        }
      } catch (error) {
        if (status) {
          status.dataset.state = "error";
          status.removeAttribute("aria-busy");
          status.textContent =
            error.message || "The selected files could not be processed.";
        }
        if (progress) {
          progress.hidden = true;
          progress.value = 0;
        }
      } finally {
        if (submit) submit.disabled = false;
      }
    });
  });
})();
