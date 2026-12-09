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
})();
