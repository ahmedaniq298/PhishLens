(() => {
    const root = document.documentElement;
    const themeButtons = document.querySelectorAll("[data-theme-choice]");

    function setTheme(theme) {
        root.dataset.theme = theme;
        themeButtons.forEach((button) => {
            button.setAttribute(
                "aria-pressed",
                String(button.dataset.themeChoice === theme)
            );
        });
    }

    let saved = "system";
    try {
        saved = localStorage.getItem("phishlens-theme") || "system";
    } catch (_) {
        // System preference remains available if browser storage is disabled.
    }

    setTheme(["light", "dark", "system"].includes(saved) ? saved : "system");

    themeButtons.forEach((button) => {
        button.addEventListener("click", () => {
            const theme = button.dataset.themeChoice;
            setTheme(theme);
            try {
                localStorage.setItem("phishlens-theme", theme);
            } catch (_) {
                // Theme still applies for the current page.
            }
        });
    });

    const modeButtons = document.querySelectorAll("[data-input-mode]");
    const panels = document.querySelectorAll("[data-input-panel]");
    const modeInput = document.getElementById("input_mode");

    function setInputMode(mode) {
        if (!modeInput) return;

        modeInput.value = mode;

        modeButtons.forEach((button) => {
            const active = button.dataset.inputMode === mode;
            button.classList.toggle("active", active);
            button.setAttribute("aria-pressed", String(active));
        });

        panels.forEach((panel) => {
            const active = panel.dataset.inputPanel === mode;
            panel.hidden = !active;

            panel.querySelectorAll("input, textarea").forEach((field) => {
                field.disabled = !active;
                field.required = active;
            });
        });
    }

    modeButtons.forEach((button) => {
        button.addEventListener("click", () => {
            setInputMode(button.dataset.inputMode);
        });
    });

    setInputMode(modeInput?.value || "paste");
})();
