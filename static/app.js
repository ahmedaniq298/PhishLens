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

    const results = document.getElementById("analysis-results");
    if (results) {
        requestAnimationFrame(() => {
            results.scrollIntoView({ behavior: "smooth", block: "start" });
        });
    }
})();


/* PhishLens EML modal controller */
(() => {
  const modal = document.getElementById("eml-help-modal");
  const openButton = document.getElementById("eml-help-open");
  if (!modal || !openButton) return;

  const views = {
    welcome: document.getElementById("eml-welcome"),
    device: document.getElementById("eml-device"),
    tutorial: document.getElementById("eml-tutorial")
  };

  let provider = "";
  let device = "";
  let previousFocus = null;

  const guides = {
    gmail: {
      name: "Gmail",
      phone: {
        intro: "Use the Gmail app on your Android phone to save the message as a PDF.",
        steps: [
          ["Open the Gmail app", "Open Gmail and find the message you want PhishLens to investigate."],
          ["Tap the three dots", "Open the message options menu. Do not click links or attachments."],
          ["Choose Print", "Select Print from the message options."],
          ["Save as PDF", "In the print screen, choose Save as PDF, then save the file on your phone. Upload that PDF to PhishLens."]
        ],
        note: "This Android method creates a PDF, not an EML file. PDF analysis checks extracted visible text; original email headers and sender authentication are not preserved. For richer analysis, use the desktop EML download method."
      },
      computer: {
        intro: "Use Gmail in your computer's web browser to download the original email as an EML file.",
        steps: [
          ["Open Gmail", "Visit mail.google.com and find the email you want PhishLens to investigate."],
          ["Open the email", "Open the message and locate More (three dots) in the message toolbar."],
          ["Download message", "Click More (three dots) and select Download message."],
          ["Confirm download", "Confirm that the downloaded .eml file is saved in your Downloads folder."]
        ],
        note: "Check that the downloaded filename ends in .eml. Do not choose Print or download an individual attachment."
      }
    },
    outlook: {
      name: "Outlook",
      phone: {
        intro: "The Outlook mobile app may not offer EML export. You can check Outlook in your phone's browser.",
        steps: [
          ["Open Outlook online", "Visit outlook.office.com or outlook.live.com and sign in."],
          ["Request the desktop site", "If message options are missing, open your browser menu and request Desktop site."],
          ["Open the email", "Select the message you want to investigate."],
          ["Check More actions", "Look for Download or Download as .eml. Use it only if it saves the original message as an EML file."]
        ],
        note: "Outlook mobile options vary. If no EML download is available, use a PC or laptop. A PDF is not an EML file."
      },
      computer: {
        intro: "Outlook options depend on whether you're using Outlook on the web, new Outlook or classic Outlook.",
        steps: [
          ["Open Outlook", "Visit outlook.office.com or outlook.live.com, or open your Outlook desktop application."],
          ["Select your email", "Open the message you want to analyse."],
          ["Check message actions", "In Outlook on the web, check More actions for Download. In the desktop app, check File or Save As if your version offers it."],
          ["Save as EML", "If an EML format is offered, select it and save the file somewhere easy to find, such as Downloads."]
        ],
        note: "Some Outlook versions offer .msg rather than .eml. These are different formats. Do not rename a .msg file to .eml."
      }
    }
  };

  function showView(name) {
    Object.entries(views).forEach(([key, view]) => {
      view.hidden = key !== name;
    });
    modal.querySelector(".eml-modal-dialog").scrollTop = 0;
  }

  function closeGuide() {
    modal.hidden = true;
    document.body.classList.remove("eml-modal-open");
    if (previousFocus) previousFocus.focus();
  }

  function openGuide() {
    previousFocus = document.activeElement;
    modal.hidden = false;
    document.body.classList.add("eml-modal-open");
    showView("welcome");
    modal.querySelector("[data-provider]").focus();
  }

  function renderTutorial() {
    const guide = guides[provider][device];
    document.getElementById("eml-tutorial-title").textContent =
      `${guides[provider].name} · ${device === "phone" ? "Phone" : "PC / Laptop"}`;
    document.getElementById("eml-tutorial-intro").textContent = guide.intro;

    const container = document.getElementById("eml-tutorial-steps");
    container.replaceChildren();

    guide.steps.forEach(([heading, description], index) => {
      const article = document.createElement("article");
      article.className = "eml-step";

      const number = document.createElement("span");
      number.className = "eml-step-number";
      number.textContent = String(index + 1);

      const visual = document.createElement("div");
      visual.className = device === "computer" ? "eml-step-visual desktop-guide-visual" : "eml-step-visual";

      {
        const image = document.createElement("img");
        const platform = device === "phone" ? "phone" : "pc";
        image.src = `/static/images/eml-guides/${provider}/${platform}/${provider}-${platform}-step-${index + 1}.webp`;
        image.alt = `${guides[provider].name} ${device === "phone" ? "Android phone" : "desktop"} tutorial: ${heading}`;
        image.loading = "lazy";
        image.decoding = "async";
        image.className = "eml-guide-image";
        visual.append(image);
      }

      const copy = document.createElement("div");
      copy.className = "eml-step-copy";
      const title = document.createElement("h3");
      title.textContent = heading;
      const text = document.createElement("p");
      text.textContent = description;
      copy.append(title, text);

      article.append(number, visual, copy);
      container.append(article);
    });

    document.getElementById("eml-tutorial-note").textContent = guide.note;
    showView("tutorial");
  }

  openButton.addEventListener("click", openGuide);

  modal.addEventListener("click", event => {
    if (event.target.closest("[data-eml-close]")) {
      closeGuide();
      return;
    }

    const providerButton = event.target.closest("[data-provider]");
    if (providerButton) {
      provider = providerButton.dataset.provider;
      const isPhone = navigator.userAgentData?.mobile ??
        /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent);
      device = isPhone ? "phone" : "computer";
      renderTutorial();
      return;
    }

    const deviceButton = event.target.closest("[data-device]");
    if (deviceButton) {
      device = deviceButton.dataset.device;
      renderTutorial();
      return;
    }

    const back = event.target.closest("[data-eml-back]");
    if (back) showView(back.dataset.emlBack);
  });

  document.addEventListener("keydown", event => {
    if (!modal.hidden && event.key === "Escape") closeGuide();
  });
})();
