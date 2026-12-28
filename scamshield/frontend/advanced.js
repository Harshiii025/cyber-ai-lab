(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const extraTools = {
    email: "Email check",
    image: "Image text check",
    file: "File check",
    identifier: "UPI / phone format",
    ai: "AI threat analyst"
  };
  let activeExtra = "";

  function showError(message) {
    $("errorBox").textContent = message;
    $("errorBox").classList.remove("hidden");
  }
  function hideError() {
    $("errorBox").classList.add("hidden");
  }
  function setActive(tool) {
    activeExtra = tool;
    document.querySelectorAll(".check-form").forEach(form => {
      form.classList.toggle("hidden", form.id !== tool + "Form");
    });
    document.querySelectorAll("[data-tool-card]").forEach(card => {
      card.classList.toggle("active", card.dataset.toolCard === tool);
    });
    $("checkerTitle").textContent = extraTools[tool];
    $("resultPanel").classList.add("hidden");
    hideError();
    const meta = $("reportMeta");
    meta.classList.add("hidden");
    meta.textContent = "";
  }

  Object.keys(extraTools).forEach(tool => {
    const card = document.querySelector('[data-tool-card="' + tool + '"]');
    if (card) card.addEventListener("click", () => setActive(tool));
  });

  function render(data) {
    window.renderResult(data);
    const meta = $("reportMeta");
    const parts = [];
    if (data.sha256) parts.push("SHA-256: " + data.sha256);
    if (data.details) {
      if (data.details.filename) parts.push("File: " + data.details.filename);
      if (data.details.file_type) parts.push("Type: " + data.details.file_type);
      if (data.details.size_bytes !== undefined) parts.push("Size: " + data.details.size_bytes + " bytes");
      if (data.details.masked_value) parts.push("Identifier: " + data.details.masked_value);
      if (data.details.sender_domain) parts.push("Sender domain: " + data.details.sender_domain);
      if (data.details.reply_to_domain) parts.push("Reply-To domain: " + data.details.reply_to_domain);
    }
    if (data.details && data.details.provider) {
      parts.push("AI review: " + data.details.provider + " · " + data.details.model +
        " · self-assessed confidence " + data.details.confidence + "/100 · AI verdict: " + data.details.ai_verdict);
    }
    if (data.reputation) parts.push("Reputation lookup: " + data.reputation.status);
    if (data.virustotal) parts.push("VirusTotal URL lookup: " + data.virustotal.status);
    if (data.indicators) data.indicators.forEach(item => {
      if (Array.isArray(item.masked) && item.masked.length) {
        parts.push(item.type + ": " + item.masked.join(", "));
      }
    });
    if (parts.length) {
      meta.textContent = parts.join("  •  ");
      meta.classList.remove("hidden");
    } else {
      meta.classList.add("hidden");
    }
  }

  async function postJson(endpoint, payload) {
    hideError();
    $("resultPanel").classList.add("hidden");
    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(payload)
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "The analysis request failed.");
      render(data);
    } catch (error) {
      showError(error instanceof TypeError ? "Could not reach SCAMSHIELD. Check that the local server is running." : error.message);
    }
  }

  $("emailForm").addEventListener("submit", event => {
    event.preventDefault();
    const payload = {
      sender: $("senderInput").value.trim(),
      reply_to: $("replyToInput").value.trim(),
      subject: $("subjectInput").value.trim(),
      body: $("emailBodyInput").value.trim(),
      authentication_results: $("authInput").value.trim(),
      language: $("languageSelect").value
    };
    if (!payload.sender && !payload.subject && !payload.body && !payload.authentication_results) {
      showError("Enter at least an email sender, subject or message body.");
      return;
    }
    postJson("/api/analyze/email", payload);
  });

  $("identifierForm").addEventListener("submit", event => {
    event.preventDefault();
    const identifier = $("identifierInput").value.trim();
    if (!identifier) return showError("Enter a phone number or UPI ID.");
    postJson("/api/analyze/identifier", {identifier});
  });

  $("fileForm").addEventListener("submit", async event => {
    event.preventDefault();
    const file = $("fileInput").files[0];
    if (!file) return showError("Choose a file to inspect.");
    if (file.size > 10 * 1024 * 1024) return showError("File exceeds the 10 MB limit.");
    hideError();
    $("resultPanel").classList.add("hidden");
    const form = new FormData();
    form.append("file", file);
    try {
      const response = await fetch("/api/analyze/file", {method: "POST", body: form});
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "File analysis failed.");
      render(data);
    } catch (error) {
      showError(error instanceof TypeError ? "Could not reach SCAMSHIELD. Check that the local server is running." : error.message);
    }
  });

  $("imageForm").addEventListener("submit", async event => {
    event.preventDefault();
    const text = $("ocrText").value.trim();
    if (!text) return showError("Choose an image and extract its text first.");
    postJson("/api/analyze/message", {message: text, language: $("languageSelect").value});
  });

  $("imageInput").addEventListener("change", async event => {
    hideError();
    $("ocrText").value = "";
    const file = event.target.files[0];
    if (!file) return;
    if (!file.type.startsWith("image/")) return showError("Choose a PNG, JPG or WEBP image.");
    if (file.size > 8 * 1024 * 1024) return showError("Image exceeds the 8 MB limit.");
    if (!window.Tesseract) return showError("OCR library could not load. Check your internet connection and refresh.");
    $("ocrStatus").textContent = "Extracting text in your browser…";
    try {
      const result = await window.Tesseract.recognize(file, "eng+hin+pan", {
        logger: message => {
          if (message.status === "recognizing text" && message.progress !== undefined) {
            $("ocrStatus").textContent = "OCR progress: " + Math.round(message.progress * 100) + "%";
          }
        }
      });
      $("ocrText").value = (result.data.text || "").trim().slice(0, 5000);
      $("ocrStatus").textContent = $("ocrText").value ? "Text extracted. Review it, then analyse." : "No readable text was found.";
    } catch (error) {
      $("ocrStatus").textContent = "";
      showError("OCR could not process this image. Try a clearer image.");
    }
  });

  $("resetBtn").addEventListener("click", () => {
    if (!activeExtra) return;
    if (activeExtra === "email") ["senderInput","replyToInput","subjectInput","authInput","emailBodyInput"].forEach(id => $(id).value = "");
    if (activeExtra === "image") {
      $("imageInput").value = "";
      $("ocrText").value = "";
      $("ocrStatus").textContent = "";
    }
    if (activeExtra === "file") $("fileInput").value = "";
    if (activeExtra === "identifier") $("identifierInput").value = "";
    $("reportMeta").classList.add("hidden");
    $("reportMeta").textContent = "";
  });

  ["url", "qr", "message"].forEach(tool => {
    const card = document.querySelector('[data-tool-card="' + tool + '"]');
    if (card) card.addEventListener("click", () => {
      activeExtra = "";
      ["email", "image", "file", "identifier"].forEach(name => {
        const form = $(name + "Form");
        if (form) form.classList.add("hidden");
      });
      $("reportMeta").classList.add("hidden");
      $("reportMeta").textContent = "";
    });
  });

  $("languageSelect").addEventListener("change", () => {
    if (activeExtra) $("checkerTitle").textContent = extraTools[activeExtra];
  });
})();
