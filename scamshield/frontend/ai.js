(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const form = $("aiForm");
  const button = $("aiSubmit");
  const status = $("aiStatus");
  if (!form || !button || !status) return;
  let aiEnabled = false;

  async function checkConfiguration() {
    try {
      const response = await fetch("/api/ai/status");
      const data = await response.json();
      if (!response.ok) throw new Error("Could not check AI configuration.");
      aiEnabled = Boolean(data.enabled);
      button.disabled = !aiEnabled;
      status.textContent = data.enabled
        ? "AI review is enabled · " + data.provider + " · " + data.model + ". Your text is sent only after you press Review with AI."
        : "AI review is not configured. Add OPENAI_API_KEY to the server environment, then restart SCAMSHIELD.";
      status.classList.toggle("ready", Boolean(data.enabled));
    } catch (_) {
      aiEnabled = false;
      button.disabled = true;
      status.textContent = "Could not check AI configuration. Make sure the SCAMSHIELD server is running.";
      status.classList.remove("ready");
    }
  }

  form.addEventListener("submit", async event => {
    event.preventDefault();
    const content = $("aiContent").value.trim();
    const kind = $("aiKind").value;
    if (!content) {
      status.textContent = "Paste the suspicious content before requesting an AI review.";
      return;
    }
    if (!$("aiConsent").checked) {
      status.textContent = "Confirm that you understand the submitted text will be sent to the configured AI provider.";
      return;
    }
    button.disabled = true;
    const original = button.innerHTML;
    button.textContent = "Reviewing…";
    status.textContent = "AI is reviewing the supplied content. Do not close this page.";
    try {
      const response = await fetch("/api/analyze/ai", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({kind, content, language: $("languageSelect").value})
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "AI review failed.");
      window.renderResult(data);
      const meta = $("reportMeta");
      meta.textContent = "AI review: " + data.details.provider + " · " + data.details.model +
        " · self-assessed confidence " + data.details.confidence + "/100 · Combined risk: " +
        data.risk.toUpperCase() + ". The AI verdict cannot lower a local high-risk result.";
      meta.classList.remove("hidden");
      status.textContent = "AI review complete. Read the evidence and recommended actions below.";
      $("resultPanel").scrollIntoView({behavior: "smooth", block: "nearest"});
    } catch (error) {
      status.textContent = error instanceof TypeError
        ? "Could not reach SCAMSHIELD. Check that the server is running."
        : error.message;
    } finally {
      button.innerHTML = original;
      button.disabled = !aiEnabled;
    }
  });

  $("resetBtn").addEventListener("click", () => {
    const card = document.querySelector('[data-tool-card="ai"]');
    if (!card || !card.classList.contains("active")) return;
    $("aiContent").value = "";
    $("aiConsent").checked = false;
    $("reportMeta").classList.add("hidden");
    $("reportMeta").textContent = "";
  });

  checkConfiguration();
})();