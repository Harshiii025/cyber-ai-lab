const $ = (id) => document.getElementById(id);
const state = { tool: "url", language: "en" };

const copy = {
  en: {
    protection:"Protection tools", eyebrow:"THINK BEFORE YOU CLICK", headline:'A smarter way to<br><span>stay scam-aware.</span>',
    subhead:"Check suspicious links, QR codes and messages before you trust them. Simple checks. Clear explanations. Better decisions.",
    privacy:"Only basic scan metadata is saved in this browser. AI review is optional.", workspaceKicker:"YOUR SAFETY WORKSPACE", workspaceTitle:"What would you like to check?",
    localChecks:"Quick checks", urlTitle:"Suspicious link", urlDesc:"Inspect a website address", qrTitle:"QR code", qrDesc:"Reveal where a QR code leads",
    messageTitle:"Scam message", messageDesc:"Review texts and payment requests", activeChecker:"ACTIVE CHECKER", ready:"READY",
    urlLabel:"Paste the link you want to inspect", analyse:"Analyse link", urlHint:"We inspect the address text only. We never open the link.",
    qrLabel:"Upload an image containing a QR code", uploadTitle:"Drop your QR image here", uploadSub:"or browse files · PNG, JPG, WEBP",
    qrHint:"QR decoding happens in your browser. The decoded destination is checked before you open it.",
    messageLabel:"Paste the suspicious message", messageHint:"Remove personal details before submitting.", analyseMessage:"Analyse message",
    analysisResult:"ANALYSIS RESULT", whyFlagged:"What we noticed", resultDisclaimer:"A basic check is not a guarantee. When in doubt, verify through the organisation's official app or website.",
    checkAnother:"Check another →", safetyTitle:"A quick reminder", safetyText:"Never share your OTP, UPI PIN, password or card details. You do not need to enter a UPI PIN to receive money.",
    footerText:"Built to make digital safety easier for everyone.", high:"HIGH RISK", suspicious:"SUSPICIOUS", low:"NO KNOWN THREATS",
    invalidImage:"Please choose a valid image file.", noQR:"We couldn't find a QR code in that image. Try a clearer, well-lit image.",
    qrText:"Decoded QR content:", qrNotUrl:"This QR code does not contain a web link. Treat unexpected payment or login instructions with caution.",
    scanError:"Could not read this QR image. Try another image.", networkError:"Could not reach the analysis service. Make sure the app server is running.",
    enterUrl:"Enter a web address to analyse.", enterMessage:"Paste a message to analyse.", badResponse:"The analysis service returned an unexpected response."
  },
  hi: {
    protection:"सुरक्षा टूल", eyebrow:"क्लिक करने से पहले सोचें", headline:'डिजिटल दुनिया में<br><span>सतर्क रहें।</span>',
    subhead:"संदिग्ध लिंक, QR कोड और संदेश पर भरोसा करने से पहले जांचें। आसान जांच, साफ जानकारी और बेहतर फैसले।",
    privacy:"इस ब्राउज़र में केवल जांच का सामान्य रिकॉर्ड सेव होता है। AI जांच वैकल्पिक है।", workspaceKicker:"आपका सुरक्षा कार्यक्षेत्र", workspaceTitle:"आप क्या जांचना चाहते हैं?",
    localChecks:"त्वरित जांच", urlTitle:"संदिग्ध लिंक", urlDesc:"वेबसाइट का पता जांचें", qrTitle:"QR कोड", qrDesc:"QR कोड का गंतव्य देखें",
    messageTitle:"संदिग्ध संदेश", messageDesc:"मैसेज और पेमेंट अनुरोध जांचें", activeChecker:"सक्रिय जांच", ready:"तैयार",
    urlLabel:"जांचने के लिए लिंक पेस्ट करें", analyse:"लिंक जांचें", urlHint:"हम केवल लिंक का टेक्स्ट जांचते हैं। लिंक खोलते नहीं हैं।",
    qrLabel:"QR कोड वाली इमेज अपलोड करें", uploadTitle:"QR इमेज यहां डालें", uploadSub:"या फाइल चुनें · PNG, JPG, WEBP",
    qrHint:"QR कोड आपके ब्राउज़र में पढ़ा जाता है। लिंक खोलने से पहले उसकी जांच होती है।",
    messageLabel:"संदिग्ध संदेश पेस्ट करें", messageHint:"भेजने से पहले निजी जानकारी हटा दें।", analyseMessage:"संदेश जांचें",
    analysisResult:"जांच का परिणाम", whyFlagged:"हमें क्या दिखा", resultDisclaimer:"यह शुरुआती जांच है, सुरक्षा की गारंटी नहीं। शक होने पर संस्था की आधिकारिक ऐप या वेबसाइट से पुष्टि करें।",
    checkAnother:"दूसरी जांच करें →", safetyTitle:"एक जरूरी याद", safetyText:"OTP, UPI PIN, पासवर्ड या कार्ड की जानकारी किसी से साझा न करें। पैसे पाने के लिए UPI PIN डालने की जरूरत नहीं होती।",
    footerText:"हर किसी के लिए डिजिटल सुरक्षा को आसान बनाने के लिए।", high:"ज्यादा जोखिम", suspicious:"सावधानी जरूरी", low:"कोई ज्ञात खतरा नहीं",
    invalidImage:"कृपया सही इमेज चुनें।", noQR:"इस इमेज में QR कोड नहीं मिला। साफ और अच्छी रोशनी वाली इमेज आजमाएं।",
    qrText:"QR से मिला टेक्स्ट:", qrNotUrl:"इस QR में वेब लिंक नहीं है। अनजान पेमेंट या लॉगिन निर्देशों से सावधान रहें।",
    scanError:"QR इमेज पढ़ी नहीं जा सकी। दूसरी इमेज आजमाएं।", networkError:"जांच सेवा से संपर्क नहीं हो पाया। सर्वर चालू है या नहीं देखें।",
    enterUrl:"जांचने के लिए वेब पता डालें।", enterMessage:"जांचने के लिए संदेश पेस्ट करें।", badResponse:"जांच सेवा से सही जवाब नहीं मिला।"
  },
  pa: {
    protection:"ਸੁਰੱਖਿਆ ਟੂਲ", eyebrow:"ਕਲਿੱਕ ਕਰਨ ਤੋਂ ਪਹਿਲਾਂ ਸੋਚੋ", headline:'ਡਿਜ਼ਿਟਲ ਦੁਨੀਆ ਵਿੱਚ<br><span>ਸਾਵਧਾਨ ਰਹੋ।</span>',
    subhead:"ਸ਼ੱਕੀ ਲਿੰਕ, QR ਕੋਡ ਅਤੇ ਸੁਨੇਹਿਆਂ 'ਤੇ ਭਰੋਸਾ ਕਰਨ ਤੋਂ ਪਹਿਲਾਂ ਜਾਂਚ ਕਰੋ। ਸੌਖੀ ਜਾਂਚ, ਸਾਫ਼ ਜਾਣਕਾਰੀ, ਵਧੀਆ ਫ਼ੈਸਲੇ।",
    privacy:"ਇਸ ਬ੍ਰਾਊਜ਼ਰ ਵਿੱਚ ਸਿਰਫ਼ ਜਾਂਚ ਦਾ ਆਮ ਰਿਕਾਰਡ ਸੰਭਾਲਿਆ ਜਾਂਦਾ ਹੈ। AI ਜਾਂਚ ਵਿਕਲਪਿਕ ਹੈ।", workspaceKicker:"ਤੁਹਾਡਾ ਸੁਰੱਖਿਆ ਖੇਤਰ", workspaceTitle:"ਤੁਸੀਂ ਕੀ ਜਾਂਚਣਾ ਚਾਹੁੰਦੇ ਹੋ?",
    localChecks:"ਤੁਰੰਤ ਜਾਂਚ", urlTitle:"ਸ਼ੱਕੀ ਲਿੰਕ", urlDesc:"ਵੈੱਬਸਾਈਟ ਦਾ ਪਤਾ ਜਾਂਚੋ", qrTitle:"QR ਕੋਡ", qrDesc:"QR ਕੋਡ ਕਿੱਥੇ ਲੈ ਜਾਂਦਾ ਹੈ ਵੇਖੋ",
    messageTitle:"ਸ਼ੱਕੀ ਸੁਨੇਹਾ", messageDesc:"ਟੈਕਸਟ ਅਤੇ ਭੁਗਤਾਨ ਬੇਨਤੀਆਂ ਜਾਂਚੋ", activeChecker:"ਮੌਜੂਦਾ ਜਾਂਚ", ready:"ਤਿਆਰ",
    urlLabel:"ਜਾਂਚਣ ਲਈ ਲਿੰਕ ਪੇਸਟ ਕਰੋ", analyse:"ਲਿੰਕ ਜਾਂਚੋ", urlHint:"ਅਸੀਂ ਸਿਰਫ਼ ਪਤੇ ਦਾ ਟੈਕਸਟ ਜਾਂਚਦੇ ਹਾਂ। ਲਿੰਕ ਨਹੀਂ ਖੋਲ੍ਹਦੇ।",
    qrLabel:"QR ਕੋਡ ਵਾਲੀ ਤਸਵੀਰ ਅੱਪਲੋਡ ਕਰੋ", uploadTitle:"ਆਪਣੀ QR ਤਸਵੀਰ ਇੱਥੇ ਪਾਓ", uploadSub:"ਜਾਂ ਫ਼ਾਈਲ ਚੁਣੋ · PNG, JPG, WEBP",
    qrHint:"QR ਕੋਡ ਤੁਹਾਡੇ ਬ੍ਰਾਊਜ਼ਰ ਵਿੱਚ ਪੜ੍ਹਿਆ ਜਾਂਦਾ ਹੈ। ਖੋਲ੍ਹਣ ਤੋਂ ਪਹਿਲਾਂ ਮੰਜ਼ਿਲ ਜਾਂਚੀ ਜਾਂਦੀ ਹੈ।",
    messageLabel:"ਸ਼ੱਕੀ ਸੁਨੇਹਾ ਪੇਸਟ ਕਰੋ", messageHint:"ਭੇਜਣ ਤੋਂ ਪਹਿਲਾਂ ਨਿੱਜੀ ਜਾਣਕਾਰੀ ਹਟਾਓ।", analyseMessage:"ਸੁਨੇਹਾ ਜਾਂਚੋ",
    analysisResult:"ਜਾਂਚ ਦਾ ਨਤੀਜਾ", whyFlagged:"ਸਾਨੂੰ ਕੀ ਮਿਲਿਆ", resultDisclaimer:"ਇਹ ਮੁੱਢਲੀ ਜਾਂਚ ਹੈ, ਸੁਰੱਖਿਆ ਦੀ ਗਾਰੰਟੀ ਨਹੀਂ। ਸ਼ੱਕ ਹੋਵੇ ਤਾਂ ਸੰਸਥਾ ਦੀ ਅਧਿਕਾਰਤ ਐਪ ਜਾਂ ਵੈੱਬਸਾਈਟ ਰਾਹੀਂ ਪੁਸ਼ਟੀ ਕਰੋ।",
    checkAnother:"ਹੋਰ ਜਾਂਚੋ →", safetyTitle:"ਇੱਕ ਜ਼ਰੂਰੀ ਯਾਦ", safetyText:"OTP, UPI PIN, ਪਾਸਵਰਡ ਜਾਂ ਕਾਰਡ ਵੇਰਵੇ ਕਿਸੇ ਨਾਲ ਸਾਂਝੇ ਨਾ ਕਰੋ। ਪੈਸੇ ਪ੍ਰਾਪਤ ਕਰਨ ਲਈ UPI PIN ਦੀ ਲੋੜ ਨਹੀਂ ਹੁੰਦੀ।",
    footerText:"ਹਰ ਕਿਸੇ ਲਈ ਡਿਜ਼ਿਟਲ ਸੁਰੱਖਿਆ ਆਸਾਨ ਬਣਾਉਣ ਲਈ।", high:"ਵੱਧ ਖ਼ਤਰਾ", suspicious:"ਸਾਵਧਾਨ ਰਹੋ", low:"ਕੋਈ ਜਾਣਿਆ ਖ਼ਤਰਾ ਨਹੀਂ",
    invalidImage:"ਕਿਰਪਾ ਕਰਕੇ ਸਹੀ ਤਸਵੀਰ ਚੁਣੋ।", noQR:"ਇਸ ਤਸਵੀਰ ਵਿੱਚ QR ਕੋਡ ਨਹੀਂ ਮਿਲਿਆ। ਹੋਰ ਸਾਫ਼ ਤਸਵੀਰ ਅਜ਼ਮਾਓ।",
    qrText:"QR ਤੋਂ ਮਿਲਿਆ ਟੈਕਸਟ:", qrNotUrl:"ਇਸ QR ਵਿੱਚ ਵੈੱਬ ਲਿੰਕ ਨਹੀਂ ਹੈ। ਅਣਜਾਣ ਭੁਗਤਾਨ ਜਾਂ ਲਾਗਇਨ ਹਦਾਇਤਾਂ ਤੋਂ ਸਾਵਧਾਨ ਰਹੋ।",
    scanError:"QR ਤਸਵੀਰ ਪੜ੍ਹੀ ਨਹੀਂ ਜਾ ਸਕੀ। ਹੋਰ ਤਸਵੀਰ ਅਜ਼ਮਾਓ।", networkError:"ਜਾਂਚ ਸੇਵਾ ਨਾਲ ਸੰਪਰਕ ਨਹੀਂ ਹੋ ਸਕਿਆ। ਸਰਵਰ ਚੱਲ ਰਿਹਾ ਹੈ ਜਾਂ ਨਹੀਂ ਵੇਖੋ।",
    enterUrl:"ਜਾਂਚਣ ਲਈ ਵੈੱਬ ਪਤਾ ਦਿਓ।", enterMessage:"ਜਾਂਚਣ ਲਈ ਸੁਨੇਹਾ ਪੇਸਟ ਕਰੋ।", badResponse:"ਜਾਂਚ ਸੇਵਾ ਤੋਂ ਸਹੀ ਜਵਾਬ ਨਹੀਂ ਮਿਲਿਆ।"
  }
};

function t(key) { return copy[state.language][key] || copy.en[key] || key; }
function applyLanguage() {
  document.documentElement.lang = state.language === "hi" ? "hi" : state.language === "pa" ? "pa" : "en";
  document.querySelectorAll("[data-i18n]").forEach(node => {
    const value = t(node.dataset.i18n);
    if (node.id === "headline") node.innerHTML = value;
    else node.textContent = value;
  });
  $("checkerTitle").textContent = t(state.tool === "url" ? "urlTitle" : state.tool === "qr" ? "qrTitle" : "messageTitle");
}
$("languageSelect").addEventListener("change", e => { state.language = e.target.value; applyLanguage(); });

function selectTool(tool) {
  state.tool = tool;
  document.querySelectorAll("[data-tool-card]").forEach(card => card.classList.toggle("active", card.dataset.toolCard === tool));
  ["url","qr","message"].forEach(name => $(name + "Form").classList.toggle("hidden", name !== tool));
  $("checkerTitle").textContent = t(tool === "url" ? "urlTitle" : tool === "qr" ? "qrTitle" : "messageTitle");
  hideResult();
}
document.querySelectorAll("[data-tool-card]").forEach(card => card.addEventListener("click", () => selectTool(card.dataset.toolCard)));

function showError(message) { $("errorBox").textContent = message; $("errorBox").classList.remove("hidden"); }
function hideResult() { $("resultPanel").classList.add("hidden"); $("errorBox").classList.add("hidden"); }
function renderResult(data) {
  $("errorBox").classList.add("hidden");
  $("resultPanel").classList.remove("hidden");
  const risk = ["high","suspicious","low"].includes(data.risk) ? data.risk : "suspicious";
  $("resultTitle").textContent = data.title || t("badResponse");
  $("resultSummary").textContent = data.summary || "";
  $("riskBadge").textContent = t(risk);
  $("riskBadge").className = "risk-badge " + risk;
  $("resultSymbol").textContent = risk === "low" ? "✓" : "!";
  $("resultSymbol").style.background = risk === "high" ? "#fff0ef" : risk === "low" ? "#e9f8f2" : "#fff4e9";
  $("resultSymbol").style.color = risk === "high" ? "#d14c44" : risk === "low" ? "#16845f" : "#d98b2c";
  $("scoreBar").style.width = Math.max(3, Math.min(100, Number(data.score) || 0)) + "%";
  $("scoreBar").className = risk;
  const list = $("findingsList");
  list.replaceChildren();
  (Array.isArray(data.findings) ? data.findings : []).forEach(item => {
    const li = document.createElement("li");
    li.textContent = String(item);
    list.appendChild(li);
  });
  $("resultPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function analyse(endpoint, payload) {
  hideResult();
  try {
    const response = await fetch(endpoint, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || t("badResponse"));
    renderResult(data);
  } catch (error) {
    showError(error instanceof TypeError ? t("networkError") : error.message);
  }
}

$("urlForm").addEventListener("submit", event => {
  event.preventDefault();
  const url = $("urlInput").value.trim();
  if (!url) return showError(t("enterUrl"));
  analyse("/api/analyze/url", { url });
});
$("messageForm").addEventListener("submit", event => {
  event.preventDefault();
  const message = $("messageInput").value.trim();
  if (!message) return showError(t("enterMessage"));
  analyse("/api/analyze/message", { message, language: state.language });
});

$("qrInput").addEventListener("change", async event => {
  hideResult();
  $("decodedUrl").classList.add("hidden");
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  if (!file.type.startsWith("image/")) return showError(t("invalidImage"));
  if (!window.jsQR) return showError(t("scanError"));
  try {
    const image = await createImageBitmap(file);
    const canvas = document.createElement("canvas");
    const scale = Math.min(1, 1800 / Math.max(image.width, image.height));
    canvas.width = Math.round(image.width * scale);
    canvas.height = Math.round(image.height * scale);
    const context = canvas.getContext("2d", { willReadFrequently: true });
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
    const result = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: "attemptBoth" });
    if (!result) return showError(t("noQR"));
    const raw = result.data.trim();
    $("decodedUrl").textContent = t("qrText") + " " + raw;
    $("decodedUrl").classList.remove("hidden");
    if (/^(https?:\/\/|www\.)/i.test(raw) || /^[\w.-]+\.[a-z]{2,}(\/|$)/i.test(raw)) {
      $("urlInput").value = raw;
      await analyse("/api/analyze/url", { url: raw });
    } else if (/^upi:\/\/pay\?/i.test(raw)) {
      let recipient = "";
      let amount = "";
      try {
        const params = new URL(raw).searchParams;
        recipient = params.get("pa") || "";
        amount = params.get("am") || "";
      } catch (_) {}
      renderResult({
        risk: "suspicious", score: 25, title: "UPI payment QR detected — verify before paying",
        summary: "This QR contains a payment instruction. It is not proof of fraud.",
        findings: [
          recipient ? "Possible payee identifier: " + recipient : "A UPI payment destination is embedded.",
          amount ? "Requested amount: " + amount : "No fixed amount was detected.",
          "Confirm the recipient name and amount inside your trusted payment app. Never enter your UPI PIN to receive money."
        ], kind: "qr"
      });
    } else {
      renderResult({
        risk: "suspicious", score: 25, title: t("qrNotUrl"),
        summary: t("qrHint"), findings: [t("qrNotUrl")], kind: "qr"
      });
    }
    image.close();
  } catch (error) {
    showError(t("scanError"));
  }
});

$("resetBtn").addEventListener("click", () => {
  if (state.tool === "url") $("urlInput").value = "";
  if (state.tool === "message") $("messageInput").value = "";
  if (state.tool === "qr") { $("qrInput").value = ""; $("decodedUrl").classList.add("hidden"); }
  hideResult();
});
applyLanguage();
