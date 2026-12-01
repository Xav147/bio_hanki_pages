(() => {
  "use strict";

  const STORAGE_KEY = "quiz-biologia-progress-v1";
  const EXPECTED_QUIZZES = 8;
  const EXPECTED_QUESTION_COUNTS = {
    "vie-trasporto-elettroni": 10,
    "trioso-saccarosio-amido": 10,
    "piante-cam": 10,
    "piante-c4": 10,
    "ferro": 10,
    "fotosistema-ii": 10,
    "fisiologia-vegetale": 60,
    "nutrizione-minerale": 30
  };
  const EXPECTED_TOTAL_QUESTIONS = Object.values(EXPECTED_QUESTION_COUNTS).reduce((total, count) => total + count, 0);
  const app = document.querySelector("#app");
  const announcer = document.querySelector("#announcer");
  const networkStatus = document.querySelector("#network-status");
  const offlineStatus = document.querySelector("#offline-status");
  const installButton = document.querySelector("#install-button");
  const installGuide = document.querySelector("#install-guide");
  const quizById = new Map();
  let encryptedEnvelope = null;
  let unlocked = false;
  let progress = readProgress();
  let deferredInstallPrompt = null;

  document.addEventListener("DOMContentLoaded", init);
  window.addEventListener("hashchange", route);
  window.addEventListener("online", updateNetworkStatus);
  window.addEventListener("offline", updateNetworkStatus);
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    deferredInstallPrompt = event;
    updateInstallStatus();
  });
  window.addEventListener("appinstalled", () => {
    deferredInstallPrompt = null;
    updateInstallStatus();
    announce("Applicazione installata.");
  });
  document.addEventListener("keydown", handleKeyboardShortcuts);

  async function init() {
    setupInstallUx();
    updateNetworkStatus();
    updateInstallStatus();
    registerServiceWorker();
    if (!window.isSecureContext || !window.crypto?.subtle) {
      renderSecureContextRequired();
      return;
    }
    await loadEncryptedEnvelope();
  }

  function renderSecureContextRequired() {
    document.title = "HTTPS richiesto · Bio Hanki";
    app.innerHTML = `
      <section class="error-screen">
        <p class="eyebrow">Connessione sicura richiesta</p>
        <h1 tabindex="-1">Apri l'app tramite HTTPS</h1>
        <p>La decifratura e la modalità offline richiedono un contesto sicuro. Usa l'indirizzo GitHub Pages oppure localhost sul computer.</p>
      </section>`;
    focusMainHeading();
  }

  async function loadEncryptedEnvelope() {
    app.innerHTML = '<section class="loading-screen" aria-live="polite"><div class="loader" aria-hidden="true"></div><p>Caricamento dei dati protetti…</p></section>';
    try {
      const response = await fetch("quiz.enc.json", { cache: "no-store" });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const envelope = await response.json();
      validateEnvelope(envelope);
      encryptedEnvelope = envelope;
      renderUnlock();
    } catch {
      encryptedEnvelope = null;
      renderPayloadUnavailable();
    }
  }

  function renderUnlock() {
    document.title = "Sblocca · Quiz di biologia vegetale";
    app.innerHTML = `
      <section class="unlock-shell" aria-labelledby="unlock-title">
        <div class="unlock-card">
          <span class="lock-mark" aria-hidden="true">●</span>
          <p class="eyebrow">Contenuto protetto</p>
          <h1 id="unlock-title" tabindex="-1">Sblocca i quiz</h1>
          <p class="lead">Inserisci la password dei quiz. La decifratura avviene localmente e la password non viene salvata.</p>
          <form id="unlock-form" class="unlock-form">
            <label for="quiz-passphrase">Password</label>
            <div class="password-row">
              <input id="quiz-passphrase" name="passphrase" type="password" required autocomplete="off" autocapitalize="none" spellcheck="false">
              <button class="button" type="submit">Sblocca</button>
            </div>
            <p class="form-status" id="unlock-status" role="status" aria-live="polite"></p>
          </form>
          <div class="privacy-note"><strong>Offline:</strong> dopo il primo caricamento completo, puoi riaprire l'app senza rete e inserire normalmente la password.</div>
        </div>
      </section>`;
    document.querySelector("#unlock-form").addEventListener("submit", unlockQuizzes);
    focusMainHeading();
    requestAnimationFrame(() => document.querySelector("#quiz-passphrase")?.focus());
  }

  async function unlockQuizzes(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const input = form.elements.passphrase;
    const button = form.querySelector("button[type='submit']");
    const status = document.querySelector("#unlock-status");
    const passphrase = input.value;
    if (!passphrase || !encryptedEnvelope) return;

    button.disabled = true;
    input.disabled = true;
    status.className = "form-status working";
    status.textContent = "Verifica in corso…";

    try {
      const quizzes = await decryptPayload(encryptedEnvelope, passphrase);
      if (!Array.isArray(quizzes) || quizzes.length !== EXPECTED_QUIZZES) throw new Error("Payload non valido");
      const totalQuestions = quizzes.reduce((total, quiz) => total + (Array.isArray(quiz.questions) ? quiz.questions.length : 0), 0);
      if (totalQuestions !== EXPECTED_TOTAL_QUESTIONS) throw new Error("Payload non valido");
      quizById.clear();
      quizzes.forEach((quiz, index) => {
        validateQuiz(quiz, `quiz ${index + 1}`);
        if (quizById.has(quiz.id)) throw new Error("ID duplicato");
        quizById.set(quiz.id, quiz);
      });
      input.value = "";
      unlocked = true;
      route();
      announce("Quiz sbloccati.");
    } catch {
      input.value = "";
      input.disabled = false;
      button.disabled = false;
      status.className = "form-status error";
      status.textContent = "Impossibile sbloccare. Controlla la password e riprova.";
      input.focus();
    }
  }

  async function decryptPayload(envelope, passphrase) {
    const passphraseBytes = new TextEncoder().encode(passphrase);
    try {
      const baseKey = await crypto.subtle.importKey("raw", passphraseBytes, "PBKDF2", false, ["deriveKey"]);
      const key = await crypto.subtle.deriveKey({
        name: "PBKDF2",
        hash: "SHA-256",
        salt: decodeBase64(envelope.salt),
        iterations: envelope.iterations
      }, baseKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64(envelope.iv) }, key, decodeBase64(envelope.ciphertext));
      try {
        return JSON.parse(new TextDecoder().decode(plaintext));
      } finally {
        new Uint8Array(plaintext).fill(0);
      }
    } finally {
      passphraseBytes.fill(0);
    }
  }

  function validateEnvelope(envelope) {
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) throw new Error("Envelope non valido");
    const expected = ["ciphertext", "envelope", "iterations", "iv", "salt", "version"];
    if (JSON.stringify(Object.keys(envelope).sort()) !== JSON.stringify(expected)) throw new Error("Envelope non valido");
    if (envelope.envelope !== "bio-hanki-encrypted-quizzes" || envelope.version !== 1) throw new Error("Envelope non valido");
    if (!Number.isInteger(envelope.iterations) || envelope.iterations < 600000) throw new Error("Envelope non valido");
    if (decodeBase64(envelope.salt).byteLength < 16 || decodeBase64(envelope.iv).byteLength !== 12 || decodeBase64(envelope.ciphertext).byteLength < 17) {
      throw new Error("Envelope non valido");
    }
  }

  function decodeBase64(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) throw new Error("Base64 non valido");
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }

  function validateQuiz(quiz, file) {
    if (!quiz || typeof quiz !== "object" || Array.isArray(quiz)) throw new Error(`${file}: formato non valido`);
    for (const field of ["id", "title", "sourcePdf", "description"]) {
      if (typeof quiz[field] !== "string" || !quiz[field].trim()) throw new Error(`${file}: campo “${field}” mancante`);
    }
    if (!/^[a-zA-Z0-9_-]+$/.test(quiz.id)) throw new Error(`${file}: identificatore non valido`);
    const expectedQuestions = EXPECTED_QUESTION_COUNTS[quiz.id];
    if (!Number.isInteger(expectedQuestions) || expectedQuestions < 1) throw new Error(`${file}: identificatore non previsto`);
    if (!Array.isArray(quiz.questions) || quiz.questions.length !== expectedQuestions) throw new Error(`${file}: devono esserci esattamente ${expectedQuestions} domande`);

    quiz.questions.forEach((question, index) => {
      const prefix = `${file}, domanda ${index + 1}`;
      if (!question || typeof question.question !== "string" || !question.question.trim()) throw new Error(`${prefix}: testo mancante`);
      if (!Array.isArray(question.options) || question.options.length !== 4 || question.options.some((option) => typeof option !== "string" || !option.trim())) {
        throw new Error(`${prefix}: servono esattamente 4 opzioni`);
      }
      if (!Number.isInteger(question.correctIndex) || question.correctIndex < 0 || question.correctIndex > 3) throw new Error(`${prefix}: risposta corretta non valida`);
      if (typeof question.explanation !== "string" || !question.explanation.trim()) throw new Error(`${prefix}: spiegazione mancante`);
      if ((!Number.isInteger(question.sourcePage) || question.sourcePage < 1) && (typeof question.sourcePage !== "string" || !question.sourcePage.trim())) {
        throw new Error(`${prefix}: pagina sorgente non valida`);
      }
    });
  }

  function route() {
    if (!unlocked) return;
    const raw = location.hash.replace(/^#\/?/, "");
    const parts = raw.split("/").filter(Boolean).map(safeDecode);

    if (!parts.length) return renderHome();
    if (parts[0] === "quiz" && parts[1]) return renderQuiz(parts[1]);
    if (parts[0] === "results" && parts[1]) return renderResults(parts[1]);
    renderNotFound();
  }

  function renderHome() {
    document.title = "Quiz di biologia vegetale";
    const quizzes = [...quizById.values()];
    const cards = quizzes.map((quiz, index) => quizCardMarkup(quiz, index)).join("");

    app.innerHTML = `
      <section class="home-intro" aria-labelledby="home-title">
        <p class="eyebrow">Allenamento offline</p>
        <h1 id="home-title" tabindex="-1">Metti alla prova ciò che sai.</h1>
        <p class="lead">Otto quiz per un totale di 150 domande, con correzione immediata, spiegazioni e riferimento alla pagina del materiale originale.</p>
      </section>
      <section aria-labelledby="quiz-list-title">
        <div class="home-heading-row">
          <h2 id="quiz-list-title">Scegli una materia</h2>
          <button class="button danger-link" id="reset-progress" type="button">Azzera progressi</button>
        </div>
        <div class="quiz-grid">${cards}</div>
      </section>`;

    document.querySelector("#reset-progress")?.addEventListener("click", resetAllProgress);
    focusMainHeading();
  }

  function quizCardMarkup(quiz, index) {
    const saved = getQuizProgress(quiz.id);
    const attempt = normalizeAttempt(saved.inProgress, quiz.questions.length);
    const answered = attempt.answers.filter(Number.isInteger).length;
    const completed = Boolean(saved.completed);
    const percentage = completed ? 100 : Math.round((answered / quiz.questions.length) * 100);
    let progressLabel = "Non iniziato";
    let actionLabel = "Inizia il quiz";

    if (completed) {
      progressLabel = `Completato · miglior risultato ${saved.bestScore || 0}/${quiz.questions.length}`;
      actionLabel = "Rifai o rivedi";
    } else if (answered) {
      progressLabel = `${answered} domande su ${quiz.questions.length}`;
      actionLabel = "Continua";
    }

    return `
      <a class="quiz-card" href="#/quiz/${encodeURIComponent(quiz.id)}">
        <span class="card-number">QUIZ ${String(index + 1).padStart(2, "0")}</span>
        <h3>${escapeHtml(quiz.title)}</h3>
        <p>${escapeHtml(quiz.description)}</p>
        <div class="card-bottom">
          <div class="mini-progress" aria-label="${escapeHtml(progressLabel)}">
            <div class="mini-progress-track" aria-hidden="true"><div class="mini-progress-fill" style="width:${percentage}%"></div></div>
            <span class="mini-progress-label">${escapeHtml(progressLabel)}</span>
          </div>
          <div class="card-action"><span>${actionLabel}</span><span aria-hidden="true">→</span></div>
        </div>
      </a>`;
  }

  function renderQuiz(id, shouldFocusHeading = true) {
    const quiz = quizById.get(id);
    if (!quiz) return renderMissingQuiz();

    const saved = getQuizProgress(id);
    let attempt = normalizeAttempt(saved.inProgress, quiz.questions.length);
    if (attempt.currentIndex >= quiz.questions.length) {
      location.replace(`#${`/results/${encodeURIComponent(id)}`}`);
      return;
    }

    saved.inProgress = attempt;
    progress[id] = saved;
    saveProgress();

    const index = attempt.currentIndex;
    const question = quiz.questions[index];
    const selected = attempt.answers[index];
    const hasAnswered = Number.isInteger(selected);
    const currentScore = scoreAttempt(quiz, attempt.answers);
    const optionLetters = ["A", "B", "C", "D"];
    const options = question.options.map((option, optionIndex) => {
      let stateClass = "";
      let suffix = "";
      if (hasAnswered) {
        if (optionIndex === question.correctIndex) {
          stateClass = " is-correct";
          suffix = '<span class="sr-only">, risposta corretta</span>';
        } else if (optionIndex === selected) {
          stateClass = " is-wrong";
          suffix = '<span class="sr-only">, risposta scelta, errata</span>';
        } else stateClass = " is-muted";
      }
      return `
        <button class="option-button${stateClass}" type="button" data-option="${optionIndex}" ${hasAnswered ? "disabled" : ""}>
          <span class="option-letter" aria-hidden="true">${optionLetters[optionIndex]}</span>
          <span>${escapeHtml(option)}${suffix}</span>
        </button>`;
    }).join("");

    const feedback = hasAnswered ? feedbackMarkup(quiz, question, selected) : "";
    const progressPercent = ((index + (hasAnswered ? 1 : 0)) / quiz.questions.length) * 100;
    document.title = `${quiz.title} · Domanda ${index + 1}`;

    app.innerHTML = `
      <section class="quiz-shell" aria-labelledby="question-title">
        <div class="quiz-topbar">
          <a class="back-link" href="#/">← Tutti i quiz</a>
          <div>
            <div class="question-count">Domanda ${index + 1} di ${quiz.questions.length}</div>
            <div class="progress-track" role="progressbar" aria-label="Avanzamento del quiz" aria-valuemin="0" aria-valuemax="${quiz.questions.length}" aria-valuenow="${index + (hasAnswered ? 1 : 0)}">
              <div class="progress-fill" style="width:${progressPercent}%"></div>
            </div>
          </div>
          <div class="live-score">${currentScore} corrette</div>
        </div>

        <article class="question-card">
          <p class="eyebrow">${escapeHtml(quiz.title)}</p>
          <h1 id="question-title" tabindex="-1">${escapeHtml(question.question)}</h1>
          <div class="options" role="group" aria-label="Scegli una risposta">${options}</div>
          ${feedback}
          ${hasAnswered ? `<div class="question-actions"><button class="button" id="next-question" type="button">${index === quiz.questions.length - 1 ? "Vedi il risultato" : "Prossima domanda"} →</button></div>` : ""}
        </article>
      </section>`;

    document.querySelectorAll("[data-option]").forEach((button) => {
      button.addEventListener("click", () => answerQuestion(id, Number(button.dataset.option)));
    });
    document.querySelector("#next-question")?.addEventListener("click", () => nextQuestion(id));
    if (shouldFocusHeading) focusMainHeading();
  }

  function feedbackMarkup(quiz, question, selected) {
    const correct = selected === question.correctIndex;
    return `
      <div class="feedback${correct ? "" : " wrong"}" role="status" tabindex="-1" id="answer-feedback">
        <div class="feedback-title">${correct ? "Esatto!" : "Non è la risposta corretta."}</div>
        <p>${escapeHtml(question.explanation)}</p>
        <p class="source-reference">Fonte: ${escapeHtml(quiz.sourcePdf)} · pagina ${escapeHtml(String(question.sourcePage))}</p>
      </div>`;
  }

  function answerQuestion(id, selectedIndex) {
    const quiz = quizById.get(id);
    if (!quiz) return;
    const saved = getQuizProgress(id);
    const attempt = normalizeAttempt(saved.inProgress, quiz.questions.length);
    if (Number.isInteger(attempt.answers[attempt.currentIndex])) return;
    if (!Number.isInteger(selectedIndex) || selectedIndex < 0 || selectedIndex > 3) return;

    attempt.answers[attempt.currentIndex] = selectedIndex;
    saved.inProgress = attempt;
    saved.completed = false;
    progress[id] = saved;
    saveProgress();
    const correct = selectedIndex === quiz.questions[attempt.currentIndex].correctIndex;
    renderQuiz(id, false);
    announce(correct ? "Risposta corretta." : "Risposta errata. È mostrata la risposta corretta.");
    document.querySelector("#answer-feedback")?.focus({ preventScroll: true });
  }

  function nextQuestion(id) {
    const quiz = quizById.get(id);
    if (!quiz) return;
    const saved = getQuizProgress(id);
    const attempt = normalizeAttempt(saved.inProgress, quiz.questions.length);
    if (!Number.isInteger(attempt.answers[attempt.currentIndex])) return;

    attempt.currentIndex += 1;
    saved.inProgress = attempt;
    progress[id] = saved;
    saveProgress();

    if (attempt.currentIndex >= quiz.questions.length) location.hash = `/results/${encodeURIComponent(id)}`;
    else renderQuiz(id);
  }

  function renderResults(id) {
    const quiz = quizById.get(id);
    if (!quiz) return renderMissingQuiz();
    const saved = getQuizProgress(id);
    const attempt = normalizeAttempt(saved.inProgress, quiz.questions.length);
    const answered = attempt.answers.filter(Number.isInteger).length;
    if (answered < quiz.questions.length) {
      location.replace(`#${`/quiz/${encodeURIComponent(id)}`}`);
      return;
    }

    const score = scoreAttempt(quiz, attempt.answers);
    saved.completed = true;
    saved.lastScore = score;
    saved.bestScore = Math.max(Number(saved.bestScore) || 0, score);
    saved.completedAt = new Date().toISOString();
    saved.inProgress = { ...attempt, currentIndex: quiz.questions.length };
    progress[id] = saved;
    saveProgress();

    const percentage = Math.round((score / quiz.questions.length) * 100);
    const mistakes = quiz.questions.map((question, index) => ({ question, index, selected: attempt.answers[index] }))
      .filter((item) => item.selected !== item.question.correctIndex);
    const message = percentage === 100 ? "Ottimo: nessun errore." : percentage >= 70 ? "Buon risultato. Rivedi gli errori per consolidare." : "Continua ad allenarti: la revisione ti aiuterà.";
    document.title = `Risultato · ${quiz.title}`;

    app.innerHTML = `
      <section aria-labelledby="result-title">
        <div class="result-card">
          <div class="score-ring" style="--score:${percentage}%" role="img" aria-label="Punteggio ${score} su ${quiz.questions.length}">
            <strong>${score}/${quiz.questions.length}</strong><small>${percentage}%</small>
          </div>
          <p class="eyebrow">Quiz completato</p>
          <h1 id="result-title" tabindex="-1">${escapeHtml(quiz.title)}</h1>
          <p class="result-summary">${message}<br>Miglior risultato: <strong>${saved.bestScore}/${quiz.questions.length}</strong>.</p>
          <div class="result-actions">
            <button class="button" id="retry-quiz" type="button">Rifai il quiz</button>
            ${mistakes.length ? '<button class="button secondary" id="show-review" type="button">Rivedi gli errori</button>' : ""}
            <a class="button secondary" href="#/">Torna alla home</a>
          </div>
        </div>
        ${reviewMarkup(quiz, mistakes)}
      </section>`;

    document.querySelector("#retry-quiz")?.addEventListener("click", () => retryQuiz(id));
    document.querySelector("#show-review")?.addEventListener("click", () => {
      document.querySelector("#review-errors")?.scrollIntoView({ behavior: "smooth", block: "start" });
      document.querySelector("#review-title")?.focus({ preventScroll: true });
    });
    focusMainHeading();
  }

  function reviewMarkup(quiz, mistakes) {
    if (!mistakes.length) return "";
    const items = mistakes.map(({ question, index, selected }) => `
      <article class="review-item">
        <span class="review-number">Domanda ${index + 1}</span>
        <h3>${escapeHtml(question.question)}</h3>
        <p class="review-answer"><strong>La tua risposta:</strong> ${escapeHtml(question.options[selected])}</p>
        <p class="review-answer"><strong>Risposta corretta:</strong> ${escapeHtml(question.options[question.correctIndex])}</p>
        <p class="review-explanation">${escapeHtml(question.explanation)}</p>
        <p class="source-reference">Fonte: ${escapeHtml(quiz.sourcePdf)} · pagina ${escapeHtml(String(question.sourcePage))}</p>
      </article>`).join("");
    return `
      <section class="review" id="review-errors" aria-labelledby="review-title">
        <div class="review-header"><p class="eyebrow">Ripasso mirato</p><h2 id="review-title" tabindex="-1">Revisione degli errori (${mistakes.length})</h2></div>
        <div class="review-list">${items}</div>
      </section>`;
  }

  function retryQuiz(id) {
    const quiz = quizById.get(id);
    if (!quiz) return;
    const saved = getQuizProgress(id);
    saved.completed = false;
    saved.inProgress = blankAttempt(quiz.questions.length);
    progress[id] = saved;
    saveProgress();
    location.hash = `/quiz/${encodeURIComponent(id)}`;
  }

  function handleKeyboardShortcuts(event) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing) return;
    const activeTag = document.activeElement?.tagName;
    if (activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT") return;

    const option = /^[1-4]$/.test(event.key) ? document.querySelector(`[data-option="${Number(event.key) - 1}"]:not(:disabled)`) : null;
    if (option) {
      event.preventDefault();
      option.click();
      return;
    }
    if (event.key === "Enter" && document.querySelector("#next-question") && document.activeElement?.tagName !== "BUTTON" && document.activeElement?.tagName !== "A") {
      event.preventDefault();
      document.querySelector("#next-question").click();
    }
  }

  function renderMissingQuiz() {
    document.title = "Quiz non trovato";
    app.innerHTML = `
      <section class="error-screen">
        <p class="eyebrow">Errore</p>
        <h1 tabindex="-1">Quiz non disponibile</h1>
        <p>Il quiz richiesto non esiste oppure non è stato caricato correttamente.</p>
        <a class="button" href="#/">Torna alla home</a>
      </section>`;
    focusMainHeading();
  }

  function renderNotFound() {
    document.title = "Pagina non trovata";
    app.innerHTML = `
      <section class="error-screen">
        <p class="eyebrow">404</p>
        <h1 tabindex="-1">Pagina non trovata</h1>
        <a class="button" href="#/">Torna alla home</a>
      </section>`;
    focusMainHeading();
  }

  function renderPayloadUnavailable() {
    document.title = "Dati non disponibili · Bio Hanki";
    app.innerHTML = `
      <section class="error-screen">
        <p class="eyebrow">Dati non disponibili</p>
        <h1 tabindex="-1">Non riesco a caricare i quiz protetti</h1>
        <p>Controlla la connessione. Se è il primo avvio, apri l'app online e attendi che la modalità offline sia pronta.</p>
        <button class="button" id="retry-payload" type="button">Riprova</button>
      </section>`;
    document.querySelector("#retry-payload").addEventListener("click", loadEncryptedEnvelope);
    focusMainHeading();
  }

  async function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) {
      offlineStatus.textContent = "Offline non supportato";
      offlineStatus.className = "status-pill warning";
      return;
    }
    try {
      await navigator.serviceWorker.register("sw.js", { scope: "./" });
      navigator.serviceWorker.ready.then(() => {
        offlineStatus.textContent = "Offline pronta";
        offlineStatus.className = "status-pill ready";
      });
    } catch {
      offlineStatus.textContent = "Offline non disponibile";
      offlineStatus.className = "status-pill warning";
    }
  }

  function updateNetworkStatus() {
    const online = navigator.onLine;
    networkStatus.textContent = online ? "Online" : "Offline";
    networkStatus.className = online ? "status-pill" : "status-pill offline";
  }

  function setupInstallUx() {
    installButton.addEventListener("click", requestInstall);
    document.querySelector("#close-install-guide").addEventListener("click", closeInstallGuide);
    installGuide.addEventListener("click", (event) => {
      if (event.target === installGuide) closeInstallGuide();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !installGuide.hidden) closeInstallGuide();
    });
  }

  async function requestInstall() {
    if (isStandalone()) return;
    if (deferredInstallPrompt) {
      deferredInstallPrompt.prompt();
      await deferredInstallPrompt.userChoice;
      deferredInstallPrompt = null;
      updateInstallStatus();
      return;
    }
    installGuide.hidden = false;
    document.querySelector("#close-install-guide").focus();
  }

  function closeInstallGuide() {
    installGuide.hidden = true;
    installButton.focus();
  }

  function updateInstallStatus() {
    if (isStandalone()) {
      installButton.textContent = "Installata";
      installButton.disabled = true;
    } else {
      installButton.textContent = deferredInstallPrompt ? "Installa app" : "Come installare";
      installButton.disabled = false;
    }
  }

  function isStandalone() {
    return window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  }

  function resetAllProgress() {
    if (!window.confirm("Vuoi davvero cancellare tutti i progressi e i punteggi salvati su questo dispositivo?")) return;
    progress = {};
    try { localStorage.removeItem(STORAGE_KEY); } catch { /* Storage può essere disabilitato. */ }
    renderHome();
    announce("Tutti i progressi sono stati cancellati.");
  }

  function blankAttempt(length) {
    return { currentIndex: 0, answers: Array(length).fill(null) };
  }

  function normalizeAttempt(attempt, length) {
    if (!attempt || !Array.isArray(attempt.answers)) return blankAttempt(length);
    const answers = Array.from({ length }, (_, index) => Number.isInteger(attempt.answers[index]) && attempt.answers[index] >= 0 && attempt.answers[index] <= 3 ? attempt.answers[index] : null);
    let currentIndex = Number.isInteger(attempt.currentIndex) ? attempt.currentIndex : 0;
    currentIndex = Math.max(0, Math.min(length, currentIndex));
    if (currentIndex < length) {
      const firstUnanswered = answers.findIndex((answer) => !Number.isInteger(answer));
      if (firstUnanswered >= 0 && firstUnanswered < currentIndex) currentIndex = firstUnanswered;
    }
    return { currentIndex, answers };
  }

  function scoreAttempt(quiz, answers) {
    return quiz.questions.reduce((total, question, index) => total + (answers[index] === question.correctIndex ? 1 : 0), 0);
  }

  function getQuizProgress(id) {
    const saved = progress[id];
    return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {};
  }

  function readProgress() {
    try {
      const parsed = JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}");
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  function saveProgress() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(progress)); } catch { /* L'app resta usabile senza persistenza. */ }
  }

  function focusMainHeading() {
    requestAnimationFrame(() => app.querySelector("h1[tabindex='-1']")?.focus({ preventScroll: true }));
  }

  function announce(message) {
    announcer.textContent = "";
    requestAnimationFrame(() => { announcer.textContent = message; });
  }

  function safeDecode(value) {
    try { return decodeURIComponent(value); } catch { return ""; }
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>'"]/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;"
    })[character]);
  }
})();
