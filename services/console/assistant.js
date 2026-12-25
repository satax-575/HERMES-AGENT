/* CareerOS Assistant SSE client (strictly same-origin, textContent only). */
(function () {
  var form = document.getElementById("chat-form");
  if (!form) { return; }
  var input = document.getElementById("chat-input");
  var sendBtn = document.getElementById("chat-send");
  var cancelBtn = document.getElementById("chat-cancel");
  var statusEl = document.getElementById("chat-status");
  var tpsEl = document.getElementById("chat-tps");
  var chipsEl = document.getElementById("chat-chips");
  var streamBox = document.getElementById("chat-live");
  var busyBox = document.getElementById("chat-busy");
  var heroEl = document.getElementById("chat-hero");
  var threadEl = document.getElementById("chat-thread");
  var liveWrap = document.getElementById("chat-live-wrap");
  var convId = form.getAttribute("data-conv-id") || "";
  var csrf = form.getAttribute("data-csrf") || "";
  var controller = null;
  var keepCancelEnabled = false;
  var timerId = null;
  var startedAt = 0;

  function setStatus(txt) {
    if (statusEl) { statusEl.textContent = txt; }
  }

  function clearEl(el) {
    while (el && el.firstChild) { el.removeChild(el.firstChild); }
  }

  function stopTimer() {
    if (timerId !== null) {
      window.clearInterval(timerId);
      timerId = null;
    }
  }

  function startTimer(baseLabel) {
    stopTimer();
    startedAt = Date.now();
    setStatus(baseLabel + " 0s");
    timerId = window.setInterval(function () {
      var secs = Math.floor((Date.now() - startedAt) / 1000);
      setStatus(baseLabel + " " + secs + "s");
    }, 1000);
  }

  function addChip(_label) {
    // Source pill chips intentionally hidden to keep replies clean.
  }

  function appendFormattedInline(parent, text) {
    // Pure DOM parser for **bold**, `code`, [label](https://...), and bare https:// URLs (textContent/createElement only).
    var re = /(\*\*([^*\n]{1,200})\*\*|`([^`\n]{1,120})`|\[([^\]]{1,120})\]\((https:\/\/[^\s<>")]+)\)|(https:\/\/[^\s<>"),]+))/g;
    var last = 0;
    var m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, m.index)));
      }
      if (m[2] !== undefined) {
        var strong = document.createElement("strong");
        appendFormattedInline(strong, m[2]);
        parent.appendChild(strong);
      } else if (m[3] !== undefined) {
        var code = document.createElement("code");
        code.textContent = m[3];
        parent.appendChild(code);
      } else if (m[4] !== undefined && m[5] !== undefined) {
        var a1 = document.createElement("a");
        a1.setAttribute("href", m[5]);
        a1.setAttribute("target", "_blank");
        a1.setAttribute("rel", "noopener noreferrer");
        a1.textContent = m[4];
        parent.appendChild(a1);
      } else if (m[6] !== undefined) {
        var a2 = document.createElement("a");
        a2.setAttribute("href", m[6]);
        a2.setAttribute("target", "_blank");
        a2.setAttribute("rel", "noopener noreferrer");
        a2.textContent = m[6];
        parent.appendChild(a2);
      }
      last = re.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function renderSafeMd(el, text) {
    if (!el) { return; }
    clearEl(el);
    var lines = String(text || "").split("\n");
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i].replace(/^(\s*)[*-]\s+/, "$1\u2022 ");
      appendFormattedInline(el, ln);
      if (i < lines.length - 1) {
        el.appendChild(document.createElement("br"));
      }
    }
  }

  function appendBubble(role, text) {
    if (!threadEl) { return; }
    var wrap = document.createElement("div");
    wrap.className = "msg " + (role === "user" ? "msg-user" : "msg-assistant");
    var who = document.createElement("div");
    who.className = "msg-role";
    who.textContent = role === "user" ? "You" : "CareerOS";
    var body = document.createElement("div");
    body.className = "msg-body";
    if (role === "user") {
      body.textContent = text;
    } else {
      renderSafeMd(body, text);
    }
    wrap.appendChild(who);
    wrap.appendChild(body);
    if (liveWrap && liveWrap.parentNode === threadEl) {
      threadEl.insertBefore(wrap, liveWrap);
    } else {
      threadEl.appendChild(wrap);
    }
  }

  function showLiveArea() {
    if (heroEl) { heroEl.className = "hidden"; }
    if (threadEl) { threadEl.className = "chat-scroll has-msgs"; }
    if (liveWrap) {
      if (threadEl) { threadEl.appendChild(liveWrap); }
      liveWrap.className = "msg msg-assistant";
    }
  }

  function scrollBottom() {
    if (threadEl) { threadEl.scrollTop = threadEl.scrollHeight; }
  }

  if (cancelBtn) {
    cancelBtn.addEventListener("click", function () {
      stopTimer();
      keepCancelEnabled = false;
      if (controller) { controller.abort(); }
      fetch("/api/assistant/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: "{}"
      }).catch(function () {});
      setStatus("Cancelled.");
      if (busyBox) { busyBox.className = "hidden"; }
      cancelBtn.disabled = true;
    });
  }

  var starterBtns = document.querySelectorAll("[data-prompt]");
  for (var b = 0; b < starterBtns.length; b++) {
    starterBtns[b].addEventListener("click", function () {
      var promptTxt = this.getAttribute("data-prompt") || "";
      if (!promptTxt || !input) { return; }
      input.value = promptTxt;
      if (typeof form.requestSubmit === "function") {
        form.requestSubmit();
      } else {
        form.dispatchEvent(new Event("submit", { cancelable: true }));
      }
    });
  }

  if (input) {
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        if (!sendBtn.disabled) {
          if (typeof form.requestSubmit === "function") {
            form.requestSubmit();
          } else {
            form.dispatchEvent(new Event("submit", { cancelable: true }));
          }
        }
      }
    });
  }

  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var text = (input.value || "").trim();
    if (!text) { return; }
    var scopes = [];
    var cbs = form.querySelectorAll("input[name='ctx']:checked");
    for (var i = 0; i < cbs.length; i++) { scopes.push(cbs[i].value); }
    var ctxMode = scopes.length ? scopes.join(",") : "none";
    var modelSel = document.getElementById("chat-model");
    var model = modelSel ? modelSel.value : "qwen3.5:4b";

    keepCancelEnabled = false;
    clearEl(chipsEl);
    appendBubble("user", text);
    showLiveArea();
    if (streamBox) { streamBox.textContent = "Thinking..."; }
    if (busyBox) { busyBox.className = "hidden"; }
    if (tpsEl) { tpsEl.textContent = ""; }
    startTimer("Warming model...");
    sendBtn.disabled = true;
    cancelBtn.disabled = false;
    controller = new AbortController();
    scrollBottom();

    var gotFirstToken = false;
    var accText = "";

    fetch("/api/assistant/stream", {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({
        conv_id: convId,
        message: text,
        context_mode: ctxMode,
        model: model
      })
    }).then(function (resp) {
      if (resp.status === 409) {
        stopTimer();
        keepCancelEnabled = true;
        if (busyBox) { busyBox.className = "banner-warn"; }
        if (streamBox) { streamBox.textContent = ""; }
        setStatus("Model is busy with another request. Click Cancel to free it.");
        return null;
      }
      if (!resp.ok || !resp.body) {
        stopTimer();
        if (streamBox) { streamBox.textContent = ""; }
        setStatus("Unable to reach model (HTTP " + resp.status + ").");
        return null;
      }
      input.value = "";
      var reader = resp.body.getReader();
      var decoder = new TextDecoder("utf-8");
      var buf = "";

      function pump() {
        return reader.read().then(function (result) {
          if (result.done) {
            stopTimer();
            if (accText) {
              appendBubble("assistant", accText);
              if (liveWrap) { liveWrap.className = "hidden"; }
              if (streamBox) { streamBox.textContent = ""; }
              scrollBottom();
            }
            setStatus("Ready");
            return;
          }
          buf += decoder.decode(result.value, { stream: true });
          var parts = buf.split("\n\n");
          buf = parts.pop() || "";
          for (var j = 0; j < parts.length; j++) {
            var block = parts[j];
            var evType = "message";
            var dataLine = "";
            var lines = block.split("\n");
            for (var k = 0; k < lines.length; k++) {
              if (lines[k].indexOf("event:") === 0) { evType = lines[k].slice(6).trim(); }
              if (lines[k].indexOf("data:") === 0) { dataLine = lines[k].slice(5).trim(); }
            }
            if (!dataLine) { continue; }
            try {
              var payload = JSON.parse(dataLine);
              if (evType === "conv" && payload.conv_id) {
                convId = payload.conv_id;
                form.setAttribute("data-conv-id", convId);
              } else if (evType === "meta" && payload.sources) {
                for (var s = 0; s < payload.sources.length; s++) {
                  addChip(payload.sources[s].label || payload.sources[s].kind);
                }
              } else if (evType === "status") {
                startTimer("Loading model...");
              } else if (evType === "token" && streamBox) {
                if (!gotFirstToken) {
                  gotFirstToken = true;
                  stopTimer();
                  streamBox.textContent = "";
                  setStatus("Responding...");
                }
                accText += payload.text || "";
                renderSafeMd(streamBox, accText);
                if (tpsEl && payload.tokens_per_sec) {
                  tpsEl.textContent = payload.tokens_per_sec + " tok/s";
                }
                scrollBottom();
              } else if (evType === "done") {
                stopTimer();
                if (tpsEl && payload.tokens_per_sec) {
                  tpsEl.textContent = payload.tokens_per_sec + " tok/s";
                }
                setStatus(payload.cancelled ? "Cancelled." : "Ready");
              } else if (evType === "error") {
                stopTimer();
                setStatus("Error: " + (payload.error || "unknown"));
                if (!accText && streamBox) { streamBox.textContent = ""; }
              }
            } catch (e) {}
          }
          return pump();
        });
      }
      return pump();
    }).catch(function (err) {
      stopTimer();
      if (err && err.name === "AbortError") {
        setStatus("Cancelled.");
      } else {
        setStatus("Connection interrupted.");
      }
    }).finally(function () {
      sendBtn.disabled = false;
      if (!keepCancelEnabled) {
        cancelBtn.disabled = true;
      }
      controller = null;
    });
  });
})();
