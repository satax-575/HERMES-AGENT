"""CareerOS Human Approval Console (Part 1.8 / 1.9).

Runs on careeros_console_internal ONLY behind the loopback-bound edge proxy.
- Argon2id passphrase login with rate limiting (5 failures / 60s -> 429)
- Signed HttpOnly; SameSite=Strict session cookie (no Secure flag in v1 loopback HTTP)
- Synchronizer CSRF token bound to session on every POST
- Strict Content-Security-Policy (no inline scripts/styles, zero external assets)
- Strict html.escape(..., quote=True) on all untrusted data
- Proxies human decisions to broker-console:8002 with console_broker_token
"""

from __future__ import annotations

import base64
import calendar as _pycal
import hashlib
import hmac
import html
import http.cookies
import http.server
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

CONSOLE_PORT = int(os.environ.get("CAREEROS_CONSOLE_UI_PORT", "8080"))
BROKER_CONSOLE_URL = os.environ.get("CAREEROS_BROKER_CONSOLE_URL", "http://broker-console:8002")
CHAT_SERVICE_URL = os.environ.get("CAREEROS_CHAT_SERVICE_URL", "http://chat:8092")
SESSION_COOKIE_NAME = "careeros_session"
SESSION_TTL_SEC = 3600
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW_SEC = 60
MAX_FORM_BYTES = 131072
MAX_UPLOAD_BYTES = 65536
MAX_IG_MEDIA_BYTES = 15 * 1024 * 1024  # 15 MiB local photo/video upload cap (read_only FS, 256m container RAM)
MAX_IG_FORM_BYTES = MAX_IG_MEDIA_BYTES + 262144
ALLOWED_UPLOAD_EXTS = frozenset({".md", ".txt"})
ALLOWED_UPLOAD_CTYPES = frozenset({"text/plain", "text/markdown", "text/x-markdown", "application/octet-stream"})
ALLOWED_IG_MEDIA_EXTS = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
}
ALLOWED_IG_MEDIA_MIMES = frozenset(ALLOWED_IG_MEDIA_EXTS.values())

CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)
# Strictly scoped ONLY to /assistant and /home for same-origin SSE streaming & cancel button (zero inline scripts, zero CDNs).
CSP_ASSISTANT_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)

STYLE_CSS = """:root{
  color-scheme:dark;
  /* Core CareerOS Palette */
  --prussian:#193250;
  --prussian-deep:#0f2036;
  --prussian-mid:#1e3a5c;
  --neutral-blue:#4f5a78;
  --peach-whip:#f2cab6;
  --mild-red:#d67b84;
  --peach:#fcafa8;

  /* Atmospheric Glass Surfaces */
  --bg:var(--prussian-deep);
  --sidebar-bg:rgba(15,32,54,.82);
  --history-bg:rgba(36,52,82,.54);
  --surface:rgba(30,49,76,.66);
  --surface-strong:rgba(24,42,68,.84);
  --surface-soft:rgba(79,90,120,.38);
  --surface-hover:rgba(79,90,120,.56);
  --topbar-bg:rgba(16,32,54,.52);
  --table-head-bg:rgba(18,36,60,.62);
  --composer-bg:rgba(20,39,65,.70);

  /* Borders */
  --border:rgba(242,202,182,.18);
  --border-subtle:rgba(242,202,182,.11);
  --border-strong:rgba(242,202,182,.32);
  --border-peach:rgba(252,175,168,.58);

  /* Typography Colors */
  --text:#f8f5f2;
  --text-soft:#e3dce2;
  --text-accent:#f2cab6;
  --muted:#b3bdd0;

  /* Interactive & Semantic Tokens */
  --accent:#fcafa8;
  --accent-hover:#f2cab6;
  --accent-fg:#17273e;
  --send-bg:#fcafa8;
  --send-fg:#17273e;
  --ok:#6ed4b8;
  --ok-solid:#1e7863;
  --ok-hover:#176150;
  --ok-bg:rgba(30,120,99,.28);
  --ok-border:rgba(110,212,184,.42);
  --warn-text:#f7d5c2;
  --warn-bg:rgba(242,202,182,.18);
  --warn-border:rgba(242,202,182,.42);
  --danger:#f3b0b6;
  --danger-solid:#8f414d;
  --danger-hover:#74323c;
  --danger-bg:rgba(214,123,132,.24);
  --danger-border:rgba(214,123,132,.52);
  --focus-ring:#fcafa8;

  /* Radii, Shadows & Type Scale */
  --radius-sm:10px;
  --radius:14px;
  --radius-lg:20px;
  --shadow-sm:0 8px 24px -12px rgba(5,12,24,.58),0 1px 0 rgba(255,255,255,.04) inset;
  --shadow-md:0 22px 54px -18px rgba(4,10,22,.72),0 1px 0 rgba(242,202,182,.08) inset;
  --shadow-peach:0 0 0 1px rgba(252,175,168,.42),0 10px 30px -10px rgba(252,175,168,.30);
  --font-sans:"Inter","Segoe UI Variable","Segoe UI",system-ui,-apple-system,BlinkMacSystemFont,Roboto,"Helvetica Neue",Arial,sans-serif;
  --font-mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono",monospace;
  --blur:14px;
}

*,*::before,*::after{box-sizing:border-box}
html,body{height:100%}
html{font-size:15.5px;-webkit-text-size-adjust:100%}
body{
  margin:0;
  font-family:var(--font-sans);
  background-color:var(--prussian-deep);
  color:var(--text);
  line-height:1.55;
  letter-spacing:-.005em;
  overflow-x:hidden;
}
a{color:var(--peach-whip);text-decoration:none;transition:color .16s ease,opacity .16s ease}
a:hover{color:var(--peach);text-decoration:underline;text-underline-offset:3px}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible,.nav-toggle-btn:focus-visible{
  outline:2px solid var(--focus-ring);
  outline-offset:2px;
}
code{
  font-family:var(--font-mono);
  font-size:.82em;
  background:rgba(15,32,54,.68);
  border:1px solid var(--border);
  border-radius:6px;
  padding:.1rem .38rem;
  color:var(--peach-whip);
  word-break:break-word;
}
pre{
  font-family:var(--font-mono);
  font-size:.82rem;
  line-height:1.6;
  background:rgba(13,27,46,.72);
  border:1px solid var(--border);
  border-left:3px solid var(--peach);
  border-radius:var(--radius-sm);
  padding:.85rem 1.05rem;
  margin:.55rem 0;
  overflow-x:auto;
  white-space:pre-wrap;
  word-break:break-word;
  color:var(--text);
}
hr{border:0;border-top:1px solid var(--border-subtle);margin:1rem 0}
ul{margin:.45rem 0 0;padding-left:1.2rem}
li{margin:.25rem 0}
h1,h2,h3{margin:0;color:var(--text);letter-spacing:-.02em}
h1{font-size:1.75rem;font-weight:700;line-height:1.2}
h2{font-size:1.12rem;font-weight:650;margin-bottom:.42rem}
h3{font-size:.94rem;font-weight:620;color:var(--text);margin-bottom:.42rem}
p{margin:.36rem 0}

/* Subtle Custom Scrollbars */
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:rgba(242,202,182,.22);border-radius:999px}
::-webkit-scrollbar-thumb:hover{background:rgba(252,175,168,.42)}

/* Atmospheric Mountain Background Shell */
.app{
  display:flex;
  min-height:100vh;
  width:100%;
  position:relative;
  background-color:var(--prussian-deep);
  background-image:
    linear-gradient(180deg,rgba(16,32,54,.62) 0%,rgba(25,50,80,.46) 44%,rgba(14,29,48,.78) 100%),
    url("/static/bg-mountain.jpg");
  background-size:cover;
  background-position:center;
  background-attachment:fixed;
}
.app.page-chat{
  background-image:
    linear-gradient(180deg,rgba(16,32,54,.44) 0%,rgba(25,50,80,.20) 38%,rgba(15,31,52,.58) 100%),
    url("/static/bg-mountain.jpg");
}
.app.page-balanced{
  background-image:
    linear-gradient(180deg,rgba(16,32,54,.58) 0%,rgba(25,50,80,.42) 48%,rgba(14,29,48,.76) 100%),
    url("/static/bg-mountain.jpg");
}
.app.page-dense{
  background-image:
    linear-gradient(180deg,rgba(13,27,46,.76) 0%,rgba(25,50,80,.66) 50%,rgba(12,24,42,.86) 100%),
    url("/static/bg-mountain.jpg");
}

/* Mobile Drawer Toggle (Pure CSS, Zero JS) */
.nav-toggle{position:fixed;opacity:0;pointer-events:none;width:1px;height:1px}
.nav-toggle-btn{
  display:none;
  align-items:center;
  justify-content:center;
  width:34px;
  height:34px;
  border-radius:10px;
  border:1px solid var(--border-strong);
  background:var(--surface);
  color:var(--peach-whip);
  font-size:1.1rem;
  cursor:pointer;
  flex-shrink:0;
}
.nav-toggle-btn:hover{border-color:var(--peach);color:var(--peach)}
.nav-backdrop{display:none}

/* Fixed Prussian Blue Glass Sidebar */
.sidebar{
  width:248px;
  flex-shrink:0;
  background:var(--sidebar-bg);
  backdrop-filter:blur(18px);
  -webkit-backdrop-filter:blur(18px);
  border-right:1px solid var(--border-subtle);
  display:flex;
  flex-direction:column;
  position:sticky;
  top:0;
  height:100vh;
  overflow-y:auto;
  padding:1.05rem .82rem .9rem;
  z-index:50;
}
.sb-brand-row{
  display:flex;
  align-items:center;
  justify-content:space-between;
  padding:.1rem .4rem .9rem;
  margin-bottom:.6rem;
}
.sb-brand{
  display:inline-flex;
  align-items:center;
  gap:.65rem;
  font-size:1.08rem;
  font-weight:700;
  color:#fff;
  text-decoration:none;
  letter-spacing:-.015em;
}
.sb-brand:hover{text-decoration:none;color:var(--peach-whip)}
.sb-brand-mark{
  width:32px;
  height:32px;
  border-radius:10px;
  display:inline-flex;
  align-items:center;
  justify-content:center;
  background:linear-gradient(145deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  font-size:.9rem;
  font-weight:800;
  box-shadow:0 6px 18px -6px rgba(252,175,168,.55);
}
.sb-group{margin-top:.85rem;padding-top:.55rem;border-top:1px solid var(--border-subtle)}
.sb-label{
  font-size:.66rem;
  font-weight:700;
  letter-spacing:.1em;
  text-transform:uppercase;
  color:var(--muted);
  padding:.18rem .65rem .38rem;
}
.sb-link{
  display:flex;
  align-items:center;
  gap:.68rem;
  padding:.52rem .72rem;
  border-radius:12px;
  color:var(--text-soft);
  font-size:.89rem;
  font-weight:500;
  margin-bottom:.16rem;
  text-decoration:none;
  border:1px solid transparent;
  transition:background .16s ease,color .16s ease,border-color .16s ease,box-shadow .16s ease;
}
.sb-link:hover{
  background:rgba(79,90,120,.36);
  color:#fff;
  text-decoration:none;
}
.sb-link.active{
  background:linear-gradient(90deg,rgba(252,175,168,.38) 0%,rgba(214,123,132,.20) 58%,rgba(79,90,120,.30) 100%);
  color:#fff;
  font-weight:600;
  border-color:var(--border-peach);
  box-shadow:0 8px 22px -12px rgba(252,175,168,.48);
}
.sb-ico{width:18px;text-align:center;color:var(--peach-whip);font-size:.96rem;flex-shrink:0;opacity:.92}
.sb-link.active .sb-ico{color:var(--peach);opacity:1}
.sb-bottom{
  margin-top:auto;
  padding-top:.72rem;
  border-top:1px solid var(--border-subtle);
  display:flex;
  flex-direction:column;
  gap:.12rem;
}
.sb-logout{
  width:100%;
  justify-content:flex-start;
  gap:.68rem;
  padding:.52rem .72rem;
  border:1px solid transparent;
  background:transparent;
  color:var(--text-soft);
  font-size:.89rem;
  font-weight:500;
  border-radius:12px;
  margin:0;
}
.sb-logout:hover{
  background:var(--danger-bg);
  border-color:var(--danger-border);
  color:#fff;
}

/* Middle Chat History Sidebar */
.chat-history{
  width:252px;
  flex-shrink:0;
  background:var(--history-bg);
  backdrop-filter:blur(16px);
  -webkit-backdrop-filter:blur(16px);
  border-right:1px solid var(--border-subtle);
  display:flex;
  flex-direction:column;
  position:sticky;
  top:0;
  height:100vh;
  overflow-y:auto;
  padding:1.05rem .82rem 1.2rem;
  z-index:25;
}
.sb-head{
  display:flex;
  align-items:center;
  justify-content:space-between;
  padding:.05rem .25rem .75rem;
  margin-bottom:.6rem;
}
.sb-title{font-size:.74rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--text-soft)}
.sb-plus{
  width:30px;
  height:30px;
  padding:0;
  margin:0;
  border-radius:10px;
  border:1px solid var(--border-peach);
  background:rgba(252,175,168,.12);
  color:var(--peach);
  font-size:1.1rem;
  line-height:1;
}
.sb-plus:hover{background:rgba(252,175,168,.26);color:#fff;border-color:var(--peach)}
.chat-conv-row{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:.35rem;
  padding:.62rem .72rem;
  border-radius:12px;
  margin-bottom:.42rem;
  border:1px solid transparent;
  transition:background .16s ease,border-color .16s ease,box-shadow .16s ease;
}
.chat-conv-row:hover{background:rgba(79,90,120,.38);border-color:var(--border)}
.chat-conv-row.active{
  background:rgba(79,90,120,.50);
  border-color:var(--border-peach);
  box-shadow:0 8px 20px -14px rgba(252,175,168,.55);
}
.chat-conv-link{display:flex;flex-direction:column;min-width:0;flex:1;text-decoration:none;color:#fff}
.chat-conv-link:hover{text-decoration:none;color:var(--peach-whip)}
.chat-conv-title{font-size:.87rem;font-weight:580;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#fff}
.chat-conv-meta{font-size:.73rem;color:var(--muted);margin-top:.14rem}
.chat-conv-row button{
  padding:.12rem .4rem;
  font-size:.9rem;
  margin:0;
  color:var(--muted);
  border:0;
  background:transparent;
  border-radius:8px;
}
.chat-conv-row button:hover{color:#fff;background:var(--danger-bg)}

/* Main Workspace & Translucent Topbar */
.workspace{flex:1;min-width:0;display:flex;flex-direction:column}
.ws-bar{
  height:52px;
  padding:0 1.65rem;
  border-bottom:1px solid var(--border-subtle);
  background:var(--topbar-bg);
  backdrop-filter:blur(12px);
  -webkit-backdrop-filter:blur(12px);
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:1rem;
  position:sticky;
  top:0;
  z-index:20;
}
.ws-bar-title{font-size:.96rem;font-weight:620;color:#fff;display:flex;align-items:center;gap:.65rem}
.shell{flex:1;width:100%;max-width:1240px;margin:0 auto;padding:1.45rem 1.8rem 3.2rem}
.shell-chat{
  flex:1;
  display:flex;
  flex-direction:column;
  min-height:calc(100vh - 52px);
  width:100%;
  max-width:980px;
  margin:0 auto;
  padding:1rem 2rem 1.5rem;
}

/* Chat Landing Hero & Messages */
.chat-scroll{
  flex:1;
  display:flex;
  flex-direction:column;
  justify-content:center;
  gap:.95rem;
  padding:.8rem 0 1.15rem;
  overflow-y:auto;
}
.chat-scroll.has-msgs{justify-content:flex-start}
.chat-hero{text-align:center;max-width:540px;margin:0 auto;padding:1.4rem 1rem}
.hero-emblem{
  width:66px;
  height:66px;
  border-radius:18px;
  margin:0 auto 1.25rem;
  display:flex;
  align-items:center;
  justify-content:center;
  font-size:1.72rem;
  font-weight:800;
  background:linear-gradient(145deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  box-shadow:0 16px 38px -10px rgba(252,175,168,.55),0 0 0 1px rgba(255,255,255,.35) inset;
}
.chat-hero h1{
  font-size:2rem;
  font-weight:700;
  color:#fff;
  margin-bottom:.42rem;
  text-shadow:0 2px 18px rgba(10,22,40,.45);
}
.chat-hero p{
  font-size:.96rem;
  color:rgba(248,245,242,.88);
  margin-bottom:1.55rem;
  text-shadow:0 1px 10px rgba(10,22,40,.42);
}
.starter-list{display:flex;flex-direction:column;gap:.65rem;width:100%;max-width:390px;margin:0 auto}
.starter-btn{
  width:100%;
  justify-content:flex-start;
  text-align:left;
  gap:.6rem;
  padding:.84rem 1.12rem;
  border-radius:14px;
  border:1px solid var(--border-strong);
  background:rgba(22,40,66,.60);
  backdrop-filter:blur(14px);
  -webkit-backdrop-filter:blur(14px);
  color:#f8f5f2;
  font-size:.9rem;
  font-weight:520;
  margin:0;
  box-shadow:var(--shadow-sm);
  transition:transform .16s ease,border-color .16s ease,background .16s ease,box-shadow .16s ease;
}
.starter-btn:hover{
  transform:translateY(-2px);
  border-color:var(--peach);
  background:rgba(48,65,98,.74);
  color:#fff;
  box-shadow:var(--shadow-peach);
}

.msg{
  border-radius:16px;
  padding:.95rem 1.18rem;
  max-width:85%;
  backdrop-filter:blur(14px);
  -webkit-backdrop-filter:blur(14px);
  box-shadow:var(--shadow-sm);
}
.msg-user{
  align-self:flex-end;
  background:rgba(79,90,120,.64);
  border:1px solid var(--border-peach);
  color:#fff;
}
.msg-assistant{
  align-self:flex-start;
  background:rgba(18,35,58,.78);
  border:1px solid var(--border);
  border-left:3px solid var(--peach);
  color:var(--text);
  width:100%;
  max-width:92%;
}
.msg-role{
  font-size:.69rem;
  font-weight:700;
  letter-spacing:.09em;
  text-transform:uppercase;
  color:var(--peach-whip);
  margin-bottom:.34rem;
}
.msg-body{white-space:pre-wrap;word-break:break-word;font-size:.94rem;line-height:1.68;color:var(--text)}
.msg-body strong{color:#fff;font-weight:680}
.msg-body a{color:var(--peach-whip);text-decoration:underline;text-underline-offset:3px}
.msg-body a:hover{color:var(--peach)}
#chat-chips{display:flex;flex-wrap:wrap;gap:.35rem;margin-bottom:.45rem}
#chat-live-wrap{
  background:rgba(18,35,58,.78);
  border:1px solid var(--border);
  border-left:3px solid var(--peach);
  border-radius:16px;
  padding:.95rem 1.18rem;
  backdrop-filter:blur(14px);
  -webkit-backdrop-filter:blur(14px);
  max-width:92%;
}
#chat-live{
  background:transparent;
  border:0;
  padding:0;
  margin:0;
  font-family:var(--font-sans);
  font-size:.94rem;
  line-height:1.65;
  color:var(--text);
  white-space:pre-wrap;
  word-break:break-word;
}
#chat-busy{
  background:var(--danger-bg);
  border:1px solid var(--danger-border);
  border-radius:12px;
  padding:.65rem .95rem;
  margin-bottom:.65rem;
  color:#fff;
  font-size:.86rem;
}

/* Message Composer */
.composer{
  background:var(--composer-bg);
  backdrop-filter:blur(16px);
  -webkit-backdrop-filter:blur(16px);
  border:1px solid rgba(242,202,182,.42);
  border-radius:20px;
  padding:.95rem 1.12rem .72rem;
  box-shadow:var(--shadow-md);
  margin-top:auto;
  transition:border-color .16s ease,box-shadow .16s ease;
}
.composer:focus-within{
  border-color:var(--peach);
  box-shadow:var(--shadow-peach),var(--shadow-md);
}
.composer textarea{
  width:100%;
  border:0;
  background:transparent;
  padding:.2rem .15rem;
  margin:0;
  font-size:.96rem;
  color:#fff;
  resize:none;
  min-height:2.9rem;
}
.composer textarea::placeholder{color:rgba(242,202,182,.72)}
.composer textarea:focus-visible{outline:none}
.composer-bar{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:.7rem;
  flex-wrap:wrap;
  margin-top:.5rem;
  padding-top:.6rem;
  border-top:1px solid var(--border-subtle);
}
.ctx-row{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;font-size:.83rem;color:var(--text-soft)}
.ctx-row label{display:inline-flex;align-items:center;gap:.24rem;cursor:pointer;color:var(--text-soft)}
.ctx-row select{
  padding:.3rem .72rem;
  font-size:.81rem;
  margin:0;
  border-radius:999px;
  background:rgba(15,32,54,.72);
  border:1px solid var(--border-strong);
  color:#fff;
}
.send-row{display:flex;align-items:center;gap:.55rem}
.send-circle{
  width:38px;
  height:38px;
  padding:0;
  margin:0;
  border-radius:999px;
  background:linear-gradient(145deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  border:0;
  font-size:1.1rem;
  font-weight:800;
  box-shadow:0 8px 20px -8px rgba(252,175,168,.62);
}
.send-circle:hover{transform:translateY(-1px);background:var(--peach-whip);color:var(--prussian-deep)}
.status-line{
  display:flex;
  align-items:center;
  justify-content:space-between;
  font-size:.77rem;
  color:var(--muted);
  padding:.42rem .22rem 0;
}

/* Login Screen */
.login-wrap{
  min-height:100vh;
  display:flex;
  align-items:center;
  justify-content:center;
  padding:2rem 1rem;
  background-color:var(--prussian-deep);
  background-image:
    linear-gradient(180deg,rgba(16,32,54,.46) 0%,rgba(25,50,80,.32) 48%,rgba(12,24,42,.74) 100%),
    url("/static/bg-mountain.jpg");
  background-size:cover;
  background-position:center;
  background-attachment:fixed;
}
.login-card{
  width:100%;
  max-width:410px;
  background:rgba(20,38,62,.76);
  backdrop-filter:blur(18px);
  -webkit-backdrop-filter:blur(18px);
  border:1px solid var(--border-strong);
  border-top:3px solid var(--peach);
  border-radius:20px;
  padding:2.3rem 2.1rem;
  box-shadow:var(--shadow-md);
}
.login-brand{display:flex;align-items:center;gap:.65rem;margin-bottom:1.45rem;font-size:1.14rem;font-weight:700;color:#fff}
.brand-mark{
  width:32px;
  height:32px;
  border-radius:10px;
  display:inline-flex;
  align-items:center;
  justify-content:center;
  background:linear-gradient(145deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  font-size:.88rem;
  font-weight:800;
}
.login-card h1{font-size:1.52rem;font-weight:700;margin-bottom:.32rem;color:#fff}
.login-card input[type=password]{width:100%;margin:.42rem 0 1.15rem;padding:.72rem .92rem}
.login-card button{width:100%;padding:.72rem 1rem;margin:0}

/* Frosted Glass Cards, Banners & Grid */
.banner-alert{
  background:rgba(143,65,77,.30);
  backdrop-filter:blur(var(--blur));
  -webkit-backdrop-filter:blur(var(--blur));
  border:1px solid var(--danger-border);
  border-left:4px solid var(--mild-red);
  border-radius:var(--radius);
  padding:.88rem 1.15rem;
  margin-bottom:1rem;
  color:#fde8ea;
  font-size:.88rem;
}
.banner-ok{
  background:var(--ok-bg);
  backdrop-filter:blur(var(--blur));
  -webkit-backdrop-filter:blur(var(--blur));
  border:1px solid var(--ok-border);
  border-left:4px solid var(--ok);
  border-radius:var(--radius-sm);
  padding:.78rem 1rem;
  margin-bottom:.95rem;
  color:#e9fbf5;
  font-size:.88rem;
}
.banner-warn{
  background:rgba(242,202,182,.14);
  backdrop-filter:blur(var(--blur));
  -webkit-backdrop-filter:blur(var(--blur));
  border:1px solid var(--warn-border);
  border-left:4px solid var(--peach);
  border-radius:var(--radius-sm);
  padding:.78rem 1rem;
  margin-bottom:.88rem;
  color:var(--warn-text);
  font-size:.86rem;
}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1rem;margin-bottom:1.1rem}
.grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem;margin-bottom:1.1rem;align-items:start}
.row{display:flex;align-items:center;gap:.65rem;flex-wrap:wrap}
.row-between{display:flex;align-items:flex-start;justify-content:space-between;gap:.95rem;flex-wrap:wrap}

.card{
  background:var(--surface);
  backdrop-filter:blur(var(--blur));
  -webkit-backdrop-filter:blur(var(--blur));
  border:1px solid var(--border);
  border-radius:var(--radius);
  padding:1.2rem 1.4rem;
  margin-bottom:1.05rem;
  box-shadow:var(--shadow-sm);
  transition:border-color .16s ease,box-shadow .16s ease;
}
.card:hover{border-color:rgba(242,202,182,.26)}
.card.error{background:var(--danger-bg);border-color:var(--danger-border);color:#fde8ea}
.card-link{display:inline-flex;align-items:center;gap:.3rem;font-size:.84rem;font-weight:600;color:var(--peach-whip)}
.card-link:hover{color:var(--peach)}

.meta{font-size:.83rem;color:var(--muted);margin:.24rem 0}
.error{color:var(--danger);font-weight:600}
.ok{color:var(--ok);font-weight:600}
.warn{color:var(--warn-text);font-weight:600}
.inline{display:inline}
.hidden{display:none}
.mt-sm{margin-top:.55rem}
.mt-md{margin-top:.95rem}
.input-full{width:100%}
.input-wide{width:min(520px,100%)}
.section-title{margin:1.35rem 0 .62rem;font-size:1.06rem;font-weight:650;color:#fff}

/* Pill Sub-Navigation (Tasks / Jobs / Growth / Profile) */
.subnav{
  display:inline-flex;
  flex-wrap:wrap;
  gap:.24rem;
  background:rgba(22,40,66,.66);
  backdrop-filter:blur(12px);
  -webkit-backdrop-filter:blur(12px);
  border:1px solid var(--border);
  border-radius:999px;
  padding:.28rem;
  margin-bottom:1.15rem;
  box-shadow:var(--shadow-sm);
}
.subnav a{
  font-size:.84rem;
  font-weight:520;
  color:var(--text-soft);
  padding:.38rem .95rem;
  border-radius:999px;
  text-decoration:none;
  transition:background .15s ease,color .15s ease;
}
.subnav a:hover{background:rgba(79,90,120,.45);color:#fff;text-decoration:none}
.subnav a.active{
  background:linear-gradient(135deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  font-weight:650;
  box-shadow:0 4px 14px -6px rgba(252,175,168,.6);
}

/* Glass Tables */
.table-wrap{
  width:100%;
  overflow-x:auto;
  border:1px solid var(--border);
  border-radius:var(--radius);
  background:var(--surface);
  backdrop-filter:blur(var(--blur));
  -webkit-backdrop-filter:blur(var(--blur));
  margin-bottom:1.05rem;
  box-shadow:var(--shadow-sm);
}
.card .table-wrap{margin-bottom:0;background:rgba(15,30,50,.38);box-shadow:none}
table{width:100%;border-collapse:collapse;font-size:.86rem;background:transparent;font-variant-numeric:tabular-nums}
thead th{
  background:var(--table-head-bg);
  color:var(--peach-whip);
  font-size:.69rem;
  font-weight:700;
  letter-spacing:.09em;
  text-transform:uppercase;
  padding:.78rem .98rem;
  border-bottom:1px solid var(--border);
  text-align:left;
  white-space:nowrap;
}
tbody td{
  padding:.84rem .98rem;
  border-bottom:1px solid var(--border-subtle);
  text-align:left;
  vertical-align:top;
  color:var(--text);
}
tbody td[colspan]{color:var(--muted);padding:1.25rem .98rem}
tbody tr:last-child td{border-bottom:0}
tbody tr{transition:background .14s ease}
tbody tr:hover{background:rgba(79,90,120,.30)}

/* Refined Badges (Classifications, Priorities, Statuses) */
.badge{
  display:inline-flex;
  align-items:center;
  padding:.22rem .66rem;
  border-radius:999px;
  font-size:.72rem;
  font-weight:600;
  line-height:1.2;
  background:rgba(79,90,120,.52);
  color:var(--text-soft);
  border:1px solid rgba(242,202,182,.22);
  margin:.04rem .2rem .04rem 0;
  white-space:nowrap;
}
.badge.peach,.badge.medium,.badge.job_alert{background:rgba(242,202,182,.20);color:var(--peach-whip);border-color:rgba(242,202,182,.45)}
.badge.ok,.badge.met,.badge.important{background:var(--ok-bg);color:var(--ok);border-color:var(--ok-border)}
.badge.warn,.badge.unknown,.badge.candidate,.badge.newsletter{background:rgba(79,90,120,.48);color:var(--peach-whip);border-color:rgba(242,202,182,.28)}
.badge.bad,.badge.missing,.badge.high,.badge.security_alert,.badge.spam{background:var(--danger-bg);color:var(--danger);border-color:var(--danger-border)}
.badge.low,.badge.other{background:rgba(79,90,120,.38);color:var(--muted);border-color:rgba(179,189,208,.28)}
.badge.personal{background:rgba(252,175,168,.20);color:var(--peach);border-color:rgba(252,175,168,.46)}

/* Pill Buttons */
button{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  padding:.46rem .98rem;
  margin-right:.28rem;
  border:1px solid var(--border-strong);
  border-radius:999px;
  background:rgba(79,90,120,.42);
  color:#fff;
  font-family:var(--font-sans);
  font-size:.83rem;
  font-weight:560;
  line-height:1.2;
  cursor:pointer;
  transition:transform .12s ease,background .15s ease,border-color .15s ease,color .15s ease,box-shadow .15s ease;
}
button:hover{background:var(--surface-hover);border-color:var(--peach);color:#fff}
button:active{transform:translateY(1px)}
button:disabled{opacity:.42;cursor:not-allowed}
button.primary{
  background:linear-gradient(135deg,var(--peach) 0%,var(--peach-whip) 100%);
  color:var(--prussian-deep);
  border-color:var(--peach);
  font-weight:650;
}
button.primary:hover{
  background:var(--peach-whip);
  border-color:var(--peach-whip);
  color:var(--prussian-deep);
  box-shadow:0 6px 18px -6px rgba(252,175,168,.55);
}
button.approve{background:var(--ok-solid);color:#f3fbf8;border-color:rgba(110,212,184,.45)}
button.approve:hover{background:var(--ok-hover);color:#fff;border-color:var(--ok)}
button.reject{background:rgba(143,65,77,.72);color:#fff;border-color:var(--danger-border)}
button.reject:hover{background:var(--danger-hover);color:#fff;border-color:var(--mild-red)}

/* Inputs, Selects & Forms */
input[type=text],input[type=password],input[type=date],input[type=time],input[type=number],input[type=url],input[type=file],textarea,select{
  padding:.5rem .76rem;
  border:1px solid var(--border-strong);
  border-radius:10px;
  background:rgba(16,32,54,.62);
  color:#fff;
  font-family:var(--font-sans);
  font-size:.86rem;
  max-width:100%;
  margin:.16rem .24rem .16rem 0;
  transition:border-color .15s ease,background .15s ease,box-shadow .15s ease;
}
input:hover,textarea:hover,select:hover{border-color:rgba(252,175,168,.46)}
input:focus,textarea:focus,select:focus{border-color:var(--peach);background:rgba(16,32,54,.80)}
input::placeholder,textarea::placeholder{color:rgba(179,189,208,.76)}
select option{background:var(--prussian-deep);color:#fff}
textarea{width:100%;line-height:1.58;resize:vertical}
textarea[readonly]{background:rgba(79,90,120,.30);border-color:var(--border);color:var(--text)}
label{font-size:.84rem;color:var(--text-soft)}
input[type=checkbox]{accent-color:var(--peach);vertical-align:middle;margin-right:.26rem;cursor:pointer}

/* Monthly Calendar Grid */
.cal-nav{display:flex;align-items:center;justify-content:space-between;gap:.75rem;flex-wrap:wrap;margin-bottom:.85rem}
.cal-dow{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:.5rem;margin-bottom:.4rem;font-size:.73rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--peach-whip);text-align:center}
.cal-grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:.5rem}
.cal-cell{
  border:1px solid var(--border-subtle);
  border-radius:12px;
  padding:.6rem .66rem;
  min-height:94px;
  background:rgba(16,32,54,.46);
  font-size:.79rem;
  color:var(--text-soft);
  transition:border-color .15s ease,background .15s ease;
}
.cal-cell:hover{border-color:var(--border-peach);background:rgba(79,90,120,.36)}
.cal-cell strong{display:inline-flex;align-items:center;justify-content:center;min-width:26px;height:26px;border-radius:999px;font-size:.82rem;color:#fff;margin-bottom:.26rem}
.cal-day-empty{background:transparent;border-style:dashed;opacity:.32}
.cal-day-today{border-color:var(--peach);background:rgba(252,175,168,.12)}
.cal-day-today strong{background:linear-gradient(135deg,var(--peach),var(--peach-whip));color:var(--prussian-deep);font-weight:700}
.cal-day-marked{border-color:rgba(242,202,182,.38)}
.cal-ev{
  display:block;
  padding:.2rem .44rem;
  margin-top:.24rem;
  border-radius:7px;
  font-size:.72rem;
  font-weight:560;
  line-height:1.25;
  overflow:hidden;
  text-overflow:ellipsis;
  white-space:nowrap;
  background:var(--danger-bg);
  color:#fde8ea;
  border:1px solid var(--danger-border);
}
.cal-ev.ev-post{background:rgba(242,202,182,.20);color:var(--peach-whip);border-color:rgba(242,202,182,.42)}
.cal-ev.ev-comm{background:var(--ok-bg);color:var(--ok);border-color:var(--ok-border)}

/* Approvals Key-Value & Inline Details */
.ap-kv{display:grid;grid-template-columns:126px minmax(0,1fr);gap:.42rem .9rem;padding:.75rem 0;border-top:1px solid var(--border-subtle);font-size:.9rem}
.ap-k{color:var(--peach-whip);font-size:.73rem;font-weight:700;letter-spacing:.07em;text-transform:uppercase;padding-top:.14rem}
.ap-v{color:var(--text);white-space:pre-wrap;word-break:break-word}
details>summary{cursor:pointer;color:var(--peach-whip);font-weight:580;user-select:none}
details>summary:hover{color:var(--peach)}
details.tech-box{margin-top:.75rem;border-top:1px solid var(--border-subtle);padding-top:.55rem}
details.tech-box summary{font-size:.82rem;color:var(--muted)}
details.edit-box{display:inline-block;margin-right:.3rem}
details.edit-box summary{
  list-style:none;
  display:inline-flex;
  align-items:center;
  padding:.38rem .88rem;
  border:1px solid var(--border-strong);
  border-radius:999px;
  font-size:.82rem;
  color:#fff;
  background:rgba(79,90,120,.42);
}
details.edit-box summary::-webkit-details-marker{display:none}
details.edit-box summary:hover{border-color:var(--peach);background:var(--surface-hover)}
details.edit-box .edit-form{
  margin-top:.55rem;
  padding:.82rem;
  border:1px solid var(--border);
  border-radius:12px;
  background:rgba(15,32,54,.84);
  min-width:265px;
}

/* Responsive Breakpoints */
@media (max-width:1180px){.chat-history{width:214px}}
@media (max-width:1080px){
  .grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .grid-2{grid-template-columns:1fr}
  .sidebar{width:218px}
}
@media (max-width:960px){.chat-history{display:none}}
@media (max-width:860px){
  .nav-toggle-btn{display:inline-flex}
  .sidebar{
    position:fixed;
    left:0;
    top:0;
    bottom:0;
    width:262px;
    transform:translateX(-102%);
    transition:transform .22s ease;
    box-shadow:var(--shadow-md);
  }
  .nav-toggle:checked ~ .sidebar{transform:translateX(0)}
  .nav-toggle:checked ~ .nav-backdrop{
    display:block;
    position:fixed;
    inset:0;
    background:rgba(6,14,26,.58);
    backdrop-filter:blur(4px);
    z-index:40;
  }
  .shell{padding:1.1rem 1rem 2.4rem}
  .shell-chat{padding:.8rem .95rem 1.1rem}
  .ws-bar{padding:0 1rem}
  .grid,.grid-2{grid-template-columns:1fr}
  .cal-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
  .ap-kv{grid-template-columns:1fr}
}
@media (prefers-reduced-motion: reduce){
  *,*::before,*::after{transition:none!important;animation:none!important;scroll-behavior:auto!important}
}
"""


def _read_secret(path: str, min_len: int = 16) -> str:
    with open(path, "r", encoding="utf-8") as f:
        val = f.read().strip()
    if len(val) < min_len:
        raise RuntimeError(f"Secret file '{path}' is empty or too short.")
    return val


def _esc(val: Any) -> str:
    if val is None:
        return ""
    if not isinstance(val, str):
        val = json.dumps(val, ensure_ascii=False, sort_keys=True)
    return html.escape(val, quote=True)


def _resolve_bind_ip() -> str:
    override = os.environ.get("CAREEROS_CONSOLE_BIND_IP", "").strip()
    if override:
        return override
    for _ in range(10):
        try:
            infos = socket.getaddrinfo("console", None, socket.AF_INET)
            if infos:
                return infos[0][4][0]
        except socket.gaierror:
            time.sleep(0.5)
    raise RuntimeError("Could not resolve interface IP for 'console' (fail closed).")


class ConsoleState:
    def __init__(self, broker_token: str, pass_hash: str, session_secret: str) -> None:
        self.broker_token = broker_token
        self.pass_hash = pass_hash
        self.session_key = session_secret.encode("utf-8")
        self.hasher = PasswordHasher()
        self.lock = threading.Lock()
        self.login_failures: deque[float] = deque()
        self.revoked_sids: dict[str, int] = {}
        self.draft_jobs: dict[str, dict[str, Any]] = {}

    def start_draft_job(self, payload: dict[str, Any], channel_group: str = "drafts") -> str:
        jid = secrets.token_hex(6)
        job: dict[str, Any] = {
            "id": jid,
            "channel_group": channel_group,
            "subject": str(payload.get("subject") or payload.get("topic") or "New draft")[:60],
            "kind": str(payload.get("kind") or "outreach"),
            "status": "running",
            "error": "",
            "started_at": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "finished_at": "",
        }
        with self.lock:
            # Keep only the 12 most recent jobs
            if len(self.draft_jobs) >= 12:
                oldest = list(self.draft_jobs.keys())[0]
                self.draft_jobs.pop(oldest, None)
            self.draft_jobs[jid] = job

        def _worker() -> None:
            st_c, resp = self.broker_request("POST", "/v1/console/drafts/generate", payload, timeout=240)
            with self.lock:
                j = self.draft_jobs.get(jid)
                if not j:
                    return
                j["finished_at"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
                if st_c == 201:
                    j["status"] = "done"
                else:
                    j["status"] = "failed"
                    j["error"] = str((resp or {}).get("error") or f"HTTP {st_c}")[:220]

        threading.Thread(target=_worker, daemon=True).start()
        return jid

    def draft_jobs_card_html(self, channel_group: str, refresh_href: str) -> str:
        with self.lock:
            jobs = [dict(j) for j in self.draft_jobs.values() if j.get("channel_group") == channel_group]
        if not jobs:
            return ""
        jobs.reverse()
        rows = []
        for j in jobs[:5]:
            st = j["status"]
            b_cls = "ok" if st == "done" else ("bad" if st == "failed" else "peach")
            detail = "Finished — scroll down to view." if st == "done" else (j["error"] if st == "failed" else "Generating locally (~20-40s — safe to switch pages!)")
            rows.append(
                f'<tr><td><strong>{_esc(j["subject"])}</strong></td>'
                f'<td><span class="badge {b_cls}">{_esc(st)}</span></td>'
                f'<td>{_esc(detail)}</td>'
                f'<td class="meta">{_esc(j["finished_at"] or j["started_at"])}</td></tr>'
            )
        return (
            '<div class="card"><div class="row-between"><h3>Background Draft Jobs</h3>'
            f'<a class="badge peach" href="{_esc(refresh_href)}">&#8635; Refresh Status</a></div>'
            '<table><thead><tr><th>Draft</th><th>Status</th><th>Detail</th><th>Time</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>'
        )

    def is_rate_limited(self) -> bool:
        now = time.monotonic()
        with self.lock:
            while self.login_failures and now - self.login_failures[0] > LOGIN_WINDOW_SEC:
                self.login_failures.popleft()
            return len(self.login_failures) >= LOGIN_MAX_FAILS

    def record_login_failure(self) -> None:
        with self.lock:
            self.login_failures.append(time.monotonic())

    def reset_login_failures(self) -> None:
        with self.lock:
            self.login_failures.clear()

    def verify_passphrase(self, candidate: str) -> bool:
        try:
            return self.hasher.verify(self.pass_hash, candidate)
        except (VerifyMismatchError, InvalidHashError, Exception):
            return False

    def _sign(self, payload_b64: str) -> str:
        return hmac.new(self.session_key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()

    def issue_session(self) -> tuple[str, str]:
        sid = secrets.token_hex(16)
        csrf = secrets.token_hex(16)
        exp = int(time.time()) + SESSION_TTL_SEC
        raw = json.dumps({"sid": sid, "csrf": csrf, "exp": exp}, separators=(",", ":")).encode("utf-8")
        pb64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = self._sign(pb64)
        return f"{pb64}.{sig}", csrf

    def verify_session(self, cookie_header: str) -> dict[str, Any] | None:
        if not cookie_header:
            return None
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(cookie_header)
        except http.cookies.CookieError:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        if not morsel:
            return None
        token = morsel.value
        if "." not in token:
            return None
        pb64, sig = token.split(".", 1)
        expected = self._sign(pb64)
        if not hmac.compare_digest(sig, expected):
            return None
        pad = "=" * ((4 - len(pb64) % 4) % 4)
        try:
            data = json.loads(base64.urlsafe_b64decode(pb64 + pad).decode("utf-8"))
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        sid = data.get("sid")
        csrf = data.get("csrf")
        exp = data.get("exp")
        if not (isinstance(sid, str) and isinstance(csrf, str) and isinstance(exp, int)):
            return None
        now_i = int(time.time())
        if now_i >= exp:
            return None
        with self.lock:
            self.revoked_sids = {k: v for k, v in self.revoked_sids.items() if v > now_i}
            if sid in self.revoked_sids:
                return None
        return data

    def revoke_session(self, session: dict[str, Any]) -> None:
        with self.lock:
            self.revoked_sids[session["sid"]] = int(session["exp"])

    def broker_request(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: int = 15) -> tuple[int, dict[str, Any]]:
        url = BROKER_CONSOLE_URL.rstrip("/") + path
        headers = {"Authorization": "Bearer " + self.broker_token}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"error": raw[:300]}
        except Exception as exc:
            return 503, {"error": f"Broker unavailable: {type(exc).__name__}"}

    def broker_upload_bytes(self, path: str, raw: bytes, content_type: str = "image/jpeg", timeout: int = 30) -> tuple[int, dict[str, Any]]:
        url = BROKER_CONSOLE_URL.rstrip("/") + path
        headers = {
            "Authorization": "Bearer " + self.broker_token,
            "Content-Type": content_type,
            "Content-Length": str(len(raw)),
        }
        req = urllib.request.Request(url, data=raw, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(err_raw)
            except Exception:
                return e.code, {"error": err_raw[:300]}
        except Exception as exc:
            return 503, {"error": f"Broker unavailable: {type(exc).__name__}"}


def _probe_image_dims(data: bytes, mime: str) -> tuple[int, int]:
    """Read width/height for PNG and JPEG using stdlib only (returns (0, 0) if unknown or video)."""
    try:
        if mime == "image/png" and len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n":
            w = int.from_bytes(data[16:20], "big")
            h = int.from_bytes(data[20:24], "big")
            return (w, h)
        if mime == "image/jpeg" and len(data) >= 4 and data[:2] == b"\xff\xd8":
            i = 2
            n = len(data)
            while i < n - 1:
                if data[i] != 0xFF:
                    i += 1
                    continue
                while i < n and data[i] == 0xFF:
                    i += 1
                if i >= n:
                    break
                marker = data[i]
                i += 1
                if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                    continue
                if i + 2 > n:
                    break
                seg_len = int.from_bytes(data[i:i + 2], "big")
                if marker in (0xC0, 0xC1, 0xC2) and i + 7 <= n:
                    h = int.from_bytes(data[i + 3:i + 5], "big")
                    w = int.from_bytes(data[i + 5:i + 7], "big")
                    return (w, h)
                i += seg_len
    except Exception:
        return (0, 0)
    return (0, 0)


def _wants_json(handler: http.server.BaseHTTPRequestHandler) -> bool:
    acc = (handler.headers.get("Accept") or "").lower()
    return ("application/json" in acc) and ("text/html" not in acc)


def _flash_banner_html(raw_path: str) -> str:
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw_path).query)
    msg = (qs.get("msg") or [""])[0].strip()
    err = (qs.get("err") or [""])[0].strip()
    out = ""
    if msg:
        labels = {
            "approved": "Action approved successfully.",
            "rejected": "Action rejected.",
            "executed": "Action sent successfully.",
            "generated": "Draft generated and saved.",
            "draft_created": "Draft validated and submitted for approval.",
            "draft_created_local": "Draft saved with local media validated for your Manual Post Pack.",
            "draft_created_staged": "JPEG staged for automatic GitHub Pages hosting & Instagram publishing after approval (auto-deleted after publish).",
            "generating": "Draft generation started in the background (~20-40s). You can safely switch pages and refresh anytime to see it.",
        }
        out += f'<div class="banner-ok"><strong>&#10003;</strong> {_esc(labels.get(msg, msg[:200]))}</div>'
    if err:
        out += f'<div class="banner-alert"><strong>&#9888;</strong> {_esc(err[:300])}</div>'
    return out


def _parse_multipart(handler: http.server.BaseHTTPRequestHandler, max_bytes: int = MAX_FORM_BYTES) -> tuple[dict[str, str], dict[str, dict[str, Any]]] | None:
    """Minimal stdlib multipart/form-data parser for notes & local Instagram photo/video uploads (no external deps)."""
    ctype = handler.headers.get("Content-Type", "")
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', ctype)
    if not m:
        return None
    boundary = (m.group(1) or m.group(2)).encode("latin1")
    try:
        cl = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return None
    if cl < 0 or cl > max_bytes:
        return None
    raw = handler.rfile.read(cl) if cl > 0 else b""
    fields: dict[str, str] = {}
    files: dict[str, dict[str, Any]] = {}
    for part in raw.split(b"--" + boundary):
        if not part or part in (b"--", b"--\r\n", b"\r\n"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if b"\r\n\r\n" not in part:
            continue
        hdr_blob, body = part.split(b"\r\n\r\n", 1)
        hdr_text = hdr_blob.decode("utf-8", errors="replace")
        cd_m = re.search(r'name="([^"]+)"', hdr_text)
        if not cd_m:
            continue
        name = cd_m.group(1)
        fn_m = re.search(r'filename="([^"]*)"', hdr_text)
        if fn_m is not None:
            ct_m = re.search(r'(?im)^Content-Type:\s*([^\r\n;]+)', hdr_text)
            part_ct = (ct_m.group(1).strip().lower() if ct_m else "application/octet-stream")
            files[name] = {"filename": os.path.basename(fn_m.group(1)), "content_type": part_ct, "data": body}
        else:
            fields[name] = body.decode("utf-8", errors="replace")
    return fields, files


def _read_post_data(handler: http.server.BaseHTTPRequestHandler, max_bytes: int = MAX_FORM_BYTES) -> tuple[dict[str, str], dict[str, dict[str, Any]]] | None:
    ctype = handler.headers.get("Content-Type", "").lower()
    if ctype.startswith("multipart/form-data"):
        return _parse_multipart(handler, max_bytes=max_bytes)
    form = _read_form(handler)
    if form is None:
        return None
    return form, {}


def _pending_banner_html(state: ConsoleState) -> str:
    st, data = state.broker_request("GET", "/v1/console/memory")
    if st == 200 and int(data.get("hermes_pending_count") or 0) > 0:
        cnt = int(data["hermes_pending_count"])
        return (
            f'<div class="banner-alert"><strong>&#9888; ACTION REQUIRED (hermes_pending):</strong> {cnt} deletion cascade(s) '
            'finished in the database, but Hermes session history has not been purged yet. '
            'Run <code>scripts/purge-hermes-sessions.ps1</code> on the host to complete deletion.</div>'
        )
    return ""


def _render_safe_chat_md(text: Any) -> str:
    """Safely render basic markdown (**bold**, `code`, [label](https://...), bare https:// URLs, bullets).
    Escapes all raw HTML FIRST so XSS is impossible.
    """
    raw = str(text or "")
    lines = []
    for ln in raw.split("\n"):
        ln_clean = re.sub(r"^(\s*)[*-]\s+", r"\1• ", ln)
        lines.append(ln_clean)
    s = _esc("\n".join(lines))
    # Markdown links [label](https://...)
    s = re.sub(
        r"\[([^\]]{1,120})\]\((https://[^\s&<>\"')]+)\)",
        lambda m: f'<a href="{m.group(2)}" target="_blank" rel="noopener noreferrer">{m.group(1)}</a>',
        s,
    )
    # Bare https:// URLs (avoid re-wrapping inside href="...")
    s = re.sub(
        r'(?<!href=")(?<!">)(https://[^\s&<>\"\'(),]+)',
        lambda m: f'<a href="{m.group(1)}" target="_blank" rel="noopener noreferrer">{m.group(1)}</a>',
        s,
    )
    # Inline code `...`
    s = re.sub(r"`([^`\n]{1,120})`", r"<code>\1</code>", s)
    # Bold **...**
    s = re.sub(r"\*\*([^\n*]{1,200})\*\*", r"<strong>\1</strong>", s)
    return s


def _fmt_date(val: Any) -> str:
    """Format ISO timestamps cleanly into human-readable dates (e.g. 'Dec 23, 2026 · 12:34')."""
    s = str(val or "").strip()
    if not s:
        return "-"
    try:
        if len(s) == 10 and s[4] == "-" and s[7] == "-":
            dt = datetime.strptime(s, "%Y-%m-%d")
            return dt.strftime("%b %d, %Y")
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        if dt.hour == 0 and dt.minute == 0 and dt.second == 0 and len(s) <= 10:
            return dt.strftime("%b %d, %Y")
        return dt.strftime("%b %d, %Y · %H:%M")
    except Exception:
        return s[:16].replace("T", " ")


def _page_shell(
    title: str,
    body_html: str,
    csrf: str | None = None,
    banner_html: str = "",
    extra_script: str = "",
    sidebar_html: str = "",
    is_chat: bool = False,
    chat_history_html: str = "",
) -> bytes:
    script_tag = f'<script src="{_esc(extra_script)}"></script>' if extra_script else ""
    if csrf is None:
        doc = (
            "<!doctype html>"
            '<html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{_esc(title)} - CareerOS</title>"
            '<link rel="stylesheet" href="/static/style.css">'
            "</head><body>"
            f'<main class="login-wrap">{banner_html}{body_html}</main>'
            f"{script_tag}"
            "</body></html>"
        )
        return doc.encode("utf-8")

    def _sb_a(href: str, icon: str, label: str, match_titles: tuple[str, ...] = ()) -> str:
        act = " active" if title in (match_titles or (label,)) else ""
        return f'<a class="sb-link{act}" href="{href}"><span class="sb-ico">{icon}</span><span>{_esc(label)}</span></a>'

    brand_hdr = (
        '<div class="sb-brand-row">'
        '<a class="sb-brand" href="/home"><span class="sb-brand-mark">&#9670;</span><span>CareerOS</span></a>'
        '</div>'
    )
    sb_footer = (
        '<div class="sb-bottom">'
        + _sb_a("/sync-health", "&#9829;", "Sync Health", ("Sync Health",))
        + _sb_a("/audit", "&#9776;", "Audit Log", ("Audit Log",))
        + _sb_a("/settings", "&#9881;", "Settings", ("Settings",))
        + f'<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
        '<button class="sb-logout" type="submit"><span class="sb-ico">&#9211;</span><span>Log out</span></button></form>'
        '</div>'
    )

    if sidebar_html:
        sidebar = f'<aside class="sidebar" aria-label="Menu">{brand_hdr}{sidebar_html}{sb_footer}</aside>'
    else:
        sidebar = (
            '<aside class="sidebar" aria-label="Menu">'
            f'{brand_hdr}'
            + _sb_a("/home", "&#128172;", "Chat", ("Home", "Assistant"))
            + _sb_a("/inbox", "&#9993;", "Inbox", ("Inbox", "Thread", "Email Evaluation", "Monitor"))
            + _sb_a("/jobs", "&#128188;", "Jobs", ("Jobs", "Job Details", "Job Preferences", "Opportunities", "Opportunity Detail"))
            + _sb_a("/tasks", "&#9745;", "Tasks", ("Tasks", "Commitments"))
            + _sb_a("/calendar", "&#128197;", "Calendar", ("Calendar",))
            + _sb_a("/instagram", "&#9678;", "Instagram", ("Instagram", "Post Pack"))
            + _sb_a("/approvals", "&#10003;", "Approvals", ("Approvals",))
            + '<div class="sb-group"><div class="sb-label">More</div>'
            + _sb_a("/contacts", "&#9787;", "Contacts", ("Contacts",))
            + _sb_a("/drafts", "&#9998;", "Drafts", ("Drafts",))
            + _sb_a("/workspace", "&#9889;", "Growth & Automation", ("Growth & Automation", "Technical Growth", "Automation"))
            + _sb_a("/facts", "&#9673;", "Profile & Memory", ("Facts", "Memory", "Export"))
            + '</div>'
            f'{sb_footer}</aside>'
        )

    history_col = f'<aside class="chat-history" aria-label="Chat history">{chat_history_html}</aside>' if chat_history_html else ""
    styled_body = body_html if is_chat else body_html.replace("<table", '<div class="table-wrap"><table').replace("</table>", "</table></div>")
    main_cls = "shell-chat" if is_chat else "shell"
    dense_titles = ("Inbox", "Email Evaluation", "Audit Log", "Sync Health", "Jobs", "Facts", "Memory", "Settings", "Job Preferences")
    app_mod = " page-chat" if is_chat else (" page-dense" if title in dense_titles else " page-balanced")
    doc = (
        "<!doctype html>"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{_esc(title)} - CareerOS</title>"
        '<link rel="stylesheet" href="/static/style.css">'
        "</head><body>"
        f'<div class="app{app_mod}">'
        '<input type="checkbox" id="nav-toggle" class="nav-toggle" aria-label="Toggle navigation">'
        f"{sidebar}{history_col}"
        '<label for="nav-toggle" class="nav-backdrop" aria-hidden="true"></label>'
        '<div class="workspace">'
        f'<header class="ws-bar"><div class="ws-bar-title"><label for="nav-toggle" class="nav-toggle-btn" title="Menu">&#9776;</label><span>{_esc(title)}</span></div></header>'
        f'<main class="{main_cls}">{banner_html}{styled_body}</main>'
        '</div></div>'
        f"{script_tag}"
        "</body></html>"
    )
    return doc.encode("utf-8")


def _render_chat_workspace(state: ConsoleState, csrf: str, banner: str, query_str: str) -> bytes:
    """Shared chat-first front page used by /home and /assistant (no system health clutter)."""
    qs = urllib.parse.parse_qs(query_str)
    _, cdata = state.broker_request("GET", "/v1/console/chat/conversations")
    _, sdata = state.broker_request("GET", "/v1/console/settings")
    convs = (cdata or {}).get("conversations") or []
    active_id = (qs.get("conv") or [""])[0]
    messages: list[dict[str, Any]] = []
    if active_id:
        _, mdata = state.broker_request("GET", f"/v1/console/chat/conversations/{active_id}")
        messages = (mdata or {}).get("messages") or []
    active_model = str((sdata or {}).get("chat_model") or "qwen3.5:4b")

    conv_rows = []
    for cv in convs:
        cid = str(cv.get("conv_id") or "")
        is_act = " active" if cid == active_id else ""
        conv_rows.append(
            f'<div class="chat-conv-row{is_act}">'
            f'<a class="chat-conv-link" href="/home?conv={_esc(cid)}">'
            f'<span class="chat-conv-title">{_esc(cv.get("title") or "Untitled")}</span>'
            f'<span class="chat-conv-meta">{_esc(_fmt_date(cv.get("updated_at") or cv.get("created_at")))}</span></a>'
            f'<form class="inline" method="post" action="/assistant/{_esc(cid)}/delete">'
            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
            '<button type="submit" aria-label="Delete conversation">&times;</button></form></div>'
        )
    chat_history_html = (
        '<div class="sb-head"><span class="sb-title">Chats</span>'
        f'<form class="inline" method="post" action="/assistant/new"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
        '<button class="sb-plus" type="submit" title="New chat" aria-label="New chat">+</button></form></div>'
        + ("".join(conv_rows) if conv_rows else '<p class="meta">No conversations yet.</p>')
    )

    msgs_html = ""
    for m in messages:
        is_user = m.get("role") == "user"
        cls = "msg msg-user" if is_user else "msg msg-assistant"
        who = "You" if is_user else "CareerOS"
        body_rendered = _esc(m.get("content")) if is_user else _render_safe_chat_md(m.get("content"))
        msgs_html += f'<div class="{cls}"><div class="msg-role">{who}</div><div class="msg-body">{body_rendered}</div></div>'

    has_msgs = bool(messages)
    hero_cls = "hidden" if has_msgs else "chat-hero"
    hero_html = (
        f'<div id="chat-hero" class="{hero_cls}">'
        '<div class="hero-emblem">&#9670;</div>'
        '<h1>What can I help with?</h1>'
        '<p>Ask about your jobs, schedule, tasks, or notes.</p>'
        '<div class="starter-list">'
        '<button type="button" class="starter-btn" data-prompt="What is on my schedule and task list today?">&#9745; What is on my schedule today?</button>'
        '<button type="button" class="starter-btn" data-prompt="Summarize my newest job matches and highlight what fits best.">&#128188; Summarize my newest job matches</button>'
        '<button type="button" class="starter-btn" data-prompt="Help me plan my next focus project based on my approved facts.">&#9670; Help me plan a small project</button>'
        '</div></div>'
    )

    body_html = (
        f'<div id="chat-busy" class="hidden">The model is busy with another request. Cancel it or wait.</div>'
        f'<div id="chat-thread" class="chat-scroll{" has-msgs" if has_msgs else ""}">'
        f'{hero_html}{msgs_html}'
        '<div id="chat-live-wrap" class="hidden"><div class="msg-role">CareerOS</div><div id="chat-chips"></div><div id="chat-live"></div></div>'
        '</div>'
        f'<form id="chat-form" class="composer" data-conv-id="{_esc(active_id)}" data-csrf="{_esc(csrf)}">'
        '<textarea id="chat-input" rows="2" placeholder="Message CareerOS..." required></textarea>'
        '<div class="composer-bar">'
        '<div class="ctx-row">'
        '<label><input type="checkbox" name="ctx" value="facts" checked> Facts</label>'
        '<label><input type="checkbox" name="ctx" value="jobs" checked> Jobs</label>'
        '<label><input type="checkbox" name="ctx" value="tasks" checked> Tasks</label>'
        '<label><input type="checkbox" name="ctx" value="emails" checked> Emails (untrusted)</label>'
        f'<select id="chat-model"><option value="{_esc(active_model)}">{_esc(active_model)}</option></select>'
        '</div>'
        '<div class="send-row">'
        '<button id="chat-cancel" type="button" disabled>Cancel</button>'
        '<button id="chat-send" class="send-circle" type="submit" title="Send" aria-label="Send">&#8593;</button>'
        '</div></div>'
        '<div class="status-line"><span id="chat-status">Ready</span><span id="chat-tps"></span></div>'
        '</form>'
    )
    return _page_shell("Home", body_html, csrf=csrf, banner_html=banner, extra_script="/static/assistant.js", is_chat=True, chat_history_html=chat_history_html)


def _send_security_headers(handler: http.server.BaseHTTPRequestHandler, csp: str = CSP_HEADER) -> None:
    handler.send_header("Content-Security-Policy", csp)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")


def _send_html(handler: http.server.BaseHTTPRequestHandler, status: int, body: bytes, extra_headers: list[tuple[str, str]] | None = None, csp: str = CSP_HEADER) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    _send_security_headers(handler, csp=csp)
    if status >= 400:
        handler.send_header("Connection", "close")
        handler.close_connection = True
    if extra_headers:
        for k, v in extra_headers:
            handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(body)


def _send_json(handler: http.server.BaseHTTPRequestHandler, status: int, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    _send_security_headers(handler)
    if status >= 400:
        handler.send_header("Connection", "close")
        handler.close_connection = True
    handler.end_headers()
    handler.wfile.write(raw)


def _redirect(handler: http.server.BaseHTTPRequestHandler, location: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
    handler.send_response(303)
    handler.send_header("Location", location)
    handler.send_header("Content-Length", "0")
    _send_security_headers(handler)
    if extra_headers:
        for k, v in extra_headers:
            handler.send_header(k, v)
    handler.end_headers()


def _read_form(handler: http.server.BaseHTTPRequestHandler) -> dict[str, str] | None:
    try:
        cl = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return None
    if cl < 0 or cl > MAX_FORM_BYTES:
        return None
    raw = handler.rfile.read(cl).decode("utf-8", errors="replace") if cl > 0 else ""
    parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items() if v}


def _check_csrf(session: dict[str, Any], form: dict[str, str], handler: http.server.BaseHTTPRequestHandler) -> bool:
    provided = form.get("csrf_token") or handler.headers.get("X-CSRF-Token", "")
    return bool(provided) and hmac.compare_digest(provided, session["csrf"])


def make_handler(state: ConsoleState):
    class ConsoleHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            msg = (format % args).replace(state.broker_token, "[REDACTED]")
            sys.stdout.write(f"[console] {msg}\n")
            sys.stdout.flush()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/favicon.ico":
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                return
            if path == "/health":
                _send_json(self, 200, {"status": "ok", "service": "console"})
                return

            if path == "/static/style.css":
                raw = STYLE_CSS.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/css; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                _send_security_headers(self)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/static/bg-mountain.jpg":
                img_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bg-mountain.jpg")
                if not os.path.exists(img_path):
                    _send_json(self, 404, {"error": "Background asset not found."})
                    return
                raw = open(img_path, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Content-Security-Policy", CSP_HEADER)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "private, max-age=86400")
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/static/assistant.js":
                js_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assistant.js")
                raw = open(js_path, "rb").read() if os.path.exists(js_path) else b""
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                _send_security_headers(self, csp=CSP_ASSISTANT_HEADER)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/login":
                body = (
                    '<div class="login-card">'
                    '<div class="login-brand"><span class="brand-mark">&#9670;</span><strong>CareerOS</strong></div>'
                    '<h1>Sign in</h1>'
                    '<p class="meta">Enter your passphrase to continue.</p>'
                    '<form method="post" action="/login">'
                    '<label for="pp">Passphrase</label>'
                    '<input id="pp" name="passphrase" type="password" autocomplete="current-password" placeholder="Enter passphrase" required>'
                    '<button class="primary" type="submit">Sign in</button>'
                    '</form></div>'
                )
                _send_html(self, 200, _page_shell("Sign in", body))
                return

            session = state.verify_session(self.headers.get("Cookie", ""))
            if session is None:
                _redirect(self, "/login")
                return
            csrf = session["csrf"]
            banner = _pending_banner_html(state) + _flash_banner_html(self.path)

            if path in ("/", "/approvals"):
                status, data = state.broker_request("GET", "/v1/console/actions")
                if status != 200:
                    body = f'<p class="error">Broker error ({status}): {_esc(data.get("error"))}</p>'
                    _send_html(self, 503 if status >= 500 else status, _page_shell("Approvals", body, csrf=csrf, banner_html=banner))
                    return
                items = data.get("actions", [])
                cards: list[str] = [
                    f'<p class="meta">{len(items)} pending or recent action(s).</p>'
                ]
                for a in items:
                    aid = _esc(a.get("action_id"))
                    ahash = _esc(a.get("action_hash"))
                    st_raw = str(a.get("status") or "")
                    st = _esc(st_raw)
                    atype = str(a.get("action_type") or "")
                    prov = str(a.get("provenance") or "")
                    cnt_obj = a.get("content") or {}
                    atts = a.get("attachments") or []
                    appr_id = str(a.get("approval_id") or "")
                    consumed_at = a.get("approval_consumed_at")
                    draft_id = str(a.get("draft_id") or "")

                    untrusted_warn = ""
                    if any(k in prov.lower() for k in ("email", "msg", "gmail", "thread")) or atype == "send_email":
                        untrusted_warn = '<div class="banner-warn"><strong>WARNING:</strong> Content derives from untrusted email. Verify recipient, cc/bcc, subject, and body before approving.</div>'

                    if atype == "publish_post":
                        card_title = "Instagram Post"
                        m_url = str(cnt_obj.get("media_url") or "").strip()
                        sched = cnt_obj.get("schedule") or {}
                        nb = str(sched.get("not_before") or "").strip()
                        na = str(sched.get("not_after") or "").strip()
                        sched_txt = f"{_fmt_date(nb)} to {_fmt_date(na)}" if (nb or na) else "Publish immediately"
                        media_txt = _esc(m_url) if m_url else '<span class="meta">No public image URL (manual post)</span>'
                        summary_rows = (
                            '<div class="ap-kv">'
                            f'<div class="ap-k">Caption</div><div class="ap-v">{_esc(cnt_obj.get("caption") or "(empty)")}</div>'
                            f'<div class="ap-k">Image URL</div><div class="ap-v">{media_txt}</div>'
                            f'<div class="ap-k">Schedule</div><div class="ap-v">{_esc(sched_txt)}</div>'
                            '</div>'
                        )
                    elif atype == "send_email":
                        card_title = "Send Email"
                        summary_rows = (
                            '<div class="ap-kv">'
                            f'<div class="ap-k">To</div><div class="ap-v">{_esc(cnt_obj.get("to") or a.get("target_destination"))}</div>'
                            f'<div class="ap-k">Subject</div><div class="ap-v">{_esc(cnt_obj.get("subject") or "(no subject)")}</div>'
                            f'<div class="ap-k">Body</div><div class="ap-v">{_esc(cnt_obj.get("body") or "(empty)")}</div>'
                            + (f'<div class="ap-k">Attachments</div><div class="ap-v">{_esc(", ".join(str(x.get("name","")) for x in atts))}</div>' if atts else "")
                            + '</div>'
                        )
                    else:
                        card_title = atype or "Outbound Action"
                        summary_rows = f'<pre>{_esc(json.dumps(cnt_obj, ensure_ascii=False, indent=2))}</pre>'

                    st_cls = "ok" if st_raw in ("approved", "succeeded") else ("bad" if st_raw in ("rejected", "failed_definitive", "expired") else "warn")
                    buttons = ""
                    if st_raw == "pending_approval":
                        buttons = (
                            f'<div class="row mt-sm">'
                            f'<form class="inline" method="post" action="/actions/{aid}/decide">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            f'<input type="hidden" name="action_hash" value="{ahash}">'
                            '<input type="hidden" name="decision" value="approved">'
                            '<button class="approve" type="submit">Approve</button></form>'
                            f'<form class="inline" method="post" action="/actions/{aid}/decide">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            f'<input type="hidden" name="action_hash" value="{ahash}">'
                            '<input type="hidden" name="decision" value="rejected">'
                            '<button class="reject" type="submit">Reject</button></form>'
                            '</div>'
                        )
                    elif st_raw == "approved" and atype == "send_email" and appr_id and not consumed_at:
                        buttons = (
                            f'<div class="row mt-sm">'
                            f'<form class="inline" method="post" action="/actions/{aid}/execute">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            f'<input type="hidden" name="approval_id" value="{_esc(appr_id)}">'
                            '<button class="primary" type="submit">Send Email Now</button></form>'
                            '</div>'
                        )
                    elif st_raw == "approved" and atype == "publish_post":
                        has_url = bool(str(cnt_obj.get("media_url") or "").strip().startswith("https://"))
                        pack_lnk = f'<a class="card-link" href="/instagram/drafts/{_esc(draft_id)}/pack">Open Post Pack &rarr;</a>' if draft_id else '<a class="card-link" href="/instagram">Open Instagram &rarr;</a>'
                        note_txt = "Queued for auto-publish when Instagram Live mode is ON and adapter is running." if has_url else "No public image URL attached — post manually using the Post Pack."
                        buttons = f'<div class="row mt-sm"><span class="meta">{_esc(note_txt)}</span> {pack_lnk}</div>'

                    tech_html = (
                        '<details class="tech-box"><summary>Technical details</summary>'
                        f'<p class="meta">Proposer: <strong>{_esc(a.get("proposer_role"))}</strong> &middot; Provenance: {_esc(prov)}</p>'
                        f'<p class="meta">Action ID: <code>{aid}</code> &middot; Hash: <code>{ahash[:24]}&hellip;</code></p>'
                        f'<pre>{_esc(json.dumps(cnt_obj, ensure_ascii=False, indent=2))}</pre>'
                        '</details>'
                    )
                    cards.append(
                        '<div class="card">'
                        f'<div class="row-between"><div><strong>{_esc(card_title)}</strong> <span class="badge {st_cls}">{st}</span></div>'
                        f'<span class="meta">Expires {_esc(_fmt_date(a.get("expires_at")))}</span></div>'
                        f'{untrusted_warn}'
                        f'{summary_rows}'
                        f'{buttons}'
                        f'{tech_html}'
                        '</div>'
                    )
                _send_html(self, 200, _page_shell("Approvals", "\n".join(cards), csrf=csrf, banner_html=banner))
                return

            if path == "/facts":
                st_f, fd = state.broker_request("GET", "/v1/console/facts")
                if st_f != 200:
                    _send_html(self, 503, _page_shell("Facts", f'<p class="error">Broker error: {_esc(fd.get("error"))}</p>', csrf=csrf, banner_html=banner))
                    return
                parts: list[str] = [
                    '<div class="subnav"><a class="active" href="/facts">Profile Facts</a><a href="/memory">Memory &amp; Notes</a><a href="/export">Export</a></div>',
                    '<div class="card"><h2>Add User-Typed Fact</h2>'
                    '<form method="post" action="/facts/create">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<label>Key: <input name="fact_key" required></label> '
                    '<label>Value: <input name="value" required></label> '
                    '<label><input type="checkbox" name="approve_now" value="1"> Approve now</label> '
                    '<button class="approve" type="submit">Save Fact</button></form></div>'
                ]
                open_cfs = [c for c in fd.get("conflicts", []) if c.get("status") == "open"]
                if open_cfs:
                    parts.append('<h2 class="section-title">Open Conflicts (old approved value remains authoritative until resolved)</h2>')
                    for c in open_cfs:
                        cid = _esc(c.get("conflict_id"))
                        btns = "".join(
                            f'<form class="inline" method="post" action="/facts/conflicts/{cid}/resolve">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            f'<input type="hidden" name="resolution" value="{res_v}">'
                            f'<button type="submit">{lbl}</button></form>'
                            for res_v, lbl in [("keep_a", "Keep A"), ("keep_b", "Keep B"), ("keep_both", "Keep Both"), ("dismiss", "Dismiss")]
                        )
                        parts.append(
                            '<div class="card">'
                            f'<div><strong>{_esc(c.get("fact_key"))}</strong> <span class="badge">open</span></div>'
                            f'<div class="meta">A ({_esc(c.get("status_a"))}, {_esc(c.get("trust_a"))}): <pre>{_esc(c.get("value_a_json"))}</pre></div>'
                            f'<div class="meta">B ({_esc(c.get("status_b"))}, {_esc(c.get("trust_b"))}): <pre>{_esc(c.get("value_b_json"))}</pre></div>'
                            f'{btns}</div>'
                        )
                f_rows = []
                for f in fd.get("facts", []):
                    fid = _esc(f.get("fact_id"))
                    btns = ""
                    if f.get("status") == "proposed" and not f.get("deleted_at"):
                        btns += (
                            f'<form class="inline" method="post" action="/facts/{fid}/approve"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button class="approve" type="submit">Approve</button></form>'
                            f'<form class="inline" method="post" action="/facts/{fid}/reject"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button class="reject" type="submit">Reject</button></form>'
                        )
                    if not f.get("deleted_at"):
                        btns += f'<form class="inline" method="post" action="/facts/{fid}/delete"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button class="reject" type="submit">Delete (cascade)</button></form>'
                    f_rows.append(
                        "<tr>"
                        f"<td>{_esc(f.get('fact_key'))}</td>"
                        f"<td><pre>{_esc(f.get('value_json'))}</pre></td>"
                        f"<td><span class=\"badge\">{_esc(f.get('status'))}</span></td>"
                        f"<td><span class=\"badge\">{_esc(f.get('source_trust'))}</span></td>"
                        f"<td>v{_esc(f.get('version'))} ({_esc(f.get('confidence'))})</td>"
                        f"<td>{btns}</td></tr>"
                    )
                parts.append(
                    '<h2 class="section-title">Facts Queue &amp; Approved Profile</h2>'
                    "<table><thead><tr><th>Key</th><th>Value</th><th>Status</th><th>Trust</th><th>Ver</th><th>Actions</th></tr></thead>"
                    f"<tbody>{''.join(f_rows)}</tbody></table>"
                )
                _send_html(self, 200, _page_shell("Facts", "\n".join(parts), csrf=csrf, banner_html=banner))
                return

            if path == "/commitments":
                st_c, cd = state.broker_request("GET", "/v1/console/commitments")
                if st_c != 200:
                    _send_html(self, 503, _page_shell("Commitments", f'<p class="error">Broker error: {_esc(cd.get("error"))}</p>', csrf=csrf, banner_html=banner))
                    return
                c_rows = []
                for c in cd.get("commitments", []):
                    cid = _esc(c.get("commitment_id"))
                    btns = ""
                    if c.get("status") == "candidate":
                        btns = (
                            f'<form class="inline" method="post" action="/commitments/{cid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="confirmed"><button class="approve" type="submit">Confirm</button></form>'
                            f'<form class="inline" method="post" action="/commitments/{cid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="rejected"><button class="reject" type="submit">Reject</button></form>'
                        )
                    elif c.get("status") == "confirmed":
                        btns = f'<form class="inline" method="post" action="/commitments/{cid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="completed"><button type="submit">Complete</button></form>'
                    c_rows.append(
                        "<tr>"
                        f"<td>{_esc(c.get('title_sanitized'))}</td>"
                        f"<td>{_esc(c.get('counterparty'))}</td>"
                        f"<td>{_esc(c.get('due_date'))}</td>"
                        f"<td><span class=\"badge\">{_esc(c.get('source_trust'))}</span> {_esc(c.get('source_ref'))}</td>"
                        f"<td><span class=\"badge\">{_esc(c.get('status'))}</span></td>"
                        f"<td>{btns}</td></tr>"
                    )
                body = (
                    '<p class="meta">Candidate commitments require your confirmation.</p>'
                    '<table><thead><tr><th>Title</th><th>Counterparty</th><th>Due</th><th>Source</th><th>Status</th><th>Actions</th></tr></thead>'
                    f'<tbody>{"".join(c_rows)}</tbody></table>'
                )
                _send_html(self, 200, _page_shell("Commitments", body, csrf=csrf, banner_html=banner))
                return

            if path == "/memory":
                st_m, md = state.broker_request("GET", "/v1/console/memory")
                if st_m != 200:
                    _send_html(self, 503, _page_shell("Memory", f'<p class="error">Broker error: {_esc(md.get("error"))}</p>', csrf=csrf, banner_html=banner))
                    return
                embs = md.get("embeddings", {})
                parts = [
                    '<div class="subnav"><a href="/facts">Profile Facts</a><a class="active" href="/memory">Memory &amp; Notes</a><a href="/export">Export</a></div>',
                    '<div class="card"><h2>Embedding Index</h2>'
                    f'<p class="meta">Active model: <code>{_esc(embs.get("active_model"))}</code> | '
                    f'Digest: <code>{_esc(embs.get("active_digest"))}</code> | '
                    f'Dims: <code>{_esc(embs.get("active_dims"))}</code> | '
                    f'Vectors: <strong>{_esc(embs.get("total_count"))}</strong> / {_esc(embs.get("cap"))} | '
                    f'Tombstones: {_esc(md.get("tombstone_count"))}</p>'
                    f'<form class="inline" method="post" action="/memory/reindex"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button type="submit">Reindex Memory</button></form></div>',
                    '<div class="card"><h2>Upload Knowledge Note (.md / .txt only, max 64 KB)</h2>'
                    '<form method="post" action="/memory/upload" enctype="multipart/form-data">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<label>Kind: <select name="kind"><option value="user_note">user_note</option><option value="project_description">project_description</option></select></label> '
                    '<label>Title: <input name="title" required></label><br>'
                    '<label>File (.md/.txt): <input type="file" name="note_file" accept=".md,.txt"></label><br>'
                    '<label>Or paste plain text:<br><textarea name="text" rows="4" cols="60"></textarea></label><br>'
                    '<button class="approve" type="submit">Ingest via Worker</button></form></div>',
                ]
                k_cards = []
                for it in md.get("knowledge_items", []):
                    iid = _esc(it.get("item_id"))
                    k_cards.append(
                        '<div class="card">'
                        f'<div><strong>{_esc(it.get("title_sanitized"))}</strong> '
                        f'<span class="badge">{_esc(it.get("kind"))}</span> '
                        f'<span class="badge">{_esc(it.get("source_trust"))}</span></div>'
                        f'<div class="meta">ID: <code>{iid}</code> | Tags: {_esc(it.get("tags_json"))}</div>'
                        f'<pre>{_esc(it.get("body_normalized"))}</pre>'
                        f'<form class="inline" method="post" action="/memory/knowledge/{iid}/delete"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button class="reject" type="submit">Delete (cascade)</button></form>'
                        '</div>'
                    )
                parts.append('<h2 class="section-title">Knowledge Items (escaped plain text; never rendered)</h2>' + ("\n".join(k_cards) or '<div class="card"><p class="meta">No knowledge items ingested yet.</p></div>'))
                _send_html(self, 200, _page_shell("Memory", "\n".join(parts), csrf=csrf, banner_html=banner))
                return

            if path == "/export":
                body = (
                    '<div class="card"><h2>Export CareerOS Memory</h2>'
                    '<p class="meta">Exports facts, commitments, knowledge items, embedding metadata, and tombstones as a standalone download. Requires no Hermes runtime.</p>'
                    '<form method="post" action="/export/download">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<label>Format: <select name="format"><option value="json">JSON</option><option value="md">Markdown</option></select></label> '
                    '<button class="approve" type="submit">Download Export</button></form></div>'
                )
                _send_html(self, 200, _page_shell("Export", body, csrf=csrf, banner_html=banner))
                return

            if path == "/inbox":
                # Strictly read-only view (ZERO approve/execute forms!)
                st_em, em_data = state.broker_request("GET", "/v1/console/emails")
                if st_em != 200:
                    _send_html(self, 503, _page_shell("Inbox", f'<p class="error">Broker error: {_esc(em_data.get("error"))}</p>', csrf=csrf))
                    return
                trs = []
                for m in em_data.get("emails", []):
                    tid = _esc(m.get("thread_id"))
                    att_names = ", ".join(str(a.get("name", "")) for a in (m.get("attachment_meta") or []))
                    raw_cls = str(m.get("classification") or "other").strip().lower()
                    unc = str(m.get("uncertainty") or "").strip().lower()
                    if unc == "security_alert":
                        raw_cls = "security_alert"
                    cls_mod = raw_cls if raw_cls in ("newsletter", "job_alert", "important", "personal", "spam", "security_alert", "other") else "other"
                    trs.append(
                        "<tr>"
                        f"<td>{_esc(_fmt_date(m.get('received_ts')))}</td>"
                        f"<td>{_esc(m.get('sender_display'))}<br><span class=\"meta\">&lt;{_esc(m.get('sender_addr'))}&gt;</span></td>"
                        f"<td><a href=\"/threads/{tid}\"><strong>{_esc(m.get('subject_sanitized'))}</strong></a></td>"
                        f"<td><span class=\"badge {cls_mod}\">{_esc(raw_cls)}</span>"
                        f"{' <span class=\"badge bad\">!</span>' if m.get('is_important') else ''}</td>"
                        f"<td>{_esc(m.get('summary_short'))}</td>"
                        f"<td>{_esc(att_names) if att_names else '<span class=\"meta\">-</span>'}</td>"
                        "</tr>"
                    )
                body = (
                    '<p class="meta">Read-only inbox (trust_level=untrusted). '
                    '<a href="/email-eval">Classification Evaluation</a></p>'
                    '<table><thead><tr><th>Time</th><th>From</th><th>Subject</th><th>Class</th><th>Summary</th><th>Attachments</th></tr></thead>'
                    f'<tbody>{"".join(trs)}</tbody></table>'
                )
                _send_html(self, 200, _page_shell("Inbox", body, csrf=csrf, banner_html=banner))
                return

            if path == "/email-eval":
                st_ev, ev_data = state.broker_request("GET", "/v1/console/email-eval?limit=100")
                if st_ev != 200:
                    _send_html(self, 503, _page_shell("Email Evaluation", f'<p class="error">Broker error: {_esc(ev_data.get("error"))}</p>', csrf=csrf))
                    return
                met = ev_data.get("metrics") or {}
                tgt = met.get("targets") or {}
                prec_val = met.get("precision")
                rec_val = met.get("recall")
                f1_val = met.get("f1")
                prec_s = f"{prec_val * 100:.1f}%" if isinstance(prec_val, (int, float)) else "n/a"
                rec_s = f"{rec_val * 100:.1f}%" if isinstance(rec_val, (int, float)) else "n/a"
                f1_s = f"{f1_val * 100:.1f}%" if isinstance(f1_val, (int, float)) else "n/a"
                gate_badge = "PASS" if met.get("meets_gate_2_0") else "NOT YET MET"
                cats = ("recruiter", "interview", "job_alert", "newsletter", "application", "other")
                trs = []
                for item in ev_data.get("items") or []:
                    mid = str(item.get("message_id") or "")
                    lbl = item.get("label") or {}
                    cur_cat = str(lbl.get("category") or item.get("classification") or "other")
                    cur_imp = lbl.get("important")
                    lbl_txt = "unlabeled"
                    if cur_imp is True:
                        lbl_txt = f"important ({cur_cat})"
                    elif cur_imp is False:
                        lbl_txt = f"not important ({cur_cat})"
                    cat_opts = "".join(
                        f'<option value="{c}"{" selected" if c == cur_cat else ""}>{c}</option>'
                        for c in cats
                    )
                    sel_imp = " selected" if cur_imp is True else ""
                    sel_not = " selected" if cur_imp is False else ""
                    form_html = (
                        f'<form class="inline" method="post" action="/email-eval/label">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        f'<input type="hidden" name="message_id" value="{_esc(mid)}">'
                        f'<select name="important"><option value="true"{sel_imp}>Important</option>'
                        f'<option value="false"{sel_not}>Not important</option></select> '
                        f'<select name="category">{cat_opts}</select> '
                        f'<button type="submit">Save</button></form>'
                    )
                    trs.append(
                        "<tr>"
                        f"<td>{_esc(_fmt_date(item.get('received_ts')))}</td>"
                        f"<td>{_esc(item.get('sender_addr'))}</td>"
                        f"<td>{_esc(item.get('subject_sanitized'))}</td>"
                        f"<td><span class=\"badge\">{_esc(item.get('classification'))}</span>"
                        f"{' <strong>!</strong>' if item.get('is_important') else ''}</td>"
                        f"<td>{_esc(item.get('extraction_status'))}</td>"
                        f"<td>{_esc(lbl_txt)}</td>"
                        f"<td>{form_html}</td>"
                        "</tr>"
                    )
                empty_row = '<tr><td colspan="7" class="meta">No ingested emails yet. Labels are stored locally as IDs + labels only (zero raw bodies).</td></tr>'
                body = (
                    '<p class="meta">Classification evaluation (metadata only, trust_level=untrusted). '
                    'Stores message IDs and labels only.</p>'
                    '<div class="card">'
                    f'<div><strong>Gate 2.0 Status:</strong> <span class="badge">{_esc(gate_badge)}</span> '
                    f'| Labeled: <strong>{_esc(met.get("labeled_total", 0))}</strong> / {_esc(tgt.get("total", 200))} '
                    f'(Important: <strong>{_esc(met.get("labeled_important", 0))}</strong> / {_esc(tgt.get("important", 30))})</div>'
                    f'<div class="meta">Precision: <strong>{_esc(prec_s)}</strong> (target &gt;= 60%) '
                    f'| Recall: <strong>{_esc(rec_s)}</strong> (target &gt;= 90%) '
                    f'| F1: <strong>{_esc(f1_s)}</strong> '
                    f'| TP={_esc(met.get("tp", 0))} FP={_esc(met.get("fp", 0))} FN={_esc(met.get("fn", 0))} TN={_esc(met.get("tn", 0))}</div>'
                    f'<form class="inline" method="post" action="/email-eval/clear">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<button class="reject" type="submit">Clear All Labels</button></form>'
                    '</div>'
                    '<table><thead><tr><th>Time</th><th>Sender</th><th>Subject</th><th>Model Pred</th><th>Source</th><th>User Label</th><th>Label</th></tr></thead>'
                    f'<tbody>{"".join(trs) if trs else empty_row}</tbody></table>'
                )
                _send_html(self, 200, _page_shell("Email Evaluation", body, csrf=csrf, banner_html=banner))
                return

            m_thr = re.fullmatch(r"/threads/([A-Za-z0-9._\-]{1,128})", path)
            if m_thr:
                st_t, td = state.broker_request("GET", f"/v1/console/threads/{m_thr.group(1)}")
                if st_t != 200:
                    _send_html(self, st_t, _page_shell("Thread", f'<p class="error">{_esc(td.get("error"))}</p>', csrf=csrf))
                    return
                cards = [
                    '<p class="meta"><a href="/inbox">&larr; Back to Inbox</a></p>',
                ]
                for m in td.get("messages", []):
                    subj_txt = str(m.get("subject_sanitized") or "").strip()
                    full_body = str(m.get("body_text") or "").strip()
                    summ_txt = str(m.get("summary_short") or "").strip()
                    ext_st = str(m.get("extraction_status") or "").strip()
                    unc = str(m.get("uncertainty") or "").strip()
                    if full_body and full_body != "(no text body)":
                        esc_body = _esc(full_body)
                        # Safely turn escaped https:// URLs into clickable external links (zero raw HTML)
                        linkified = re.sub(
                            r"(https://[^\s&<>\"')]+)",
                            lambda m: f'<a href="{m.group(1)}" target="_blank" rel="noopener noreferrer">{m.group(1)}</a>',
                            esc_body,
                        )
                        body_html = f'<pre class="mt-sm">{linkified}</pre>'
                    elif summ_txt and summ_txt != subj_txt:
                        body_html = f'<pre class="mt-sm">{_esc(summ_txt)}</pre>'
                    else:
                        body_html = (
                            '<p class="meta"><em>Full body not yet fetched for this older email. '
                            'Run the body backfill command to pull it into local SQLite.</em></p>'
                        )

                    raw_att = m.get("attachment_meta") or []
                    if isinstance(raw_att, str):
                        try:
                            raw_att = json.loads(raw_att)
                        except Exception:
                            raw_att = []
                    if isinstance(raw_att, list) and len(raw_att) > 0:
                        att_rows = []
                        for att in raw_att:
                            if not isinstance(att, dict):
                                continue
                            sz = att.get("size_bytes")
                            try:
                                sz_i = int(sz or 0)
                                sz_s = f"{sz_i / 1024:.1f} KB" if sz_i >= 1024 else f"{sz_i} B"
                            except Exception:
                                sz_s = "-"
                            sha_s = str(att.get("sha256") or "")
                            sha_disp = (sha_s[:16] + "...") if len(sha_s) > 16 else (sha_s or "-")
                            att_rows.append(
                                f'<tr><td>{_esc(att.get("name") or "unnamed_attachment")}</td>'
                                f'<td>{_esc(att.get("mime_type") or "-")}</td>'
                                f'<td>{_esc(sz_s)}</td>'
                                f'<td><code>{_esc(sha_disp)}</code></td></tr>'
                            )
                        att_html = (
                            '<div class="mt-md"><strong>Attachments</strong>'
                            '<table><thead><tr><th>Name</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead>'
                            f'<tbody>{"".join(att_rows)}</tbody></table></div>'
                        )
                    else:
                        att_note = " (headers-only sync does not inspect attachments)" if ("headers_only" in unc and not full_body) else ""
                        att_html = f'<div class="meta mt-sm">Attachments: No attachments{att_note}</div>'

                    cls_lbl = str(m.get("classification") or "other")
                    if unc == "security_alert":
                        cls_lbl = "security_alert"
                    cards.append(
                        '<div class="card">'
                        f'<div><strong>{_esc(subj_txt)}</strong> '
                        f'<span class="badge">{_esc(cls_lbl)}</span> '
                        f'<span class="badge">{_esc(ext_st or "stored")}</span></div>'
                        f'<div class="meta">From: {_esc(m.get("sender_display"))} &lt;{_esc(m.get("sender_addr"))}&gt; | {_esc(_fmt_date(m.get("received_ts")))}</div>'
                        f'{body_html}'
                        f'{att_html}'
                        '</div>'
                    )
                _send_html(self, 200, _page_shell("Thread", "\n".join(cards), csrf=csrf, banner_html=banner))
                return

            if path == "/applications":
                body = (
                    '<p class="meta">Applications are now tracked under <a href="/jobs">Jobs</a> and <a href="/opportunities">Opportunities</a>.</p>'
                    '<div class="card"><a class="card-link" href="/opportunities">Open Opportunities &rarr;</a></div>'
                )
                _send_html(self, 200, _page_shell("Applications", body, csrf=csrf, banner_html=banner))
                return

            if path == "/sync-health":
                st_sh, sh = state.broker_request("GET", "/v1/console/sync-health")
                if st_sh != 200:
                    _send_html(self, 503, _page_shell("Sync Health", f'<p class="error">Broker error: {_esc(sh.get("error"))}</p>', csrf=csrf))
                    return
                ss_obj = sh.get("sync_state", {}) or {}
                mb_val = str(ss_obj.get("mailbox_email") or "").strip()
                mb_badge = f'<strong>{_esc(mb_val)}</strong>' if mb_val else '<span class="badge warn">UNSET (run reset-mailbox.ps1)</span>'
                ss_html = f'<div class="card"><strong>Sync State</strong><p class="meta">Bound Mailbox: {mb_badge}</p><pre>{_esc(json.dumps(ss_obj, indent=2))}</pre></div>'
                al_rows = "".join(
                    f"<tr><td>{_esc(_fmt_date(a.get('created_at')))}</td><td>{_esc(a.get('severity'))}</td><td>{_esc(a.get('alert_type'))}</td><td>{_esc(a.get('detail_redacted'))}</td></tr>"
                    for a in sh.get("alerts", [])
                )
                rec_rows = "".join(
                    f"<tr><td>{_esc(_fmt_date(r.get('created_at')))}</td><td>{_esc(r.get('action_id'))}</td><td>{_esc(r.get('state'))}</td><td>{_esc(r.get('match_mode'))}</td></tr>"
                    for r in sh.get("reconciliations", [])
                )
                body = (
                    ss_html
                    + f'<h2 class="section-title">Alerts</h2><table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Detail</th></tr></thead><tbody>{al_rows}</tbody></table>'
                    + f'<h2 class="section-title">Reconciliations</h2><table><thead><tr><th>Time</th><th>Action</th><th>State</th><th>Mode</th></tr></thead><tbody>{rec_rows}</tbody></table>'
                )
                _send_html(self, 200, _page_shell("Sync Health", body, csrf=csrf, banner_html=banner))
                return

            if path == "/audit":
                s_ev, ev_data = state.broker_request("GET", "/v1/console/audit")
                s_vf, vf_data = state.broker_request("GET", "/v1/console/audit/verify")
                if s_ev != 200:
                    _send_html(self, 503, _page_shell("Audit Log", f'<p class="error">Broker error: {_esc(ev_data.get("error"))}</p>', csrf=csrf))
                    return
                ok_cls = "ok" if (s_vf == 200 and vf_data.get("valid")) else "error"
                verify_banner = (
                    f'<p class="{ok_cls}">Chain verification: valid={_esc(vf_data.get("valid"))}, '
                    f'count={_esc(vf_data.get("count"))}, anchors_checked={_esc(vf_data.get("anchors_checked"))}'
                    f'{(" error=" + _esc(vf_data.get("error"))) if vf_data.get("error") else ""}</p>'
                )
                trs = []
                for e in ev_data.get("events", []):
                    trs.append(
                        "<tr>"
                        f"<td>{_esc(e.get('seq'))}</td>"
                        f"<td>{_esc(_fmt_date(e.get('created_at')))}</td>"
                        f"<td>{_esc(e.get('actor'))}</td>"
                        f"<td>{_esc(e.get('event_type'))}</td>"
                        f"<td>{_esc(e.get('entity_id'))}</td>"
                        f"<td>{_esc(e.get('payload_redacted'))}</td>"
                        f"<td><code>{_esc((e.get('event_hash') or '')[:16])}</code></td>"
                        "</tr>"
                    )
                table = (
                    "<table><thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Event</th><th>Entity</th><th>Payload</th><th>Hash</th></tr></thead>"
                    f"<tbody>{''.join(trs)}</tbody></table>"
                )
                _send_html(self, 200, _page_shell("Audit Log", verify_banner + table, csrf=csrf, banner_html=banner))
                return

            if path == "/contacts":
                st, data = state.broker_request("GET", "/v1/console/contacts")
                items = (data or {}).get("contacts") or []
                trs = []
                for c in items:
                    cid = _esc(c.get("contact_id"))
                    ch_str = ", ".join(f"{ch.get('channel_key')}:{ch.get('handle_normalized')}" for ch in (c.get("channels") or []))
                    actions_html = ""
                    if c.get("status") == "candidate":
                        actions_html += (
                            f'<form class="inline" method="post" action="/contacts/{cid}/approve">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            '<button class="approve" type="submit">Confirm</button></form>'
                        )
                    actions_html += (
                        f'<form class="inline" method="post" action="/contacts/{cid}/delete">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        '<button class="reject" type="submit">Delete</button></form>'
                    )
                    trs.append(
                        f"<tr><td>{_esc(c.get('display_name'))}</td>"
                        f"<td><span class=\"badge\">{_esc(c.get('status'))}</span></td>"
                        f"<td>{_esc(c.get('relationship_label'))}</td>"
                        f"<td>{_esc(ch_str)}</td>"
                        f"<td>{_esc(c.get('notes_sanitized'))}</td>"
                        f"<td>{actions_html}</td></tr>"
                    )
                html_body = (
                    '<div class="card"><h2>Contacts</h2>'
                    '<p class="meta">Untrusted email-derived candidates require confirmation. Deleted addresses are suppressed.</p>'
                    '<table><thead><tr><th>Name</th><th>Status</th><th>Relationship</th><th>Channels</th><th>Notes</th><th>Actions</th></tr></thead>'
                    f"<tbody>{''.join(trs)}</tbody></table></div>"
                )
                _send_html(self, 200, _page_shell("Contacts", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/drafts":
                st, data = state.broker_request("GET", "/v1/console/drafts")
                all_items = (data or {}).get("drafts") or []
                # Keep Instagram posts exclusively on /instagram so /drafts stays clean
                items = [d for d in all_items if str(d.get("channel_key") or "").lower() != "instagram"]
                cards = []
                for d in items:
                    did = _esc(d.get("draft_id"))
                    bsha = _esc(d.get("body_sha256"))
                    man_btn = (
                        f'<form class="inline" method="post" action="/drafts/{did}/mark-manual">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        '<button type="submit">Mark Posted Manually</button></form>'
                    )
                    cards.append(
                        f'<div class="card"><h3>{_esc(d.get("kind"))} / {_esc(d.get("channel_key"))} '
                        f'<span class="badge">{_esc(d.get("validation_status"))}</span> '
                        f'<span class="badge">{_esc(d.get("status"))}</span></h3>'
                        f'<p class="meta"><strong>Subject:</strong> {_esc(d.get("subject_sanitized"))} | '
                        f'<strong>body_sha256:</strong> <code>{bsha}</code></p>'
                        f'<pre>{_esc(d.get("body_text"))}</pre>'
                        f'<p class="meta"><strong>Segments/Provenance:</strong> <code>{_esc(d.get("segments_json"))}</code></p>'
                        f'{man_btn}</div>'
                    )
                gen_form = (
                    '<div class="card"><h3>Draft Assistant</h3>'
                    '<p class="meta">Uses approved profile facts &amp; recorded interactions only. No CV, resume, or cover-letter kinds.</p>'
                    f'<form method="post" action="/drafts/generate">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<p><label>Kind <select name="kind"><option value="outreach">outreach</option><option value="follow_up">follow_up</option><option value="post">post</option></select></label> '
                    '<label>Channel <select name="channel_key"><option value="email">email</option><option value="linkedin">linkedin</option><option value="instagram">instagram</option></select></label> '
                    '<label>Subject / Title <input class="input-wide" type="text" name="subject" placeholder="Short subject or title"></label></p>'
                    '<p><label>Topic / Purpose (local-only, treated as untrusted data)<br><textarea name="topic" rows="3" placeholder="e.g. Follow up about our ML internship chat"></textarea></label></p>'
                    '<button class="primary" type="submit">Generate draft</button></form></div>'
                )
                jobs_card = state.draft_jobs_card_html("drafts", "/drafts")
                html_body = f'{gen_form}{jobs_card}<h2 class="section-title">Email &amp; Outreach Drafts</h2><p class="meta">Instagram posts are managed on <a href="/instagram">Instagram &rarr;</a>.</p>{"".join(cards) if cards else "<div class=\"card\"><p class=\"meta\">No email or outreach drafts yet.</p></div>"}'
                _send_html(self, 200, _page_shell("Drafts", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/calendar":
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                _, cal = state.broker_request("GET", "/v1/console/calendar")
                _, tdata = state.broker_request("GET", "/v1/console/tasks")
                tdata = tdata or {}
                today_str = str(tdata.get("today") or datetime.now(timezone.utc).strftime("%Y-%m-%d"))[:10]
                m_param = (qs.get("month") or [today_str[:7]])[0]
                try:
                    yr, mo = [int(x) for x in m_param.split("-", 1)]
                    if not (1 <= mo <= 12 and 2000 <= yr <= 2100):
                        raise ValueError()
                except Exception:
                    yr, mo = int(today_str[:4]), int(today_str[5:7])
                prev_yr, prev_mo = (yr - 1, 12) if mo == 1 else (yr, mo - 1)
                next_yr, next_mo = (yr + 1, 1) if mo == 12 else (yr, mo + 1)
                month_title = datetime(yr, mo, 1).strftime("%B %Y")

                events_by_day: dict[str, list[tuple[str, str]]] = {}
                for t in (tdata.get("tasks") or []):
                    dk = str(t.get("due_at") or "")[:10]
                    if dk:
                        events_by_day.setdefault(dk, []).append(("ev-task", str(t.get("title") or "Task")))
                for cm in (tdata.get("commitments") or []):
                    dk = str(cm.get("due_date") or "")[:10]
                    if dk:
                        events_by_day.setdefault(dk, []).append(("ev-comm", str(cm.get("title_sanitized") or "Follow-up")))
                for it in ((cal or {}).get("items") or []):
                    dk = str(it.get("planned_date") or "")[:10]
                    if dk:
                        events_by_day.setdefault(dk, []).append(("ev-post", f"{it.get('channel_key') or 'post'}: {it.get('subject_sanitized') or 'Draft'}"))

                _pycal.setfirstweekday(_pycal.SUNDAY)
                weeks = _pycal.monthcalendar(yr, mo)
                dow_html = "".join(f'<div>{d}</div>' for d in ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"))
                cell_parts: list[str] = []
                for wk in weeks:
                    for day_num in wk:
                        if day_num == 0:
                            cell_parts.append('<div class="cal-cell cal-day-empty"></div>')
                            continue
                        dk = f"{yr:04d}-{mo:02d}-{day_num:02d}"
                        evs = events_by_day.get(dk, [])
                        cls_extra = ""
                        if dk == today_str:
                            cls_extra += " cal-day-today"
                        if evs:
                            cls_extra += " cal-day-marked"
                        ev_html = "".join(f'<span class="cal-ev {ec}" title="{_esc(et)}">{_esc(et[:24])}</span>' for ec, et in evs[:4])
                        if len(evs) > 4:
                            ev_html += f'<span class="meta">+{len(evs) - 4} more</span>'
                        cell_parts.append(f'<div class="cal-cell{cls_extra}"><strong>{day_num}</strong>{ev_html}</div>')

                add_ev = (
                    '<div class="card"><h3>Add Event or Task</h3>'
                    f'<form method="post" action="/tasks/create"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="title" placeholder="Event title (e.g. Interview prep)" required> '
                    f'<input type="date" name="due_at" value="{_esc(today_str)}" required> '
                    '<select name="priority"><option value="medium">medium</option><option value="high">high</option><option value="low">low</option></select> '
                    '<input type="text" name="notes" placeholder="Notes (optional)"> '
                    '<button class="primary" type="submit">Add to Calendar</button></form></div>'
                )
                cal_card = (
                    '<div class="card">'
                    '<div class="cal-nav">'
                    f'<h2>{_esc(month_title)}</h2>'
                    '<div class="row">'
                    f'<a class="badge" href="/calendar?month={prev_yr:04d}-{prev_mo:02d}">&larr; Prev</a>'
                    f'<a class="badge peach" href="/calendar?month={today_str[:7]}">Today</a>'
                    f'<a class="badge" href="/calendar?month={next_yr:04d}-{next_mo:02d}">Next &rarr;</a>'
                    '</div></div>'
                    f'<div class="cal-dow">{dow_html}</div>'
                    f'<div class="cal-grid">{"".join(cell_parts)}</div>'
                    '<p class="meta mt-sm">Marked dates show: <span class="badge bad">Tasks</span> <span class="badge ok">Commitments</span> <span class="badge warn">Scheduled Posts</span></p>'
                    '</div>'
                )
                _send_html(self, 200, _page_shell("Calendar", add_ev + cal_card, csrf=csrf, banner_html=banner))
                return

            if path == "/workspace":
                _, gdata = state.broker_request("GET", "/v1/console/growth")
                _, adata = state.broker_request("GET", "/v1/console/automation")
                gdata = gdata or {}
                adata = adata or {}
                goals = gdata.get("goals") or []
                projects = gdata.get("projects") or []
                prios = adata.get("priorities") or []
                wfs = adata.get("workflows") or []
                ev = adata.get("evaluation") or {}
                sub = (
                    '<div class="subnav">'
                    '<a class="active" href="/workspace">Overview</a>'
                    '<a href="/growth">Growth Details</a>'
                    '<a href="/automation">Workflows &amp; Runs</a>'
                    '</div>'
                )
                g_rows = "".join(
                    f'<tr><td>{_esc(g.get("title"))}</td><td>{_esc(g.get("skill_area"))}</td><td>{_esc(g.get("current_level"))}/{_esc(g.get("target_level"))}</td><td><span class="badge">{_esc(g.get("status"))}</span></td></tr>'
                    for g in goals[:6]
                )
                p_rows = "".join(
                    f'<tr><td>{_esc(p.get("score"))}</td><td>{_esc(p.get("title"))}</td><td>{_esc(_fmt_date(p.get("due_at")))}</td></tr>'
                    for p in prios[:6]
                )
                body_html = (
                    f'{sub}'
                    '<div class="grid-2">'
                    '<div class="card"><h3>Growth Goals &amp; Projects</h3>'
                    f'<p class="meta">{len(goals)} goal(s) &middot; {len(projects)} project(s)</p>'
                    f'<table><thead><tr><th>Goal</th><th>Area</th><th>Level</th><th>Status</th></tr></thead><tbody>{g_rows or "<tr><td colspan=4>No goals yet.</td></tr>"}</tbody></table>'
                    '<p class="mt-sm"><a class="card-link" href="/growth">Manage Goals, Projects &amp; Reviews &rarr;</a></p></div>'
                    '<div class="card"><h3>Priorities &amp; Workflows</h3>'
                    f'<p class="meta">Tasks done: {_esc(ev.get("tasks_done", 0))}/{_esc(ev.get("tasks_total", 0))} &middot; {len(wfs)} workflow(s)</p>'
                    f'<table><thead><tr><th>Score</th><th>Task</th><th>Due</th></tr></thead><tbody>{p_rows or "<tr><td colspan=3>No open priorities.</td></tr>"}</tbody></table>'
                    '<p class="mt-sm"><a class="card-link" href="/automation">Manage Workflows &amp; Runs &rarr;</a></p></div>'
                    '</div>'
                )
                _send_html(self, 200, _page_shell("Growth & Automation", body_html, csrf=csrf, banner_html=banner))
                return

            if path == "/home":
                qstr = urllib.parse.urlparse(self.path).query
                _send_html(self, 200, _render_chat_workspace(state, csrf, banner, qstr), csp=CSP_ASSISTANT_HEADER)
                return

            if path == "/jobs":
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                st_f = (qs.get("status") or ["all"])[0]
                src_f = (qs.get("source") or ["all"])[0]
                fit_f = (qs.get("fit") or ["all"])[0]
                sort_f = (qs.get("sort") or ["fetched_at"])[0]
                qstr = urllib.parse.urlencode({"status": st_f, "source": src_f, "fit": fit_f, "sort": sort_f})
                _, jdata = state.broker_request("GET", f"/v1/console/jobs?{qstr}")
                jobs_list = (jdata or {}).get("jobs") or []
                sources = (jdata or {}).get("sources") or []
                src_opts = '<option value="all">All sources</option>' + "".join(
                    f'<option value="{_esc(s.get("source_key"))}"{" selected" if s.get("source_key") == src_f else ""}>{_esc(s.get("display_name"))}</option>'
                    for s in sources
                )
                sub_nav = (
                    '<div class="subnav">'
                    '<a class="active" href="/jobs">Jobs</a>'
                    '<a href="/opportunities">Opportunities</a>'
                    '<a href="/job-preferences">Preferences</a>'
                    '</div>'
                )
                ctrl = (
                    sub_nav +
                    '<div class="card">'
                    '<form method="get" action="/jobs">'
                    f'<select name="status"><option value="all">All statuses</option>'
                    + "".join(f'<option value="{x}"{" selected" if x == st_f else ""}>{x}</option>' for x in ("new", "saved", "interested", "applied", "interview", "rejected", "ignored", "expired"))
                    + '</select> '
                    f'<select name="source">{src_opts}</select> '
                    '<select name="fit">'
                    + "".join(f'<option value="{k}"{" selected" if k == fit_f else ""}>{lbl}</option>' for k, lbl in (("all", "All fit"), ("all_must_met", "All must-haves met"), ("missing_must", "Missing must-have"), ("unknown", "Has unknown")))
                    + '</select> '
                    '<select name="sort">'
                    + "".join(f'<option value="{k}"{" selected" if k == sort_f else ""}>{lbl}</option>' for k, lbl in (("fetched_at", "Newest fetched"), ("posted_at", "Posted date"), ("title", "Title"), ("company", "Company")))
                    + '</select> '
                    '<button class="primary" type="submit">Filter</button>'
                    '</form> '
                    f'<form class="inline" method="post" action="/jobs/refresh-from-mail"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button type="submit">Refresh from mail</button></form> '
                    '<a href="/job-preferences">Preferences</a>'
                    '<p class="meta">Posting links open externally with <code>rel="noopener noreferrer"</code>; CareerOS never fetches or auto-applies.</p>'
                    '</div>'
                )
                trs = []
                for j in jobs_list:
                    jid = _esc(j.get("job_id"))
                    fs = j.get("fit_summary") or {}
                    f_met = int(fs.get("met", 0) or 0)
                    f_miss = int(fs.get("missing", 0) or 0)
                    f_unk = int(fs.get("unknown", 0) or 0)
                    f_tot = f_met + f_miss + f_unk
                    if f_miss > 0:
                        fit_badge, fit_label = "bad", f"Missing {f_miss}"
                    elif f_met > 0 and f_unk == 0:
                        fit_badge, fit_label = "ok", f"Strong Fit ({f_met}/{f_tot})"
                    elif f_met > 0:
                        fit_badge, fit_label = "peach", f"Good Fit ({f_met} matched)"
                    else:
                        fit_badge, fit_label = "other", "Not Evaluated"
                    u = str(j.get("url_inert") or "")
                    link_html = f'<a href="{_esc(u)}" target="_blank" rel="noopener noreferrer">{_esc(u[:40])}</a>' if u.startswith("https://") else '<span class="meta">(none)</span>'
                    trs.append(
                        f'<tr><td><a href="/jobs/{jid}"><strong>{_esc(j.get("title"))}</strong></a><br><span class="meta">{_esc(j.get("company"))}</span></td>'
                        f'<td>{_esc(j.get("location"))}</td>'
                        f'<td><span class="badge">{_esc(j.get("source_key"))}</span></td>'
                        f'<td><span class="badge {fit_badge}">{_esc(fit_label)}</span></td>'
                        f'<td><span class="badge">{_esc(j.get("status"))}</span></td>'
                        f'<td>{link_html}</td></tr>'
                    )
                tbl = '<table><thead><tr><th>Role / Company</th><th>Location</th><th>Source</th><th>Fit</th><th>Status</th><th>Posting Link</th></tr></thead><tbody>' + ("".join(trs) if trs else '<tr><td colspan="6">No jobs yet.</td></tr>') + '</tbody></table>'
                _send_html(self, 200, _page_shell("Jobs", ctrl + tbl, csrf=csrf, banner_html=banner))
                return

            m_jd = re.fullmatch(r"/jobs/([0-9a-fA-F\-]{8,64})", path)
            if m_jd:
                st, jd = state.broker_request("GET", f"/v1/console/jobs/{m_jd.group(1)}")
                if st != 200:
                    _send_html(self, 404, _page_shell("Job Not Found", '<p class="error">Job not found.</p>', csrf=csrf, banner_html=banner))
                    return
                j = jd.get("job") or {}
                crits = jd.get("criteria") or []
                u = str(j.get("url_inert") or "")
                ext_link = f'<a href="{_esc(u)}" target="_blank" rel="noopener noreferrer">{_esc(u)}</a>' if u.startswith("https://") else "(no validated HTTPS link)"
                st_btns = "".join(
                    f'<option value="{x}"{" selected" if x == j.get("status") else ""}>{x}</option>'
                    for x in ("new", "saved", "interested", "applied", "interview", "rejected", "ignored")
                )
                c_rows = []
                for c in crits:
                    v = str(c.get("verdict") or "unknown")
                    if c.get("cited_fact_id"):
                        fkey = _esc(c.get("fact_key") or "profile")
                        raw_val = str(c.get("value_json") or "").strip().strip('"')
                        short_val = raw_val[:120] + ("…" if len(raw_val) > 120 else "")
                        cite = f'<strong>{fkey}</strong>: {_esc(short_val)}'
                    else:
                        cite = '<span class="meta">(no approved fact matched)</span>'
                    k_raw = str(c.get("kind") or "nice").lower()
                    k_lbl = "Required" if k_raw == "must" else "Preferred"
                    c_rows.append(
                        f'<tr><td><span class="badge">{k_lbl}</span></td>'
                        f'<td>{_esc(c.get("requirement_text"))}</td>'
                        f'<td>{_esc(c.get("evidence_snippet"))}</td>'
                        f'<td><span class="badge {_esc(v)}">{_esc(v)}</span></td>'
                        f'<td>{cite}</td></tr>'
                    )
                html_body = (
                    f'<div class="card"><h2>{_esc(j.get("title"))} - {_esc(j.get("company"))}</h2>'
                    f'<p class="meta">Location: {_esc(j.get("location"))} | Source: {_esc(j.get("source_key"))} | Posted: {_esc(_fmt_date(j.get("posted_at")))} | Trust: <span class="badge warn">untrusted</span></p>'
                    f'<p>Posting link (manual apply): {ext_link}</p>'
                    f'<form method="post" action="/jobs/{_esc(j.get("job_id"))}/status">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<select name="status">{st_btns}</select> '
                    '<button class="primary" type="submit">Update Status</button></form></div>'
                    '<div class="card"><h3>Criteria &amp; Fit Explanation</h3>'
                    '<table><thead><tr><th>Kind</th><th>Requirement</th><th>Evidence Snippet</th><th>Verdict</th><th>Cited Approved Fact</th></tr></thead>'
                    f'<tbody>{"".join(c_rows) if c_rows else "<tr><td colspan=5>No criteria extracted yet.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Sanitized Description</h3><pre>{_esc(j.get("description_text") or "(purged or empty)")}</pre></div>'
                )
                _send_html(self, 200, _page_shell("Job Details", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/job-preferences":
                _, pdata = state.broker_request("GET", "/v1/console/job-preferences")
                pdata = pdata or {}
                def _jcsv(k: str) -> str:
                    try:
                        return ", ".join(json.loads(pdata.get(k) or "[]"))
                    except Exception:
                        return ""
                rem_chk = " checked" if pdata.get("remote_ok", 1) else ""
                html_body = (
                    '<div class="subnav">'
                    '<a href="/jobs">Jobs</a>'
                    '<a href="/opportunities">Opportunities</a>'
                    '<a class="active" href="/job-preferences">Preferences</a>'
                    '</div>'
                    '<p class="meta"><a href="/jobs">&larr; Back to Jobs</a></p>'
                    '<div class="card"><h2>Job Preferences</h2>'
                    '<p class="meta">Only these keywords and locations are shared with enabled job sources.</p>'
                    f'<form method="post" action="/job-preferences">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<p><label>Roles (comma-separated)<br><input class="input-full" type="text" name="roles" value="{_esc(_jcsv("roles_json"))}"></label></p>'
                    f'<p><label>Keywords<br><input class="input-full" type="text" name="keywords" value="{_esc(_jcsv("keywords_json"))}"></label></p>'
                    f'<p><label>Locations<br><input class="input-full" type="text" name="locations" value="{_esc(_jcsv("locations_json"))}"></label></p>'
                    f'<p><label><input type="checkbox" name="remote_ok" value="1"{rem_chk}> Include remote roles</label></p>'
                    f'<p><label>Must-have skills<br><input class="input-full" type="text" name="must_have_skills" value="{_esc(_jcsv("must_have_skills_json"))}"></label></p>'
                    f'<p><label>Nice-to-have skills<br><input class="input-full" type="text" name="nice_to_have_skills" value="{_esc(_jcsv("nice_to_have_skills_json"))}"></label></p>'
                    f'<p><label>Exclusions<br><input class="input-full" type="text" name="exclusions" value="{_esc(_jcsv("exclusions_json"))}"></label></p>'
                    '<button class="primary" type="submit">Save Preferences</button></form></div>'
                )
                _send_html(self, 200, _page_shell("Job Preferences", html_body, csrf=csrf, banner_html=banner))
                return

            if path in ("/tasks", "/tasks/today", "/tasks/upcoming", "/tasks/overdue", "/tasks/calendar"):
                _, tdata = state.broker_request("GET", "/v1/console/tasks")
                tdata = tdata or {}
                today = str(tdata.get("today") or "")
                all_tasks = tdata.get("tasks") or []
                props = tdata.get("proposals") or []
                comms = tdata.get("commitments") or []
                sub_nav = (
                    '<div class="subnav">'
                    f'<a href="/tasks"{" class=\"active\"" if path == "/tasks" else ""}>All</a>'
                    f'<a href="/tasks/today"{" class=\"active\"" if path == "/tasks/today" else ""}>Today</a>'
                    f'<a href="/tasks/upcoming"{" class=\"active\"" if path == "/tasks/upcoming" else ""}>Upcoming</a>'
                    f'<a href="/tasks/overdue"{" class=\"active\"" if path == "/tasks/overdue" else ""}>Overdue</a>'
                    f'<a href="/tasks/calendar"{" class=\"active\"" if path == "/tasks/calendar" else ""}>Month Calendar</a>'
                    '</div>'
                )
                filtered = all_tasks
                if path == "/tasks/today":
                    filtered = [t for t in all_tasks if t.get("status") == "open" and str(t.get("due_at") or "").startswith(today)]
                elif path == "/tasks/upcoming":
                    filtered = [t for t in all_tasks if t.get("status") == "open" and str(t.get("due_at") or "") > today]
                elif path == "/tasks/overdue":
                    filtered = [t for t in all_tasks if t.get("status") == "open" and t.get("due_at") and str(t.get("due_at"))[:10] < today]

                add_form = (
                    '<div class="card"><h3>Add Task</h3>'
                    f'<form method="post" action="/tasks/create">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="title" placeholder="Task title" required> '
                    '<input type="date" name="due_at"> '
                    '<select name="priority"><option value="medium">medium</option><option value="high">high</option><option value="low">low</option></select> '
                    '<input type="text" name="notes" placeholder="Notes (optional)"> '
                    '<button class="primary" type="submit">Add</button></form></div>'
                )
                body_content = ""
                if path == "/tasks/calendar":
                    today_s = today if (len(today) == 10 and today[4] == "-") else datetime.now(timezone.utc).strftime("%Y-%m-%d")
                    yr, mo = int(today_s[:4]), int(today_s[5:7])
                    by_day: dict[str, list[tuple[str, str]]] = {}
                    for t in all_tasks:
                        dkey = str(t.get("due_at") or "")[:10]
                        if dkey:
                            by_day.setdefault(dkey, []).append(("ev-task", str(t.get("title") or "")))
                    for cm in comms:
                        dkey = str(cm.get("due_date") or "")[:10]
                        if dkey:
                            by_day.setdefault(dkey, []).append(("ev-comm", str(cm.get("title_sanitized") or "")))
                    _pycal.setfirstweekday(_pycal.SUNDAY)
                    dow_h = "".join(f'<div>{d}</div>' for d in ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"))
                    cells = []
                    for wk in _pycal.monthcalendar(yr, mo):
                        for day_num in wk:
                            if day_num == 0:
                                cells.append('<div class="cal-cell cal-day-empty"></div>')
                                continue
                            dk = f"{yr:04d}-{mo:02d}-{day_num:02d}"
                            evs = by_day.get(dk, [])
                            cextra = (" cal-day-today" if dk == today_s else "") + (" cal-day-marked" if evs else "")
                            items_html = "".join(f'<span class="cal-ev {ec}" title="{_esc(et)}">{_esc(et[:24])}</span>' for ec, et in evs[:4])
                            cells.append(f'<div class="cal-cell{cextra}"><strong>{day_num}</strong>{items_html}</div>')
                    mtitle = datetime(yr, mo, 1).strftime("%B %Y")
                    body_content = f'<div class="card"><h3>{_esc(mtitle)}</h3><div class="cal-dow">{dow_h}</div><div class="cal-grid">{"".join(cells)}</div></div>'
                else:
                    trs = []
                    for t in filtered:
                        tid = _esc(t.get("task_id"))
                        cur_p = str(t.get("priority") or "medium")
                        cur_due = str(t.get("due_at") or "")[:10]
                        btn = (
                            f'<form class="inline" method="post" action="/tasks/{tid}/update"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="status" value="done"><button class="approve" type="submit">Complete</button></form>'
                            if t.get("status") == "open" else ""
                        )
                        edit_box = (
                            f'<details class="edit-box"><summary>Edit</summary>'
                            f'<form class="edit-form" method="post" action="/tasks/{tid}/update">'
                            f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                            f'<p><input class="input-full" type="text" name="title" value="{_esc(t.get("title") or "")}" required></p>'
                            f'<p><input type="date" name="due_at" value="{_esc(cur_due)}"> '
                            f'<select name="priority">'
                            f'<option value="low"{" selected" if cur_p=="low" else ""}>low</option>'
                            f'<option value="medium"{" selected" if cur_p=="medium" else ""}>medium</option>'
                            f'<option value="high"{" selected" if cur_p=="high" else ""}>high</option></select></p>'
                            f'<p><input class="input-full" type="text" name="notes" value="{_esc(t.get("notes") or "")}" placeholder="Notes"></p>'
                            '<button class="primary" type="submit">Save</button></form></details>'
                        )
                        p_cls = cur_p if cur_p in ("low", "medium", "high") else "medium"
                        s_cls = "ok" if t.get("status") == "done" else "other"
                        trs.append(
                            f'<tr><td><strong>{_esc(t.get("title"))}</strong><br><span class="meta">{_esc(t.get("notes"))}</span></td>'
                            f'<td>{_esc(_fmt_date(t.get("due_at")))}</td>'
                            f'<td><span class="badge {p_cls}">{_esc(cur_p)}</span></td>'
                            f'<td><span class="badge {s_cls}">{_esc(t.get("status"))}</span></td>'
                            f'<td>{edit_box}{btn}<form class="inline" method="post" action="/tasks/{tid}/delete"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button class="reject" type="submit">Delete</button></form></td></tr>'
                        )
                    body_content = '<table><thead><tr><th>Task</th><th>Due</th><th>Priority</th><th>Status</th><th>Actions</th></tr></thead><tbody>' + ("".join(trs) if trs else '<tr><td colspan="5">No tasks in this view.</td></tr>') + '</tbody></table>'

                prop_html = ""
                if props:
                    prows = []
                    for p in props:
                        pid = _esc(p.get("proposal_id"))
                        prows.append(
                            f'<tr><td>{_esc(p.get("title"))}</td><td>{_esc(p.get("due_at"))}</td><td>{_esc(p.get("priority"))}</td>'
                            f'<td><form class="inline" method="post" action="/task-proposals/{pid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="approved"><button class="approve" type="submit">Approve</button></form>'
                            f'<form class="inline" method="post" action="/task-proposals/{pid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="rejected"><button class="reject" type="submit">Reject</button></form></td></tr>'
                        )
                    prop_html = '<div class="card"><h3>Pending Task Proposals (from Hermes)</h3><table><thead><tr><th>Title</th><th>Due</th><th>Priority</th><th>Decision</th></tr></thead><tbody>' + "".join(prows) + '</tbody></table></div>'

                comm_html = ""
                if comms:
                    crows = []
                    for c in comms:
                        cid = _esc(c.get("commitment_id"))
                        cbtns = ""
                        if c.get("status") == "candidate":
                            cbtns = f'<form class="inline" method="post" action="/commitments/{cid}/decide"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="decision" value="confirm"><button class="approve" type="submit">Confirm</button></form>'
                        crows.append(f'<tr><td>{_esc(c.get("title_sanitized"))}</td><td>{_esc(_fmt_date(c.get("due_date")))}</td><td><span class="badge {"candidate" if c.get("status") == "candidate" else "ok"}">{_esc(c.get("status"))}</span></td><td>{cbtns}</td></tr>')
                    comm_html = '<div class="card"><h3>Commitments</h3><table><thead><tr><th>Title</th><th>Due</th><th>Status</th><th>Action</th></tr></thead><tbody>' + "".join(crows) + '</tbody></table></div>'

                _send_html(self, 200, _page_shell("Tasks", sub_nav + add_form + prop_html + body_content + comm_html, csrf=csrf, banner_html=banner))
                return

            if path == "/assistant":
                qstr = urllib.parse.urlparse(self.path).query
                _send_html(self, 200, _render_chat_workspace(state, csrf, banner, qstr), csp=CSP_ASSISTANT_HEADER)
                return

            if path == "/instagram":
                _, ig = state.broker_request("GET", "/v1/console/instagram")
                ig = ig or {}
                conn_info = ig.get("connection") or {}
                mode = str(ig.get("mode") or "mock")
                ks_on = bool(ig.get("kill_switch_on", False))
                drafts = ig.get("drafts") or []
                pub_manual = ig.get("published_manual") or []
                ideas = ig.get("ideas") or []
                hsets = ig.get("hashtag_sets") or []

                idea_rows = "".join(
                    f'<tr><td><strong>{_esc(it.get("title"))}</strong><br><span class="meta">{_esc(it.get("hook"))}</span></td>'
                    f'<td><span class="badge">{_esc(it.get("category"))}</span></td>'
                    f'<td><form class="inline" method="post" action="/instagram/ideas/{_esc(it.get("id"))}/delete">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<button type="submit">Remove</button></form></td></tr>'
                    for it in ideas
                )
                hset_rows = "".join(
                    f'<tr><td><strong>{_esc(hs.get("name"))}</strong></td>'
                    f'<td><span class="meta">{_esc(" ".join(hs.get("tags") or []))}</span></td>'
                    f'<td><form class="inline" method="post" action="/instagram/hashtags/{_esc(hs.get("id"))}/delete">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<button type="submit">Remove</button></form></td></tr>'
                    for hs in hsets
                )
                cal_items = [d for d in drafts if d.get("planned_date")]
                cal_items.sort(key=lambda x: str(x.get("planned_date") or ""))
                cal_rows = "".join(
                    f'<tr><td>{_esc(d.get("planned_date"))}</td>'
                    f'<td><a href="/instagram/drafts/{_esc(d.get("draft_id"))}/pack"><strong>{_esc(d.get("subject_sanitized"))}</strong></a></td>'
                    f'<td><span class="badge">{_esc(d.get("status"))}</span></td></tr>'
                    for d in cal_items
                )
                drows = []
                for d in drafts:
                    did = _esc(d.get("draft_id"))
                    aid = _esc(d.get("action_id") or "")
                    meta = d.get("meta") or {}
                    chk = meta.get("checklist") or {}
                    tags_preview = " ".join(meta.get("hashtags") or [])
                    chk_ok = bool(chk.get("ok", True))
                    chk_badge = '<span class="badge ok">Checklist OK</span>' if chk_ok else '<span class="badge warn">Check warnings</span>'
                    appr_st = str(d.get("approval_status") or "pending_approval")
                    appr_badge = f'<span class="badge {"ok" if appr_st == "approved" else "warn"}">{_esc(appr_st)}</span>'
                    drows.append(
                        f'<tr><td><a href="/instagram/drafts/{did}/pack"><strong>{_esc(d.get("subject_sanitized"))}</strong></a>'
                        f'<br><span class="meta">{_esc((d.get("body_text") or "")[:95])}</span>'
                        f'{"<br><span class=\"meta\">" + _esc(tags_preview[:80]) + "</span>" if tags_preview else ""}</td>'
                        f'<td>{_esc(_fmt_date(d.get("planned_date") or d.get("schedule_not_before") or "") if (d.get("planned_date") or d.get("schedule_not_before")) else "-")}</td>'
                        f'<td><span class="badge">{_esc(d.get("status"))}</span> {appr_badge}<br>{chk_badge}</td>'
                        f'<td><a href="/instagram/drafts/{did}/pack">Open Post Pack</a>'
                        f'{"<br><a href=\"/approvals\">Review (" + aid[:8] + ")</a>" if aid and appr_st == "pending_approval" else ""}</td></tr>'
                    )
                pub_rows = []
                for pp in pub_manual:
                    purl = str(pp.get("posted_url") or "")
                    url_cell = f'<a href="{_esc(purl)}" target="_blank" rel="noopener noreferrer">{_esc(purl[:48])}</a>' if purl.startswith("https://") else '<span class="meta">(none)</span>'
                    pub_rows.append(
                        f'<tr><td><a href="/instagram/drafts/{_esc(pp.get("draft_id"))}/pack"><strong>{_esc(pp.get("title"))}</strong></a></td>'
                        f'<td>{_esc(_fmt_date(pp.get("posted_date")))}</td>'
                        f'<td>{url_cell}</td></tr>'
                    )

                exp_banner = ""
                conn_status = str(conn_info.get("status") or "manual_mode_no_api")
                last_err = str(conn_info.get("last_error_redacted") or "")
                last_chk = str(conn_info.get("last_checked_at") or "")
                adapter_cfg = bool(ig.get("ig_adapter_configured", False))
                recent_execs = ig.get("recent_executions") or []
                exec_rows = "".join(
                    f'<tr><td><code>{_esc(str(ex.get("execution_id") or "")[:8])}</code></td>'
                    f'<td><span class="badge {"ok" if ex.get("state") == "succeeded" else ("warn" if ex.get("state") in ("executing", "uncertain") else "bad")}">{_esc(ex.get("state"))}</span></td>'
                    f'<td>{_esc(ex.get("external_ref") or "-")}</td>'
                    f'<td>{_esc(ex.get("last_error") or "-")}</td>'
                    f'<td>{_esc(_fmt_date(ex.get("finished_at") or ex.get("started_at")))}</td></tr>'
                    for ex in recent_execs
                )
                if conn_status == "token_expired":
                    exp_banner = '<div class="banner-alert"><strong>Instagram token expired:</strong> Re-run <code>scripts/instagram-oauth-setup.ps1</code> locally to refresh credentials.</div>'
                elif "expiring" in conn_status or "expiring" in last_err.lower():
                    exp_banner = f'<div class="banner-warn"><strong>Token expiry warning:</strong> {_esc(last_err or conn_status)}</div>'
                ig_jobs_card = state.draft_jobs_card_html("instagram", "/instagram")
                html_body = (
                    f'{exp_banner}'
                    f'{ig_jobs_card}'
                    '<div class="card">'
                    '<div class="row-between">'
                    '<div><h2>Instagram</h2>'
                    f'<p class="meta">Publishing: <span class="badge {"ok" if mode == "real" else "peach"}">{"API Live" if mode == "real" else "Manual"}</span> '
                    f'Auto-publish: <span class="badge {"ok" if ks_on else "bad"}">{"ON" if ks_on else "OFF"}</span> '
                    f'Adapter: <span class="badge {"ok" if adapter_cfg else "warn"}">{"Ready" if adapter_cfg else "Disconnected"}</span> '
                    f'Last checked: <strong>{_esc(_fmt_date(last_chk) if last_chk else "never")}</strong></p>'
                    f'{"<p class=\"meta\">Note: " + _esc(last_err) + "</p>" if last_err else ""}</div>'
                    f'<div class="row"><form class="inline" method="post" action="/instagram/check"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><button type="submit">Check Connection</button></form>'
                    '<a class="card-link" href="/settings">Settings &rarr;</a></div></div>'
                    '</div>'

                    '<div class="card"><h3>New Post Draft</h3>'
                    '<p class="meta">Every draft goes through approval. Upload a <strong>JPEG</strong> (max 8 MB) from your computer to auto-publish via your GitHub Pages repo after approval (auto-deleted right after publish). PNG/video uploads prepare a <strong>Manual Post Pack</strong>. <em>Instagram API does not support text-only posts.</em></p>'
                    f'<form method="post" action="/instagram/drafts" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<p><label>Title<br><input class="input-full" type="text" name="title" placeholder="Short working title" required></label></p>'
                    '<p><label>Caption (max 2,200 chars)<br><textarea name="caption" rows="4" placeholder="Write caption here..." required></textarea></label></p>'
                    '<p><label>Hashtags (space or comma separated, max 30)<br><input class="input-full" type="text" name="hashtags" placeholder="#localfirst #engineering"></label></p>'
                    '<p><label>Upload Photo or Video from Computer (JPEG, PNG, MP4, MOV &middot; max 15 MB &middot; auto-hashes for Manual Post Pack)<br>'
                    '<input class="input-full" type="file" name="media_file" accept="image/jpeg,image/png,video/mp4,video/quicktime,.jpg,.jpeg,.png,.mp4,.mov"></label></p>'
                    '<p><label>Or Public HTTPS Image URL (required for automated API publish)<br><input class="input-full" type="url" name="media_url" placeholder="https://... (JPEG only for API publish)"></label></p>'
                    '<details class="mt-sm"><summary class="meta">Schedule, fact check &amp; manual media details (optional)</summary>'
                    '<div class="mt-sm">'
                    '<p><label>Optional Factual Claim About You (checked against approved facts)<br><input class="input-full" type="text" name="factual_claim" placeholder="Leave blank if caption makes no personal factual claim"></label></p>'
                    '<p><label>Planned Date <input type="date" name="planned_date"></label> '
                    '<label>Window Start <input type="text" name="schedule_not_before" placeholder="2026-12-24T09:00:00Z"></label> '
                    '<label>Window End <input type="text" name="schedule_not_after" placeholder="2026-12-24T12:00:00Z"></label></p>'
                    '<p><label>Filename <input type="text" name="media_filename" placeholder="cover-01.jpg"></label> '
                    '<label>MIME <select name="media_mime"><option value="">(auto)</option><option value="image/jpeg">image/jpeg</option><option value="image/png">image/png</option><option value="video/mp4">video/mp4</option><option value="video/quicktime">video/quicktime</option></select></label> '
                    '<label>Width (px) <input type="number" name="media_width" min="0" value="0"></label> '
                    '<label>Height (px) <input type="number" name="media_height" min="0" value="0"></label> '
                    '<label>Size (bytes) <input type="number" name="media_size_bytes" min="0" value="0"></label></p>'
                    '<p><label>Media SHA-256 (optional 64-hex)<br><input class="input-full" type="text" name="media_sha256" placeholder="Auto-computed when you upload a file above"></label></p>'
                    '<p><label>Alt Text (recommended for accessibility)<br><input class="input-full" type="text" name="alt_text" placeholder="Concise description of the image or video"></label></p>'
                    '</div></details>'
                    '<p class="mt-md"><button class="primary" type="submit">Submit for Approval</button></p></form></div>'

                    '<div class="card"><h3>Drafts &amp; Review Queue</h3>'
                    '<table><thead><tr><th>Title / Caption</th><th>Planned</th><th>Status &amp; Checklist</th><th>Actions</th></tr></thead>'
                    f'<tbody>{"".join(drows) if drows else "<tr><td colspan=4>No Instagram drafts yet.</td></tr>"}</tbody></table></div>'
                    + (
                        '<div class="card"><h3>Recent Automated Publish Runs</h3>'
                        '<table><thead><tr><th>Exec</th><th>State</th><th>Media Ref</th><th>Error</th><th>Time</th></tr></thead>'
                        f'<tbody>{exec_rows or "<tr><td colspan=5>No automated publish runs recorded yet.</td></tr>"}</tbody></table></div>'
                        if (mode == "real" or recent_execs) else ""
                    )
                    +
                    '<details class="card"><summary><strong>Ideas, Hashtag Sets &amp; AI Caption Helper</strong></summary>'
                    '<div class="mt-md">'
                    '<h3>Generate Caption with Local Model</h3>'
                    '<p class="meta">Uses approved profile facts only. No CV or cover-letter text.</p>'
                    f'<form method="post" action="/instagram/generate-draft"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<p><label>Title <input class="input-wide" type="text" name="subject" placeholder="Post title"></label></p>'
                    '<p><label>Topic / Prompt (untrusted local input)<br><textarea name="topic" rows="2" placeholder="Describe the post topic"></textarea></label></p>'
                    '<button class="primary" type="submit">Generate draft</button></form>'
                    '<div class="grid-2 mt-md">'
                    '<div><h3>Content Ideas</h3>'
                    f'<form method="post" action="/instagram/ideas"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input class="input-full" type="text" name="title" placeholder="Idea title" required>'
                    '<input class="input-full" type="text" name="hook" placeholder="Opening hook or angle (optional)">'
                    '<select name="category"><option value="build_note">build_note</option><option value="lesson">lesson</option><option value="reflection">reflection</option><option value="milestone">milestone</option></select> '
                    '<button class="primary" type="submit">Save Idea</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Idea</th><th>Type</th><th>Action</th></tr></thead><tbody>{idea_rows or "<tr><td colspan=3>No ideas saved yet.</td></tr>"}</tbody></table></div>'
                    '<div><h3>Hashtag Sets</h3>'
                    '<p class="meta">Max 30 unique tags per post.</p>'
                    f'<form method="post" action="/instagram/hashtags"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input class="input-full" type="text" name="name" placeholder="Set name (e.g. systems-dev)" required>'
                    '<textarea name="tags" rows="2" placeholder="#systems #localfirst #engineering" required></textarea>'
                    '<button class="primary" type="submit">Save Hashtag Set</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Set</th><th>Tags</th><th>Action</th></tr></thead><tbody>{hset_rows or "<tr><td colspan=3>No hashtag sets yet.</td></tr>"}</tbody></table></div>'
                    '</div>'
                    '<div class="mt-md"><h3>Planned Calendar</h3>'
                    f'<table><thead><tr><th>Date</th><th>Post</th><th>Status</th></tr></thead><tbody>{cal_rows or "<tr><td colspan=3>No planned dates yet.</td></tr>"}</tbody></table></div>'
                    '<div class="mt-md"><h3>Manually Published Posts</h3>'
                    '<table><thead><tr><th>Post</th><th>Posted Date</th><th>Post URL</th></tr></thead>'
                    f'<tbody>{"".join(pub_rows) if pub_rows else "<tr><td colspan=3>No manually published posts recorded yet.</td></tr>"}</tbody></table></div>'
                    '</div></details>'
                )
                _send_html(self, 200, _page_shell("Instagram", html_body, csrf=csrf, banner_html=banner))
                return

            m_igpk_txt = re.fullmatch(r"/instagram/drafts/([0-9a-fA-F\-]{8,64})/pack\.txt", path)
            if m_igpk_txt:
                did = m_igpk_txt.group(1)
                st_p, pk = state.broker_request("GET", f"/v1/console/instagram/drafts/{did}/pack")
                if st_p != 200 or not isinstance(pk, dict):
                    _send_json(self, st_p, pk if isinstance(pk, dict) else {"error": "Not found."})
                    return
                raw_txt = str(pk.get("text") or "").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="post-pack-{did[:8]}.txt"')
                self.send_header("Content-Length", str(len(raw_txt)))
                _send_security_headers(self)
                self.end_headers()
                self.wfile.write(raw_txt)
                return

            m_igpk = re.fullmatch(r"/instagram/drafts/([0-9a-fA-F\-]{8,64})/pack", path)
            if m_igpk:
                did_raw = m_igpk.group(1)
                st_p, pk = state.broker_request("GET", f"/v1/console/instagram/drafts/{did_raw}/pack")
                if st_p != 200 or not isinstance(pk, dict):
                    _send_html(self, 404, _page_shell("Post Pack", '<div class="card"><p class="error">Instagram draft not found.</p><a href="/instagram">&larr; Back to Instagram</a></div>', csrf=csrf, banner_html=banner))
                    return
                did = _esc(pk.get("draft_id") or did_raw)
                ready = bool(pk.get("ready"))
                chk = pk.get("checklist") or {}
                chk_rows = "".join(
                    f'<tr><td>{_esc(c.get("name"))}</td>'
                    f'<td><span class="badge {"ok" if c.get("ok") else ("warn" if not c.get("required") else "bad")}">{"PASS" if c.get("ok") else ("WARN" if not c.get("required") else "FAIL")}</span></td>'
                    f'<td>{_esc(c.get("detail"))}</td></tr>'
                    for c in (chk.get("checks") or [])
                )
                purl = str(pk.get("posted_url") or "")
                purl_html = f'<a href="{_esc(purl)}" target="_blank" rel="noopener noreferrer">{_esc(purl)}</a>' if purl.startswith("https://") else '<span class="meta">(none)</span>'
                mark_section = (
                    f'<form method="post" action="/instagram/drafts/{did}/mark-posted">'
                    f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<p><label>Posted Date <input type="date" name="posted_date" value="{_esc(pk.get("posted_date") or pk.get("planned_date") or "")}"></label> '
                    f'<label>Instagram Post URL (optional https://) <input class="input-wide" type="url" name="posted_url" value="{_esc(purl)}" placeholder="https://www.instagram.com/p/..."></label></p>'
                    '<button class="approve" type="submit">Mark Posted Manually</button></form>'
                    if ready else
                    '<div class="banner-warn"><strong>Approval required:</strong> This draft is not approved yet. Review and approve it on <a href="/approvals">Approvals</a> before marking it posted manually.</div>'
                )
                body_html = (
                    '<div class="card"><h3>Post Pack</h3>'
                    f'<p class="meta"><a href="/instagram">&larr; Instagram Studio</a> | <a href="/instagram/drafts/{did}/pack.txt">Download Plain-Text Post Pack (.txt)</a></p>'
                    f'<h2>{_esc(pk.get("title"))} <span class="badge {"ok" if ready else "warn"}">{"Ready for manual post" if ready else "Awaiting approval"}</span></h2>'
                    f'<p class="meta">Planned date: <strong>{_esc(pk.get("planned_date") or "(unscheduled)")}</strong> | Status: <span class="badge">{_esc(pk.get("status"))}</span> | Approval: <span class="badge">{_esc(pk.get("approval_status"))}</span></p>'
                    f'<p class="meta">Caption SHA-256: <code>{_esc(pk.get("caption_sha256"))}</code></p>'
                    f'<label>Caption (read-only; copy manually)<textarea rows="6" readonly>{_esc(pk.get("caption"))}</textarea></label>'
                    f'<p class="mt-sm"><strong>Hashtags:</strong> <span class="meta">{_esc(pk.get("hashtags_text") or "(none)")}</span></p></div>'
                    '<div class="card"><h3>User-Prepared Media Reference</h3>'
                    f'<p class="meta">File: <code>{_esc(pk.get("media_filename") or "(not set)")}</code> | MIME: <code>{_esc(pk.get("media_mime") or "-")}</code> | Dimensions: <strong>{_esc(pk.get("media_width") or 0)}x{_esc(pk.get("media_height") or 0)}</strong> | Size: <strong>{_esc(pk.get("media_size_bytes") or 0)} B</strong></p>'
                    f'<p class="meta">SHA-256: <code>{_esc(pk.get("media_sha256") or "(not set)")}</code></p>'
                    f'<p class="meta">Alt text: {_esc(pk.get("alt_text") or "(not set)")}</p></div>'
                    '<div class="card"><h3>Post Checklist</h3>'
                    f'<table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead><tbody>{chk_rows or "<tr><td colspan=3>No checklist recorded.</td></tr>"}</tbody></table></div>'
                    '<div class="card"><h3>Manual Publishing Tracker</h3>'
                    f'{mark_section}'
                    f'<p class="meta mt-sm">Recorded posted date: <strong>{_esc(pk.get("posted_date") or "(not posted yet)")}</strong> | URL: {purl_html}</p></div>'
                )
                _send_html(self, 200, _page_shell("Post Pack", body_html, csrf=csrf, banner_html=banner))
                return

            if path == "/settings":
                _, s = state.broker_request("GET", "/v1/console/settings")
                s = s or {}
                def _chk(key: str) -> str:
                    return " checked" if s.get(key) else ""
                ig_mode = str(s.get("instagram_mode") or "mock")
                html_body = (
                    '<div class="card"><h2>Settings &amp; Kill Switches</h2>'
                    f'<form method="post" action="/settings/save"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<h3>Adapter Feature Flags &amp; Kill Switches</h3>'
                    f'<p><label><input type="checkbox" name="publish_enabled_instagram" value="1"{_chk("publish_enabled_instagram")}> Enable Instagram auto-publish</label> '
                    f'| Mode: <select name="instagram_mode"><option value="mock"{" selected" if ig_mode=="mock" else ""}>Test mode</option><option value="real"{" selected" if ig_mode=="real" else ""}>Live mode</option></select></p>'
                    f'<p><label><input type="checkbox" name="publish_enabled_linkedin" value="1"{_chk("publish_enabled_linkedin")}> Enable LinkedIn auto-publish</label></p>'
                    f'<p><label><input type="checkbox" name="jobs_fetcher_enabled" value="1"{_chk("jobs_fetcher_enabled")}> Enable jobs fetcher</label></p>'
                    f'<p><label><input type="checkbox" name="linkedin_reader_enabled" value="1"{_chk("linkedin_reader_enabled")}> Enable optional LinkedIn dummy-account reader</label></p>'
                    '<h3>Productivity &amp; Assistant</h3>'
                    f'<p>Quiet hours: <input type="time" name="quiet_hours_start" value="{_esc(s.get("quiet_hours_start","22:00"))}"> to <input type="time" name="quiet_hours_end" value="{_esc(s.get("quiet_hours_end","07:00"))}"></p>'
                    f'<p>Daily briefing time: <input type="time" name="daily_briefing_time" value="{_esc(s.get("daily_briefing_time","08:30"))}"></p>'
                    f'<p>Assistant model: <input type="text" name="chat_model" value="{_esc(s.get("chat_model","qwen3.5:4b"))}"> | Retention (days): <input type="number" name="chat_retention_days" min="1" max="90" value="{_esc(s.get("chat_retention_days",7))}"></p>'
                    '<button class="primary" type="submit">Save Settings</button></form></div>'
                    '<div class="card"><h3>Outbound Caps (Display Only - Enforced in Broker Code)</h3>'
                    f'<p><code>send_email</code> daily cap: <strong>{_esc(s.get("send_email_daily_cap",25))}/day</strong> | Cooldown: <strong>{_esc(s.get("send_email_cooldown_days",3))} days</strong> | Hard ceiling: <strong>{_esc(s.get("send_email_hard_ceiling",100))}/day</strong></p>'
                    f'<p><code>publish_post</code> daily cap: <strong>{_esc(s.get("publish_post_daily_cap",10))}/day</strong> | Hard ceiling: <strong>{_esc(s.get("publish_post_hard_ceiling",25))}/day</strong></p></div>'
                )
                _send_html(self, 200, _page_shell("Settings", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/monitor":
                _, mdata = state.broker_request("GET", "/v1/console/monitor")
                sigs = (mdata or {}).get("signals") or []
                srows = []
                for sg in sigs:
                    sid = _esc(sg.get("signal_id"))
                    srows.append(
                        f'<tr><td><span class="badge">{_esc(sg.get("category"))}</span></td>'
                        f'<td>{_esc(sg.get("title_sanitized"))}</td>'
                        f'<td>{_esc(sg.get("company_sanitized"))}</td>'
                        f'<td>{_esc(sg.get("deadline_date") or "-")}</td>'
                        f'<td><span class="badge">{_esc(sg.get("status"))}</span></td>'
                        f'<td><form class="inline" method="post" action="/monitor/{sid}/status"><input type="hidden" name="csrf_token" value="{_esc(csrf)}"><input type="hidden" name="status" value="dismissed"><button type="submit">Dismiss</button></form></td></tr>'
                    )
                html_body = (
                    '<div class="card"><h2>Gmail Monitor (Read-Only)</h2>'
                    '<p class="meta">Zero Gmail writes/labels/replies. Recruiter replies and deadlines create Part 3 commitment proposals only.</p>'
                    '<table><thead><tr><th>Category</th><th>Title</th><th>Company</th><th>Deadline</th><th>Status</th><th>Action</th></tr></thead>'
                    f'<tbody>{"".join(srows) if srows else "<tr><td colspan=6>No signals yet.</td></tr>"}</tbody></table></div>'
                )
                _send_html(self, 200, _page_shell("Monitor", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/ask":
                html_body = (
                    '<div class="card"><h3>Ask CareerOS</h3>'
                    '<p class="meta">Answers strictly from your approved facts, jobs, signals, and notes.</p>'
                    f'<form method="post" action="/ask"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input class="input-wide" type="text" name="question" placeholder="Ask a grounded question..." required> '
                    '<button class="primary" type="submit">Ask</button></form></div>'
                )
                _send_html(self, 200, _page_shell("Ask", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/opportunities":
                _, odata = state.broker_request("GET", "/v1/console/opportunities")
                opps = (odata or {}).get("opportunities") or []
                summ = (odata or {}).get("summary") or {}
                orows = []
                for o in opps:
                    jid = _esc(o.get("job_id"))
                    blk = '<span class="badge bad">MISSING MUST</span>' if o.get("blocked_by_missing_must") else ""
                    orows.append(
                        f'<tr><td><span class="badge">{_esc(o.get("opportunity_type"))}</span></td>'
                        f'<td><a href="/opportunities/{jid}"><strong>{_esc(o.get("title"))}</strong></a>'
                        f' <span class="meta">[<a href="/jobs/{jid}">fit</a>]</span><br>'
                        f'<span class="meta">{_esc(o.get("company"))}'
                        f'{" | " + _esc(o.get("institution_or_lab")) if o.get("institution_or_lab") else ""}</span></td>'
                        f'<td>{_esc(o.get("deadline_at") or "-")}</td>'
                        f'<td><strong>{_esc(o.get("total_score") if o.get("total_score") is not None else "-")}</strong> {blk}</td>'
                        f'<td><span class="badge">{_esc(o.get("status"))}</span></td></tr>'
                    )
                html_body = (
                    '<div class="subnav">'
                    '<a href="/jobs">Jobs</a>'
                    '<a class="active" href="/opportunities">Opportunities</a>'
                    '<a href="/job-preferences">Preferences</a>'
                    '</div>'
                    '<p class="meta"><a href="/jobs">&larr; Back to Jobs</a></p>'
                    '<div class="card"><h2>Opportunities</h2>'
                    '<p class="meta">Deterministic scoring capped at 49.0 when any must-have is missing. Manual apply only; no CV/cover-letter generation. Click a title to manage checklist, submitted-material refs, and outcomes.</p>'
                    f'<p class="meta">Outcomes summary: {_esc(json.dumps(summ.get("outcomes") or {}))}</p>'
                    f'<form method="post" action="/opportunities/create"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<select name="opportunity_type"><option value="job">job</option><option value="internship">internship</option><option value="fellowship">fellowship</option><option value="research_position">research_position</option></select> '
                    '<input type="text" name="title" placeholder="Title" required> '
                    '<input type="text" name="company" placeholder="Org / Lab / Company" required> '
                    '<input type="text" name="institution_or_lab" placeholder="Institution / Lab (opt)"> '
                    '<input type="text" name="funding_or_stipend" placeholder="Funding / Stipend (opt)"> '
                    '<input type="date" name="deadline_at"> '
                    '<button class="primary" type="submit">Add Opportunity</button></form></div>'
                    '<table><thead><tr><th>Type</th><th>Title / Org</th><th>Deadline</th><th>Score</th><th>Status</th></tr></thead>'
                    f'<tbody>{"".join(orows) if orows else "<tr><td colspan=5>No opportunities yet.</td></tr>"}</tbody></table>'
                )
                _send_html(self, 200, _page_shell("Opportunities", html_body, csrf=csrf, banner_html=banner))
                return

            m_opd = re.fullmatch(r"/opportunities/([0-9a-fA-F\-]{8,64})", path)
            if m_opd:
                jid_raw = m_opd.group(1)
                st_op, od = state.broker_request("GET", f"/v1/console/opportunities/{jid_raw}")
                if st_op != 200 or not isinstance(od, dict):
                    _send_html(self, 404, _page_shell("Not found", '<div class="card"><p class="error">Opportunity not found.</p><a href="/opportunities">Back</a></div>', csrf=csrf, banner_html=banner))
                    return
                opp = od.get("opportunity") or {}
                sc = od.get("score") or {}
                hist = od.get("history") or []
                chk = od.get("checklist") or []
                mats = od.get("materials") or []
                outs = od.get("outcomes") or []
                jid = _esc(opp.get("job_id") or jid_raw)
                blk_badge = '<span class="badge bad">MISSING MUST (capped &lt;= 49.0)</span>' if sc.get("blocked_by_missing_must") else '<span class="badge ok">All must-haves satisfied</span>'
                opp_statuses = ("new", "saved", "interested", "applied", "interview", "rejected", "ignored", "expired")
                st_opts = "".join(
                    f'<option value="{_esc(s)}"{" selected" if opp.get("status") == s else ""}>{_esc(s)}</option>'
                    for s in opp_statuses
                )
                hist_rows = "".join(
                    f'<tr><td>{_esc(h.get("old_status") or "-")} &rarr; <strong>{_esc(h.get("new_status"))}</strong></td>'
                    f'<td>{_esc(h.get("changed_by"))}</td><td>{_esc(h.get("note"))}</td><td>{_esc(_fmt_date(h.get("changed_at")))}</td></tr>'
                    for h in hist
                )
                chk_rows = []
                for c in chk:
                    cid = _esc(c.get("item_id"))
                    cst = str(c.get("status") or "pending")
                    clean_lbl = re.sub(r"^\[NICE\]\s*", "", str(c.get("label") or ""), flags=re.IGNORECASE)
                    chk_rows.append(
                        f'<tr><td>{_esc(clean_lbl)}</td><td><span class="badge">{_esc(cst)}</span></td>'
                        f'<td>{_esc(c.get("due_at") or "-")}</td>'
                        f'<td><form class="inline" method="post" action="/opportunities/{jid}/checklist/{cid}">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        f'<select name="status">'
                        f'<option value="pending"{" selected" if cst == "pending" else ""}>pending</option>'
                        f'<option value="done"{" selected" if cst == "done" else ""}>done</option>'
                        f'<option value="not_applicable"{" selected" if cst == "not_applicable" else ""}>not_applicable</option>'
                        f'</select> <button type="submit">Update</button></form></td></tr>'
                    )
                mat_rows = "".join(
                    f'<tr><td><span class="badge">{_esc(m.get("material_kind"))}</span></td><td>{_esc(m.get("label"))}</td>'
                    f'<td><code>{_esc(m.get("file_ref_or_url") or "-")}</code></td>'
                    f'<td><code>{_esc(m.get("sha256_hash") or "-")}</code></td>'
                    f'<td>{_esc(m.get("notes"))}</td><td>{_esc(_fmt_date(m.get("submitted_at")))}</td></tr>'
                    for m in mats
                )
                out_rows = "".join(
                    f'<tr><td><span class="badge">{_esc(x.get("outcome"))}</span></td><td>{_esc(x.get("feedback_note"))}</td>'
                    f'<td>{_esc(_fmt_date(x.get("recorded_at")))}</td></tr>'
                    for x in outs
                )
                html_body = (
                    f'<div class="card"><p class="meta"><a href="/opportunities">&larr; Opportunities</a> | <a href="/jobs/{jid}">Job Fit View</a></p>'
                    f'<h2>{_esc(opp.get("title"))} <span class="badge">{_esc(opp.get("opportunity_type"))}</span></h2>'
                    f'<p class="meta">{_esc(opp.get("company"))} | Lab/Inst: {_esc(opp.get("institution_or_lab") or "-")} | Funding: {_esc(opp.get("funding_or_stipend") or "-")} | Deadline: {_esc(opp.get("deadline_at") or "-")}</p>'
                    f'<p class="meta">Score: <strong>{_esc(sc.get("total_score", 0))}</strong> {blk_badge} | Uncertainty: {_esc(sc.get("uncertainty") or "none")}</p>'
                    f'<p class="meta">Eligibility: {_esc(opp.get("eligibility_note") or "-")}</p>'
                    f'<form method="post" action="/opportunities/{jid}/status"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<select name="status">{st_opts}</select> '
                    f'<input type="text" name="note" placeholder="Status note (optional)"> '
                    f'<button class="primary" type="submit">Update Status</button></form></div>'
                    f'<div class="card"><h3>Readiness Checklist</h3>'
                    f'<table><thead><tr><th>Requirement</th><th>Status</th><th>Due</th><th>Toggle</th></tr></thead>'
                    f'<tbody>{"".join(chk_rows) if chk_rows else "<tr><td colspan=4>No checklist items extracted yet.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Submitted-Material References (User-Prepared Only)</h3>'
                    f'<p class="meta">Records references and SHA-256 hashes of files you prepared yourself. CareerOS never generates CVs, resumes, or cover letters.</p>'
                    f'<form method="post" action="/opportunities/{jid}/material"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<select name="material_kind"><option value="cv_ref">cv_ref</option><option value="cover_letter_ref">cover_letter_ref</option><option value="portfolio_link">portfolio_link</option><option value="transcript_ref">transcript_ref</option><option value="answer_note">answer_note</option><option value="other">other</option></select> '
                    f'<input type="text" name="label" placeholder="Label (e.g. CV v2)" required> '
                    f'<input type="text" name="file_ref_or_url" placeholder="File ref or URL (stored inert)"> '
                    f'<input type="text" name="sha256_hash" placeholder="64-hex SHA-256 (optional)"> '
                    f'<input type="text" name="notes" placeholder="Notes (optional)"> '
                    f'<button class="primary" type="submit">Record Material Ref</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Kind</th><th>Label</th><th>Ref</th><th>SHA-256</th><th>Notes</th><th>Recorded</th></tr></thead>'
                    f'<tbody>{mat_rows or "<tr><td colspan=6>No submitted materials recorded.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Outcomes &amp; Feedback</h3>'
                    f'<form method="post" action="/opportunities/{jid}/outcome"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<select name="outcome"><option value="in_progress">in_progress</option><option value="interview">interview</option><option value="offer">offer</option><option value="rejected">rejected</option><option value="withdrawn">withdrawn</option><option value="ghosted">ghosted</option><option value="accepted">accepted</option></select> '
                    f'<input type="text" name="feedback_note" placeholder="Feedback / notes (optional)"> '
                    f'<button class="primary" type="submit">Record Outcome</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Outcome</th><th>Feedback</th><th>Recorded</th></tr></thead>'
                    f'<tbody>{out_rows or "<tr><td colspan=3>No outcomes recorded.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Status History</h3><table><thead><tr><th>Transition</th><th>By</th><th>Note</th><th>When</th></tr></thead>'
                    f'<tbody>{hist_rows or "<tr><td colspan=4>No history yet.</td></tr>"}</tbody></table></div>'
                )
                _send_html(self, 200, _page_shell("Opportunity Detail", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/automation":
                _, adata = state.broker_request("GET", "/v1/console/automation")
                adata = adata or {}
                prios = adata.get("priorities") or []
                wfs = adata.get("workflows") or []
                allowed_kinds = adata.get("allowed_kinds") or [
                    "check_reminders", "purge_expired_chats", "purge_expired_jobs",
                    "purge_expired_signals", "refresh_briefing", "rescore_opportunities",
                ]
                runs = adata.get("runs") or []
                ev = adata.get("evaluation") or {}
                p_rows = "".join(f'<tr><td>{_esc(p.get("score"))}</td><td>{_esc(p.get("title"))}</td><td>{_esc(p.get("due_at") or "-")}</td><td>{_esc(p.get("reason"))}</td></tr>' for p in prios[:15])
                kind_opts = "".join(f'<option value="{_esc(k)}">{_esc(k)}</option>' for k in allowed_kinds)
                w_rows = []
                for w in wfs:
                    wfid = _esc(w.get("workflow_id"))
                    is_en = bool(w.get("enabled"))
                    en_badge = '<span class="badge ok">enabled</span>' if is_en else '<span class="badge warn">disabled</span>'
                    tog_val = "0" if is_en else "1"
                    tog_lbl = "Disable" if is_en else "Enable"
                    w_rows.append(
                        f'<tr><td><strong>{_esc(w.get("name"))}</strong><br><span class="meta">{_esc(w.get("description"))}</span></td>'
                        f'<td><code>{_esc(w.get("action_kind"))}</code></td>'
                        f'<td>{en_badge} '
                        f'<form class="inline" method="post" action="/automation/{wfid}/toggle">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        f'<input type="hidden" name="enabled" value="{tog_val}">'
                        f'<button type="submit">{tog_lbl}</button></form></td>'
                        f'<td><form class="inline" method="post" action="/automation/{wfid}/run">'
                        f'<input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                        f'<input type="text" name="operator_confirmation" placeholder="Type CONFIRM" required> '
                        f'<button class="approve" type="submit"{" disabled" if not is_en else ""}>Confirm &amp; Run</button></form></td></tr>'
                    )
                r_rows = "".join(
                    f'<tr><td>{_esc(r.get("workflow_id"))}</td><td><span class="badge">{_esc(r.get("state"))}</span></td>'
                    f'<td><code>{_esc(r.get("approval_ref"))}</code></td>'
                    f'<td>{_esc(r.get("result_summary") or r.get("error_redacted"))}</td>'
                    f'<td>{_esc(_fmt_date(r.get("started_at")))}</td></tr>'
                    for r in runs[:20]
                )
                html_body = (
                    '<div class="subnav">'
                    '<a href="/workspace">Overview</a>'
                    '<a href="/growth">Growth Details</a>'
                    '<a class="active" href="/automation">Workflows &amp; Runs</a>'
                    '</div>'
                    f'<div class="card"><h2>Productivity Evaluation &amp; Prioritization</h2><p class="meta">Tasks done: {_esc(ev.get("tasks_done",0))}/{_esc(ev.get("tasks_total",0))} (rate {_esc(ev.get("completion_rate",0))}) | Overdue: {_esc(ev.get("overdue_open",0))} | Runs ok/uncertain: {_esc(ev.get("workflow_runs_succeeded",0))}/{_esc(ev.get("workflow_runs_uncertain",0))}</p></div>'
                    f'<div class="card"><h3>Suggested Priorities (Deterministic)</h3><table><thead><tr><th>Score</th><th>Task</th><th>Due</th><th>Reason</th></tr></thead><tbody>{p_rows or "<tr><td colspan=4>No open tasks.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Create Custom Workflow Template</h3>'
                    f'<p class="meta">Strictly limited to allowlisted local kinds; starts disabled and always requires operator confirmation before running. Cannot raise caps, touch kill switches, or call Hermes tools.</p>'
                    f'<form method="post" action="/automation/create"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<input type="text" name="name" placeholder="Template name" required> '
                    f'<select name="action_kind">{kind_opts}</select> '
                    f'<input type="text" name="description" placeholder="Description (optional)"> '
                    f'<button class="primary" type="submit">Create Template</button></form></div>'
                    f'<div class="card"><h3>Scoped Workflows (Operator Confirmation Required)</h3>'
                    f'<p class="meta">Typing <code>CONFIRM</code> records an <strong>operator-typed confirmation</strong> (not a cryptographic hash-bound approval record).</p>'
                    f'<table><thead><tr><th>Workflow</th><th>Action</th><th>Enabled</th><th>Operator Confirmation &amp; Run</th></tr></thead><tbody>{"".join(w_rows)}</tbody></table></div>'
                    f'<div class="card"><h3>Execution Logs (No Blind Retry of Uncertain)</h3><table><thead><tr><th>Workflow</th><th>State</th><th>Confirmation (Operator-Typed)</th><th>Result</th><th>Started</th></tr></thead><tbody>{r_rows or "<tr><td colspan=5>No runs yet.</td></tr>"}</tbody></table></div>'
                )
                _send_html(self, 200, _page_shell("Automation", html_body, csrf=csrf, banner_html=banner))
                return

            if path == "/growth":
                _, gdata = state.broker_request("GET", "/v1/console/growth")
                gdata = gdata or {}
                gap = gdata.get("gap_analysis") or {}
                goals = gdata.get("goals") or []
                curriculum = gdata.get("curriculum") or []
                projects = gdata.get("projects") or []
                skill_links = gdata.get("skill_links") or []
                target_roles = gdata.get("target_roles") or []
                reviews = gdata.get("reviews") or []
                approved_facts = gdata.get("approved_facts") or []
                goal_map = {str(g.get("goal_id")): str(g.get("title")) for g in goals}
                proj_map = {str(p.get("project_id")): str(p.get("title")) for p in projects}
                goal_opts = '<option value="">(no linked goal)</option>' + "".join(
                    f'<option value="{_esc(g.get("goal_id"))}">{_esc(g.get("title"))}</option>' for g in goals
                )
                proj_opts = "".join(
                    f'<option value="{_esc(p.get("project_id"))}">{_esc(p.get("title"))}</option>' for p in projects
                )
                fact_opts = '<option value="">(no fact linked)</option>' + "".join(
                    f'<option value="{_esc(f.get("fact_id"))}">{_esc(f.get("fact_key"))} ({_esc(str(f.get("fact_id"))[:8])})</option>' for f in approved_facts
                )
                g_rows = "".join(f'<tr><td>{_esc(g.get("title"))}</td><td>{_esc(g.get("skill_area"))}</td><td>{_esc(g.get("current_level"))}/{_esc(g.get("target_level"))}</td><td><span class="badge">{_esc(g.get("status"))}</span></td></tr>' for g in goals)
                c_rows = "".join(
                    f'<tr><td>{_esc(c.get("title"))}</td><td><span class="badge">{_esc(c.get("resource_kind"))}</span></td>'
                    f'<td>{_esc(goal_map.get(str(c.get("goal_id") or ""), "-"))}</td>'
                    f'<td><code>{_esc(c.get("url_inert") or "-")}</code></td>'
                    f'<td>{_esc(c.get("est_hours", 0))}h</td><td><span class="badge">{_esc(c.get("status"))}</span></td></tr>'
                    for c in curriculum
                )
                p_rows = "".join(
                    f'<tr><td>{_esc(p.get("title"))}</td><td><span class="badge">{_esc(p.get("status"))}</span></td>'
                    f'<td>{_esc(p.get("planned_milestone"))}</td><td>{_esc(p.get("due_date") or "-")}</td>'
                    f'<td><code>{_esc(p.get("repo_url_inert") or "-")}</code></td></tr>'
                    for p in projects
                )
                sl_rows = "".join(
                    f'<tr><td>{_esc(proj_map.get(str(l.get("project_id") or ""), str(l.get("project_id") or "-")))}</td>'
                    f'<td><strong>{_esc(l.get("skill_name"))}</strong></td>'
                    f'<td><code>{_esc(l.get("fact_id") or "-")}</code></td>'
                    f'<td>{_esc(l.get("evidence_note"))}</td></tr>'
                    for l in skill_links
                )
                tr_rows = "".join(
                    f'<tr><td><strong>{_esc(tr.get("title"))}</strong></td>'
                    f'<td>{_esc(", ".join(json.loads(tr.get("required_skills_json") or "[]")))}</td>'
                    f'<td>{_esc(tr.get("notes"))}</td></tr>'
                    for tr in target_roles
                )
                rv_rows = "".join(
                    f'<tr><td>{_esc(rv.get("review_date"))}</td><td>{_esc(rv.get("summary_note"))}</td>'
                    f'<td>{_esc(rv.get("focus_next"))}</td><td><code>{_esc(rv.get("stats_json"))}</code></td></tr>'
                    for rv in reviews
                )
                gaps_txt = ", ".join(_esc(x.get("skill")) for x in (gap.get("gaps") or [])) or "(none)"
                cov_txt = ", ".join(_esc(x.get("skill")) for x in (gap.get("covered") or [])) or "(none)"
                link_form = (
                    f'<form method="post" action="/growth/link-skill"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    f'<select name="project_id" required>{proj_opts}</select> '
                    '<input type="text" name="skill_name" placeholder="Skill name" required> '
                    f'<select name="fact_id">{fact_opts}</select> '
                    '<input type="text" name="evidence_note" placeholder="Evidence note (optional)"> '
                    '<button class="primary" type="submit">Link Skill</button></form>'
                    if projects else '<p class="meta">Create a project first to link skills to approved facts.</p>'
                )
                html_body = (
                    '<div class="subnav">'
                    '<a href="/workspace">Overview</a>'
                    '<a class="active" href="/growth">Growth Details</a>'
                    '<a href="/automation">Workflows &amp; Runs</a>'
                    '</div>'
                    f'<div class="card"><h2>Growth Dashboard</h2>'
                    f'<p class="meta">Practice logged: <strong>{_esc(gdata.get("total_practice_minutes",0))} min</strong> &middot; Covered skills: {cov_txt} &middot; Gaps: <strong>{gaps_txt}</strong></p>'
                    f'<form method="post" action="/growth/goal"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="title" placeholder="New learning goal" required> '
                    '<input type="text" name="skill_area" placeholder="Skill area" required> '
                    '<input type="number" name="current_level" min="1" max="5" value="1"> '
                    '<input type="number" name="target_level" min="1" max="5" value="3"> '
                    '<button class="primary" type="submit">Add Goal</button></form> '
                    f'<form class="mt-sm" method="post" action="/growth/practice"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="topic" placeholder="Practice topic" required> '
                    '<input type="number" name="minutes" min="1" max="1440" value="30" required> '
                    f'<select name="goal_id">{goal_opts}</select> '
                    '<button type="submit">Log Practice</button></form></div>'
                    f'<div class="card"><h3>Learning Goals</h3><table><thead><tr><th>Goal</th><th>Skill Area</th><th>Level</th><th>Status</th></tr></thead><tbody>{g_rows or "<tr><td colspan=4>No goals yet.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Curriculum Items</h3>'
                    f'<form method="post" action="/growth/curriculum"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="title" placeholder="Resource title" required> '
                    f'<select name="goal_id">{goal_opts}</select> '
                    '<select name="resource_kind"><option value="doc">doc</option><option value="course">course</option><option value="book">book</option><option value="video">video</option><option value="practice_set">practice_set</option><option value="other">other</option></select> '
                    '<input type="text" name="url" placeholder="https:// URL (stored inert)"> '
                    '<input type="number" name="est_hours" step="0.5" min="0" value="0"> '
                    '<input type="text" name="notes" placeholder="Notes (optional)"> '
                    '<button class="primary" type="submit">Add Curriculum Item</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Title</th><th>Kind</th><th>Goal</th><th>URL (Inert)</th><th>Est.</th><th>Status</th></tr></thead><tbody>{c_rows or "<tr><td colspan=6>No curriculum items yet.</td></tr>"}</tbody></table></div>'
                    f'<div class="card"><h3>Projects &amp; Portfolio Plans</h3>'
                    f'<form method="post" action="/growth/project"><input type="hidden" name="csrf_token" value="{_esc(csrf)}">'
                    '<input type="text" name="title" placeholder="Project title" required> '
                    '<input type="text" name="description" placeholder="Description"> '
                    '<input type="text" name="repo_url" placeholder="https:// repo URL (inert)"> '
                    '<input type="text" name="planned_milestone" placeholder="Next milestone"> '
                    '<input type="date" name="due_date"> '
                    '<button class="primary" type="submit">Add Project</button></form>'
                    f'<table class="mt-md"><thead><tr><th>Project</th><th>Status</th><th>Milestone</th><th>Due</th><th>Repo URL (Inert)</th></tr></thead><tbody>{p_rows or "<tr><td colspan=5>No projects yet.</td></tr>"}</tbody></table></div>'
                )
                _send_html(self, 200, _page_shell("Technical Growth", html_body, csrf=csrf, banner_html=banner))
                return

            _send_html(self, 404, _page_shell("Not found", "<p>Not found.</p>", csrf=csrf))

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/login":
                if state.is_rate_limited():
                    _send_html(
                        self,
                        429,
                        _page_shell("Too many attempts", '<p class="error">Login rate limit exceeded. Wait 60 seconds.</p>'),
                        extra_headers=[("Retry-After", str(LOGIN_WINDOW_SEC))],
                    )
                    return
                form = _read_form(self)
                if form is None:
                    _send_html(self, 400, _page_shell("Bad request", '<p class="error">Invalid form body.</p>'))
                    return
                passphrase = form.get("passphrase", "")
                if not state.verify_passphrase(passphrase):
                    state.record_login_failure()
                    _send_html(
                        self,
                        401,
                        _page_shell(
                            "Sign in failed",
                            '<div class="card"><p class="error">Invalid passphrase.</p><a href="/login">Try again</a></div>',
                        ),
                    )
                    return
                state.reset_login_failures()
                cookie_val, _csrf = state.issue_session()
                cookie = f"{SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SEC}"
                _redirect(self, "/", extra_headers=[("Set-Cookie", cookie)])
                return

            session = state.verify_session(self.headers.get("Cookie", ""))
            if session is None:
                _send_json(self, 401, {"error": "Authentication required."})
                return

            # JSON + X-CSRF-Token SSE proxy routes for /assistant (strictly forwards to careeros-chat).
            if path in ("/api/assistant/stream", "/api/assistant/cancel"):
                if not _check_csrf(session, {}, self):
                    _send_json(self, 403, {"error": "Invalid or missing CSRF token."})
                    return
                try:
                    cl = int(self.headers.get("Content-Length", "0") or "0")
                    body = json.loads(self.rfile.read(cl).decode("utf-8")) if cl > 0 else {}
                except Exception:
                    _send_json(self, 400, {"error": "Invalid JSON."})
                    return
                if path == "/api/assistant/cancel":
                    try:
                        req = urllib.request.Request(f"{CHAT_SERVICE_URL}/v1/chat/cancel", data=b"{}", method="POST", headers={"Content-Type": "application/json"})
                        with urllib.request.urlopen(req, timeout=5) as r:
                            _send_json(self, r.status, json.loads(r.read().decode("utf-8")))
                    except Exception:
                        _send_json(self, 200, {"cancelled": True})
                    return

                conv_id = str(body.get("conv_id") or "").strip()
                user_msg = str(body.get("message") or "").strip()
                ctx_mode = str(body.get("context_mode") or "none").strip()
                model_name = str(body.get("model") or "qwen3.5:4b").strip()
                if not user_msg:
                    _send_json(self, 400, {"error": "Empty message."})
                    return
                if not conv_id:
                    st_c, created = state.broker_request("POST", "/v1/console/chat/conversations", {"title": user_msg[:60], "context_mode": ctx_mode})
                    if st_c != 201:
                        _send_json(self, st_c, created)
                        return
                    conv_id = str(created.get("conv_id") or "")
                _, hist_data = state.broker_request("GET", f"/v1/console/chat/conversations/{conv_id}")
                history = [{"role": m["role"], "content": m["content"]} for m in ((hist_data or {}).get("messages") or [])]
                history.append({"role": "user", "content": user_msg})
                state.broker_request("POST", f"/v1/console/chat/conversations/{conv_id}/messages", {"role": "user", "content": user_msg})

                chat_req = urllib.request.Request(
                    f"{CHAT_SERVICE_URL}/v1/chat/stream",
                    data=json.dumps({"model": model_name, "context_mode": ctx_mode, "messages": history}).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                try:
                    resp = urllib.request.urlopen(chat_req, timeout=1200)
                except urllib.error.HTTPError as e:
                    raw = e.read().decode("utf-8", errors="replace")
                    _send_json(self, e.code, json.loads(raw) if raw.startswith("{") else {"error": raw[:200]})
                    return
                except Exception as exc:
                    _send_json(self, 503, {"error": f"Chat service unavailable: {type(exc).__name__}"})
                    return

                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-transform")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Connection", "close")
                _send_security_headers(self, csp=CSP_ASSISTANT_HEADER)
                self.end_headers()
                self.close_connection = True
                self.wfile.write(f"event: conv\ndata: {json.dumps({'conv_id': conv_id})}\n\n".encode("utf-8"))
                self.wfile.flush()

                full_reply: list[str] = []
                last_tps = 0.0
                chips: list[Any] = []
                client_gone = False
                try:
                    for raw_line in resp:
                        if not client_gone:
                            try:
                                self.wfile.write(raw_line)
                                self.wfile.flush()
                            except (BrokenPipeError, ConnectionResetError, OSError):
                                # User switched pages: keep draining so the reply finishes & saves!
                                client_gone = True
                        ls = raw_line.decode("utf-8", errors="replace").strip()
                        if ls.startswith("data:"):
                            try:
                                pj = json.loads(ls[5:].strip())
                                if "text" in pj:
                                    full_reply.append(str(pj["text"]))
                                if "tokens_per_sec" in pj:
                                    last_tps = float(pj["tokens_per_sec"] or 0.0)
                                if "sources" in pj:
                                    chips = pj["sources"] or []
                            except Exception:
                                pass
                except Exception:
                    pass
                finally:
                    resp.close()
                    if full_reply:
                        state.broker_request("POST", f"/v1/console/chat/conversations/{conv_id}/messages", {"role": "assistant", "content": "".join(full_reply), "sources": chips, "tokens_per_sec": last_tps})
                return

            max_post_bytes = MAX_IG_FORM_BYTES if path == "/instagram/drafts" else MAX_FORM_BYTES
            form_tuple = _read_post_data(self, max_bytes=max_post_bytes)
            if form_tuple is None:
                if path == "/instagram/drafts" and not _wants_json(self):
                    _redirect(self, "/instagram?err=" + urllib.parse.quote("Upload rejected (invalid form or file exceeds 15 MB limit)."))
                    return
                _send_json(self, 400, {"error": "Invalid form body."})
                return
            form, files = form_tuple
            if not _check_csrf(session, form, self):
                _send_json(self, 403, {"error": "Invalid or missing CSRF token."})
                return

            if path == "/logout":
                state.revoke_session(session)
                clear = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                _redirect(self, "/login", extra_headers=[("Set-Cookie", clear)])
                return

            if path == "/email-eval/label":
                mid = form.get("message_id", "").strip()
                imp = form.get("important", "").strip().lower() == "true"
                cat = form.get("category", "other").strip().lower()
                st, data = state.broker_request("POST", "/v1/console/email-eval/label", {"message_id": mid, "important": imp, "category": cat})
                if st == 200:
                    _redirect(self, "/email-eval")
                else:
                    _send_json(self, st, data)
                return

            if path == "/email-eval/clear":
                st, data = state.broker_request("POST", "/v1/console/email-eval/clear", {})
                if st == 200:
                    _redirect(self, "/email-eval")
                else:
                    _send_json(self, st, data)
                return

            if path == "/facts/create":
                fk = form.get("fact_key", "").strip()
                fv = form.get("value", "")
                app_now = form.get("approve_now", "") == "1"
                st, data = state.broker_request("POST", "/v1/console/facts/propose", {"fact_key": fk, "value": fv, "provenance": "console:user-typed", "source_trust": "user_typed", "approve_now": app_now})
                _send_json(self, st, data)
                return

            m_fa = re.fullmatch(r"/facts/([0-9a-fA-F\-]{8,64})/(approve|reject|delete)", path)
            if m_fa:
                fid, act = m_fa.group(1), m_fa.group(2)
                st, data = state.broker_request("POST", f"/v1/console/facts/{fid}/{act}", {})
                _send_json(self, st, data)
                return

            m_cf = re.fullmatch(r"/facts/conflicts/([0-9a-fA-F\-]{8,64})/resolve", path)
            if m_cf:
                cid = m_cf.group(1)
                res = form.get("resolution", "")
                st, data = state.broker_request("POST", f"/v1/console/facts/conflicts/{cid}/resolve", {"resolution": res})
                _send_json(self, st, data)
                return

            m_cm = re.fullmatch(r"/commitments/([0-9a-fA-F\-]{8,64})/decide", path)
            if m_cm:
                cid = m_cm.group(1)
                dec = form.get("decision", "")
                st, data = state.broker_request("POST", f"/v1/console/commitments/{cid}/decide", {"decision": dec})
                _send_json(self, st, data)
                return

            if path == "/memory/reindex":
                st, data = state.broker_request("POST", "/v1/console/memory/reindex", {})
                _send_json(self, st, data)
                return

            if path == "/memory/upload":
                kind = form.get("kind", "user_note").strip()
                title = form.get("title", "").strip()
                text = form.get("text", "")
                if "note_file" in files and files["note_file"]["filename"]:
                    uf = files["note_file"]
                    ext = os.path.splitext(uf["filename"].lower())[1]
                    if ext not in ALLOWED_UPLOAD_EXTS:
                        _send_json(self, 415, {"error": f"Only .md and .txt files allowed (got {ext or 'none'})."})
                        return
                    if uf["content_type"] not in ALLOWED_UPLOAD_CTYPES:
                        _send_json(self, 415, {"error": f"Disallowed content-type: {uf['content_type']}"})
                        return
                    if len(uf["data"]) > MAX_UPLOAD_BYTES:
                        _send_json(self, 413, {"error": f"Uploaded file exceeds {MAX_UPLOAD_BYTES} bytes."})
                        return
                    text = uf["data"].decode("utf-8", errors="replace")
                if len(text.encode("utf-8")) > MAX_UPLOAD_BYTES:
                    _send_json(self, 413, {"error": f"Note text exceeds {MAX_UPLOAD_BYTES} bytes."})
                    return
                st, data = state.broker_request("POST", "/v1/console/memory/knowledge", {"kind": kind, "title": title, "text": text})
                _send_json(self, st, data)
                return

            m_kd = re.fullmatch(r"/memory/knowledge/([0-9a-fA-F\-]{8,64})/delete", path)
            if m_kd:
                iid = m_kd.group(1)
                st, data = state.broker_request("POST", f"/v1/console/memory/knowledge/{iid}/delete", {})
                _send_json(self, st, data)
                return

            if path == "/export/download":
                fmt = form.get("format", "json").strip().lower()
                st, data = state.broker_request("GET", "/v1/console/memory/export")
                if st != 200:
                    _send_json(self, st, data)
                    return
                if fmt == "md":
                    lines = ["# CareerOS Memory Export", f"- Exported: {data.get('exported_at')}", "", "## Facts"]
                    for f in data.get("facts", []):
                        lines.append(f"- **{f.get('fact_key')}** ({f.get('status')}, {f.get('source_trust')}): {f.get('value_json')}")
                    lines.append("")
                    lines.append("## Commitments")
                    for c in data.get("commitments", []):
                        lines.append(f"- [{c.get('status')}] {c.get('title_sanitized')} (due: {c.get('due_date')}, trust: {c.get('source_trust')})")
                    lines.append("")
                    lines.append("## Knowledge Items")
                    for k in data.get("knowledge_items", []):
                        lines.append(f"### {k.get('title_sanitized')} ({k.get('kind')})")
                        lines.append(str(k.get("body_normalized") or ""))
                        lines.append("")
                    raw = ("\n".join(lines) + "\n").encode("utf-8")
                    ctype = "text/markdown; charset=utf-8"
                    fname = "careeros-memory-export.md"
                else:
                    raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                    fname = "careeros-memory-export.json"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(raw)))
                _send_security_headers(self)
                self.end_headers()
                self.wfile.write(raw)
                return

            m_dec = re.fullmatch(r"/actions/([0-9a-fA-F\-]{8,64})/decide", path)
            if m_dec:
                aid = m_dec.group(1)
                decision = form.get("decision", "")
                action_hash = form.get("action_hash", "")
                st, data = state.broker_request(
                    "POST",
                    f"/v1/console/actions/{aid}/decide",
                    {"decision": decision, "action_hash": action_hash, "decided_by": "console-user"},
                )
                if _wants_json(self):
                    _send_json(self, st, data)
                elif st == 200:
                    tag = "approved" if decision == "approved" else "rejected"
                    _redirect(self, f"/approvals?msg={tag}")
                else:
                    err_txt = urllib.parse.quote(str((data or {}).get("error") or f"Decision failed (HTTP {st})")[:240])
                    _redirect(self, f"/approvals?err={err_txt}")
                return

            m_exec = re.fullmatch(r"/actions/([0-9a-fA-F\-]{8,64})/execute", path)
            if m_exec:
                aid = m_exec.group(1)
                approval_id = form.get("approval_id", "")
                mock_mode = form.get("mock_mode", "normal")
                st, data = state.broker_request(
                    "POST",
                    f"/v1/console/actions/{aid}/execute",
                    {"approval_id": approval_id, "mock_mode": mock_mode},
                    timeout=60,
                )
                if _wants_json(self):
                    _send_json(self, st, data)
                elif st == 200:
                    _redirect(self, "/approvals?msg=executed")
                else:
                    err_txt = urllib.parse.quote(str((data or {}).get("error") or f"Execution failed (HTTP {st})")[:240])
                    _redirect(self, f"/approvals?err={err_txt}")
                return

            m_ca = re.fullmatch(r"/contacts/([0-9a-fA-F\-]{8,64})/approve", path)
            if m_ca:
                st, data = state.broker_request("POST", f"/v1/console/contacts/{m_ca.group(1)}/approve", {})
                if st == 200:
                    self.send_response(303)
                    self.send_header("Location", "/contacts")
                    self.end_headers()
                else:
                    _send_json(self, st, data)
                return

            m_cd = re.fullmatch(r"/contacts/([0-9a-fA-F\-]{8,64})/delete", path)
            if m_cd:
                st, data = state.broker_request("POST", f"/v1/console/contacts/{m_cd.group(1)}/delete", {})
                if st == 200:
                    self.send_response(303)
                    self.send_header("Location", "/contacts")
                    self.end_headers()
                else:
                    _send_json(self, st, data)
                return

            m_dm = re.fullmatch(r"/drafts/([0-9a-fA-F\-]{8,64})/mark-manual", path)
            if m_dm:
                st, data = state.broker_request("POST", f"/v1/console/drafts/{m_dm.group(1)}/mark-manual", {})
                if st == 200:
                    self.send_response(303)
                    self.send_header("Location", "/drafts")
                    self.end_headers()
                else:
                    _send_json(self, st, data)
                return

            if path == "/settings/publish-toggle":
                key = form.get("key", "")
                val = form.get("value", "false").lower() == "true"
                st, data = state.broker_request("POST", "/v1/console/settings", {key: val})
                if st == 200:
                    _redirect(self, "/calendar")
                else:
                    _send_json(self, st, data)
                return

            if path == "/settings/save":
                payload = {
                    "publish_enabled_instagram": form.get("publish_enabled_instagram") == "1",
                    "publish_enabled_linkedin": form.get("publish_enabled_linkedin") == "1",
                    "jobs_fetcher_enabled": form.get("jobs_fetcher_enabled") == "1",
                    "linkedin_reader_enabled": form.get("linkedin_reader_enabled") == "1",
                    "instagram_mode": form.get("instagram_mode", "mock"),
                    "quiet_hours_start": form.get("quiet_hours_start", "22:00"),
                    "quiet_hours_end": form.get("quiet_hours_end", "07:00"),
                    "daily_briefing_time": form.get("daily_briefing_time", "08:30"),
                    "chat_model": form.get("chat_model", "qwen3.5:4b"),
                    "chat_retention_days": int(form.get("chat_retention_days", "7") or "7"),
                }
                st, data = state.broker_request("POST", "/v1/console/settings", payload)
                _redirect(self, "/settings") if st == 200 else _send_json(self, st, data)
                return

            if path == "/jobs/refresh-from-mail":
                st, data = state.broker_request("POST", "/v1/console/jobs/refresh-from-mail", {})
                _redirect(self, "/jobs") if st in (200, 202) else _send_json(self, st, data)
                return

            m_jst = re.fullmatch(r"/jobs/([0-9a-fA-F\-]{8,64})/status", path)
            if m_jst:
                st, data = state.broker_request("POST", f"/v1/console/jobs/{m_jst.group(1)}/status", {"status": form.get("status", "new")})
                _redirect(self, f"/jobs/{m_jst.group(1)}") if st == 200 else _send_json(self, st, data)
                return

            if path == "/job-preferences":
                st, data = state.broker_request("POST", "/v1/console/job-preferences", {
                    "roles": form.get("roles", ""),
                    "keywords": form.get("keywords", ""),
                    "locations": form.get("locations", ""),
                    "remote_ok": form.get("remote_ok") == "1",
                    "must_have_skills": form.get("must_have_skills", ""),
                    "nice_to_have_skills": form.get("nice_to_have_skills", ""),
                    "exclusions": form.get("exclusions", ""),
                })
                _redirect(self, "/job-preferences") if st == 200 else _send_json(self, st, data)
                return

            if path == "/tasks/create":
                st, data = state.broker_request("POST", "/v1/console/tasks", {
                    "title": form.get("title", ""),
                    "due_at": form.get("due_at", ""),
                    "priority": form.get("priority", "medium"),
                    "notes": form.get("notes", ""),
                })
                _redirect(self, "/tasks") if st == 201 else _send_json(self, st, data)
                return

            m_tu = re.fullmatch(r"/tasks/([0-9a-fA-F\-]{8,64})/update", path)
            if m_tu:
                t_payload: dict[str, Any] = {}
                for k in ("status", "title", "due_at", "priority", "notes"):
                    if k in form and (k == "notes" or form.get(k, "") != ""):
                        t_payload[k] = form.get(k, "")
                st, data = state.broker_request("POST", f"/v1/console/tasks/{m_tu.group(1)}/update", t_payload)
                _redirect(self, "/tasks") if st == 200 else _send_json(self, st, data)
                return

            m_td = re.fullmatch(r"/tasks/([0-9a-fA-F\-]{8,64})/delete", path)
            if m_td:
                st, data = state.broker_request("POST", f"/v1/console/tasks/{m_td.group(1)}/delete", {})
                _redirect(self, "/tasks") if st == 200 else _send_json(self, st, data)
                return

            m_tp = re.fullmatch(r"/task-proposals/([0-9a-fA-F\-]{8,64})/decide", path)
            if m_tp:
                st, data = state.broker_request("POST", f"/v1/console/task-proposals/{m_tp.group(1)}/decide", {"decision": form.get("decision", "rejected")})
                _redirect(self, "/tasks") if st == 200 else _send_json(self, st, data)
                return

            m_rd = re.fullmatch(r"/reminders/([0-9a-fA-F\-]{8,64})/dismiss", path)
            if m_rd:
                st, data = state.broker_request("POST", f"/v1/console/reminders/{m_rd.group(1)}/dismiss", {})
                _redirect(self, "/home") if st == 200 else _send_json(self, st, data)
                return

            m_ms = re.fullmatch(r"/monitor/([0-9a-fA-F\-]{8,64})/status", path)
            if m_ms:
                st, data = state.broker_request("POST", f"/v1/console/monitor/{m_ms.group(1)}/status", {"status": form.get("status", "dismissed")})
                _redirect(self, "/monitor") if st == 200 else _send_json(self, st, data)
                return

            if path == "/ask":
                q = form.get("question", "")
                st, data = state.broker_request("POST", "/v1/ask", {"question": q})
                cites = ", ".join(_esc(c) for c in (data.get("citations") or []))
                body_html = (
                    '<div class="card"><h2>Local Grounded Ask (Read-Only)</h2>'
                    f'<p><strong>Q:</strong> {_esc(q)}</p>'
                    f'<pre>{_esc(data.get("answer") or "I do not have that")}</pre>'
                    f'<p class="meta">Citations: {cites or "(none)"}</p>'
                    '<a href="/ask">Ask another</a></div>'
                )
                _send_html(self, 200, _page_shell("Ask", body_html, csrf=csrf, banner_html=banner))
                return

            if path == "/assistant/new":
                st, data = state.broker_request("POST", "/v1/console/chat/conversations", {"title": "New conversation"})
                cid = (data or {}).get("conv_id", "")
                _redirect(self, f"/assistant?conv={cid}") if st == 201 else _send_json(self, st, data)
                return

            m_cd = re.fullmatch(r"/assistant/([0-9a-fA-F\-]{8,64})/delete", path)
            if m_cd:
                st, data = state.broker_request("POST", f"/v1/console/chat/conversations/{m_cd.group(1)}/delete", {})
                _redirect(self, "/assistant") if st == 200 else _send_json(self, st, data)
                return

            if path == "/drafts/generate":
                payload = {
                    "kind": form.get("kind", "outreach"),
                    "channel_key": form.get("channel_key", "email"),
                    "subject": form.get("subject", ""),
                    "topic": form.get("topic", ""),
                }
                if _wants_json(self):
                    st, data = state.broker_request("POST", "/v1/console/drafts/generate", payload, timeout=240)
                    _send_json(self, st, data)
                else:
                    state.start_draft_job(payload, channel_group="drafts")
                    _redirect(self, "/drafts?msg=generating")
                return

            if path == "/instagram/generate-draft":
                payload = {
                    "kind": "post",
                    "channel_key": "instagram",
                    "subject": form.get("subject", ""),
                    "topic": form.get("topic", ""),
                }
                if _wants_json(self):
                    st, data = state.broker_request("POST", "/v1/console/drafts/generate", payload, timeout=240)
                    _send_json(self, st, data)
                else:
                    state.start_draft_job(payload, channel_group="instagram")
                    _redirect(self, "/instagram?msg=generating")
                return

            if path == "/instagram/check":
                st, data = state.broker_request("POST", "/v1/console/instagram/check", {})
                _redirect(self, "/instagram") if st == 200 else _send_json(self, st, data)
                return

            if path == "/instagram/ideas":
                st, data = state.broker_request("POST", "/v1/console/instagram/ideas", {
                    "title": form.get("title", ""),
                    "hook": form.get("hook", ""),
                    "category": form.get("category", "build_note"),
                })
                _redirect(self, "/instagram") if st == 201 else _send_json(self, st, data)
                return

            m_igid = re.fullmatch(r"/instagram/ideas/(idea-[0-9a-f]{10})/delete", path)
            if m_igid:
                st, data = state.broker_request("POST", f"/v1/console/instagram/ideas/{m_igid.group(1)}/delete", {})
                _redirect(self, "/instagram") if st == 200 else _send_json(self, st, data)
                return

            if path == "/instagram/hashtags":
                st, data = state.broker_request("POST", "/v1/console/instagram/hashtags", {
                    "name": form.get("name", ""),
                    "tags": form.get("tags", ""),
                })
                _redirect(self, "/instagram") if st == 201 else _send_json(self, st, data)
                return

            m_ighd = re.fullmatch(r"/instagram/hashtags/(hset-[0-9a-f]{10})/delete", path)
            if m_ighd:
                st, data = state.broker_request("POST", f"/v1/console/instagram/hashtags/{m_ighd.group(1)}/delete", {})
                _redirect(self, "/instagram") if st == 200 else _send_json(self, st, data)
                return

            m_igmp = re.fullmatch(r"/instagram/drafts/([0-9a-fA-F\-]{8,64})/mark-posted", path)
            if m_igmp:
                st, data = state.broker_request("POST", f"/v1/console/instagram/drafts/{m_igmp.group(1)}/mark-posted", {
                    "posted_date": form.get("posted_date", ""),
                    "posted_url": form.get("posted_url", ""),
                })
                _redirect(self, f"/instagram/drafts/{m_igmp.group(1)}/pack") if st == 200 else _send_json(self, st, data)
                return

            if path == "/instagram/drafts":
                fclaim = str(form.get("factual_claim") or "").strip()
                f_segs = [{"text": fclaim, "kind": "claim"}] if fclaim else []
                def _to_int(v: str) -> int:
                    try:
                        return max(0, int(v or "0"))
                    except ValueError:
                        return 0

                m_filename = form.get("media_filename", "")
                m_mime = form.get("media_mime", "")
                m_sha = form.get("media_sha256", "")
                m_w = _to_int(form.get("media_width", "0"))
                m_h = _to_int(form.get("media_height", "0"))
                m_sz = _to_int(form.get("media_size_bytes", "0"))
                uploaded_local = False

                if "media_file" in files and files["media_file"]["filename"]:
                    uf = files["media_file"]
                    ext = os.path.splitext(uf["filename"].lower())[1]
                    if ext not in ALLOWED_IG_MEDIA_EXTS:
                        msg_e = f"Unsupported media type ({ext or 'unknown'}). Allowed: JPEG, PNG, MP4, MOV."
                        _send_json(self, 415, {"error": msg_e}) if _wants_json(self) else _redirect(self, "/instagram?err=" + urllib.parse.quote(msg_e))
                        return
                    raw_media = uf["data"]
                    if len(raw_media) == 0:
                        msg_e = "Uploaded media file is empty."
                        _send_json(self, 422, {"error": msg_e}) if _wants_json(self) else _redirect(self, "/instagram?err=" + urllib.parse.quote(msg_e))
                        return
                    if len(raw_media) > MAX_IG_MEDIA_BYTES:
                        msg_e = "Uploaded media exceeds 15 MB limit."
                        _send_json(self, 413, {"error": msg_e}) if _wants_json(self) else _redirect(self, "/instagram?err=" + urllib.parse.quote(msg_e))
                        return
                    m_filename = os.path.basename(uf["filename"])[:160]
                    m_mime = ALLOWED_IG_MEDIA_EXTS[ext]
                    m_sz = len(raw_media)
                    m_sha = hashlib.sha256(raw_media).hexdigest()
                    if m_mime in ("image/jpeg", "image/png"):
                        dw, dh = _probe_image_dims(raw_media, m_mime)
                        if dw > 0 and dh > 0:
                            m_w, m_h = dw, dh
                    uploaded_local = True
                    # Stage local JPEG (<= 8 MiB) on broker so adapter can host temporarily on GitHub Pages after approval
                    staged_ok = False
                    if m_mime == "image/jpeg" and len(raw_media) <= 8 * 1024 * 1024:
                        st_s, sdata = state.broker_upload_bytes(f"/v1/console/instagram/media-stage/{m_sha}", raw_media, "image/jpeg")
                        if st_s == 201:
                            staged_ok = True
                        else:
                            msg_e = str((sdata or {}).get("error") or f"Could not stage JPEG (HTTP {st_s})")
                            _send_json(self, st_s, {"error": msg_e}) if _wants_json(self) else _redirect(self, "/instagram?err=" + urllib.parse.quote(msg_e))
                            return
                else:
                    staged_ok = False

                st, data = state.broker_request("POST", "/v1/console/instagram/drafts", {
                    "title": form.get("title", "Instagram Post"),
                    "caption": form.get("caption", ""),
                    "hashtags": form.get("hashtags", ""),
                    "factual_segments": f_segs,
                    "media_url": form.get("media_url", ""),
                    "media_filename": m_filename,
                    "media_mime": m_mime,
                    "media_sha256": m_sha,
                    "media_width": m_w,
                    "media_height": m_h,
                    "media_size_bytes": m_sz,
                    "alt_text": form.get("alt_text", ""),
                    "planned_date": form.get("planned_date", ""),
                    "schedule_not_before": form.get("schedule_not_before", ""),
                    "schedule_not_after": form.get("schedule_not_after", ""),
                })
                if _wants_json(self):
                    _send_json(self, st, data)
                elif st == 201:
                    msg_k = "draft_created_staged" if staged_ok else ("draft_created_local" if uploaded_local else "draft_created")
                    _redirect(self, f"/instagram?msg={msg_k}")
                else:
                    err_txt = urllib.parse.quote(str((data or {}).get("error") or f"Could not create draft (HTTP {st})")[:240])
                    _redirect(self, f"/instagram?err={err_txt}")
                return

            if path == "/opportunities/create":
                st, data = state.broker_request("POST", "/v1/console/opportunities", {
                    "opportunity_type": form.get("opportunity_type", "job"),
                    "title": form.get("title", ""),
                    "company": form.get("company", ""),
                    "institution_or_lab": form.get("institution_or_lab", ""),
                    "funding_or_stipend": form.get("funding_or_stipend", ""),
                    "deadline_at": form.get("deadline_at", ""),
                })
                _redirect(self, "/opportunities") if st in (200, 201) else _send_json(self, st, data)
                return

            m_ops = re.fullmatch(r"/opportunities/([0-9a-fA-F\-]{8,64})/(status|material|outcome)", path)
            if m_ops:
                jid_p, act_p = m_ops.group(1), m_ops.group(2)
                if act_p == "status":
                    payload = {"status": form.get("status", ""), "note": form.get("note", "")}
                elif act_p == "material":
                    payload = {
                        "material_kind": form.get("material_kind", "other"),
                        "label": form.get("label", ""),
                        "file_ref_or_url": form.get("file_ref_or_url", ""),
                        "sha256_hash": form.get("sha256_hash", ""),
                        "notes": form.get("notes", ""),
                    }
                else:
                    payload = {"outcome": form.get("outcome", "in_progress"), "feedback_note": form.get("feedback_note", "")}
                st, data = state.broker_request("POST", f"/v1/console/opportunities/{jid_p}/{act_p}", payload)
                _redirect(self, f"/opportunities/{jid_p}") if st == 200 else _send_json(self, st, data)
                return

            m_opchk = re.fullmatch(r"/opportunities/([0-9a-fA-F\-]{8,64})/checklist/([0-9a-fA-F\-]{8,64})", path)
            if m_opchk:
                jid_c, item_c = m_opchk.group(1), m_opchk.group(2)
                st, data = state.broker_request("POST", f"/v1/console/opportunities/{jid_c}/checklist", {
                    "item_id": item_c,
                    "status": form.get("status", "pending"),
                })
                _redirect(self, f"/opportunities/{jid_c}") if st == 200 else _send_json(self, st, data)
                return

            if path == "/automation/create":
                st, data = state.broker_request("POST", "/v1/console/automation/create", {
                    "name": form.get("name", ""),
                    "action_kind": form.get("action_kind", ""),
                    "description": form.get("description", ""),
                })
                _redirect(self, "/automation") if st == 201 else _send_json(self, st, data)
                return

            m_awft = re.fullmatch(r"/automation/([A-Za-z0-9\-_]{3,64})/toggle", path)
            if m_awft:
                en_flag = form.get("enabled", "0") == "1"
                st, data = state.broker_request("POST", f"/v1/console/automation/{m_awft.group(1)}/toggle", {"enabled": en_flag})
                _redirect(self, "/automation") if st == 200 else _send_json(self, st, data)
                return

            m_awf = re.fullmatch(r"/automation/([A-Za-z0-9\-_]{3,64})/run", path)
            if m_awf:
                op_conf = str(form.get("operator_confirmation") or "").strip()
                if op_conf != "CONFIRM":
                    _send_json(self, 422, {"error": "Type CONFIRM to execute this scoped workflow template."})
                    return
                st, data = state.broker_request("POST", f"/v1/console/automation/{m_awf.group(1)}/run", {"operator_confirmation": op_conf})
                _redirect(self, "/automation") if st == 200 else _send_json(self, st, data)
                return

            if path == "/growth/goal":
                st, data = state.broker_request("POST", "/v1/console/growth/goal", {
                    "title": form.get("title", ""),
                    "skill_area": form.get("skill_area", ""),
                    "current_level": int(form.get("current_level", "1") or "1"),
                    "target_level": int(form.get("target_level", "3") or "3"),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/practice":
                st, data = state.broker_request("POST", "/v1/console/growth/practice", {
                    "topic": form.get("topic", ""),
                    "minutes": int(form.get("minutes", "30") or "30"),
                    "goal_id": form.get("goal_id", "") or None,
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/curriculum":
                st, data = state.broker_request("POST", "/v1/console/growth/curriculum", {
                    "title": form.get("title", ""),
                    "goal_id": form.get("goal_id", "") or None,
                    "resource_kind": form.get("resource_kind", "doc"),
                    "url": form.get("url", ""),
                    "est_hours": float(form.get("est_hours", "0") or "0"),
                    "notes": form.get("notes", ""),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/project":
                st, data = state.broker_request("POST", "/v1/console/growth/project", {
                    "title": form.get("title", ""),
                    "description": form.get("description", ""),
                    "repo_url": form.get("repo_url", ""),
                    "planned_milestone": form.get("planned_milestone", ""),
                    "due_date": form.get("due_date", ""),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/link-skill":
                st, data = state.broker_request("POST", "/v1/console/growth/link-skill", {
                    "project_id": form.get("project_id", ""),
                    "skill_name": form.get("skill_name", ""),
                    "fact_id": form.get("fact_id", "") or None,
                    "evidence_note": form.get("evidence_note", ""),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/target-role":
                st, data = state.broker_request("POST", "/v1/console/growth/target-role", {
                    "title": form.get("title", ""),
                    "required_skills": form.get("required_skills", ""),
                    "notes": form.get("notes", ""),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            if path == "/growth/review":
                st, data = state.broker_request("POST", "/v1/console/growth/review", {
                    "review_date": form.get("review_date", ""),
                    "summary_note": form.get("summary_note", ""),
                    "focus_next": form.get("focus_next", ""),
                })
                _redirect(self, "/growth") if st == 201 else _send_json(self, st, data)
                return

            _send_json(self, 404, {"error": "Not found."})

    return ConsoleHandler


def main() -> int:
    broker_tok = _read_secret(os.environ.get("CAREEROS_CONSOLE_TOKEN_FILE", "/run/secrets/console_broker_token"))
    pass_hash = _read_secret(os.environ.get("CAREEROS_CONSOLE_PASS_HASH_FILE", "/run/secrets/console_passphrase_hash"))
    session_secret = _read_secret(os.environ.get("CAREEROS_CONSOLE_SESSION_SECRET_FILE", "/run/secrets/console_session_secret"))
    if not pass_hash.startswith("$argon2id$"):
        raise RuntimeError("console_passphrase_hash must be an Argon2id hash (fail closed).")

    state = ConsoleState(broker_tok, pass_hash, session_secret)
    bind_ip = _resolve_bind_ip()
    srv = http.server.ThreadingHTTPServer((bind_ip, CONSOLE_PORT), make_handler(state))
    print(f"[console] listening on {bind_ip}:{CONSOLE_PORT}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
