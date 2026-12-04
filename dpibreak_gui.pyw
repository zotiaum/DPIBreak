#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dpibreak arayüzü
================
dpibreak.exe dosyasını (Go ile yazılmış motor) tek bir pencereden yönetir.
Ek kurulum gerektirmez: yalnızca Python 3 ve içindeki tkinter yeterlidir.

Kullanım: bu dosyayı dpibreak.exe ile AYNI klasöre koyun ve çift tıklayın.
(Sistem geneli mod için "Yönetici olarak yeniden başlat" düğmesini kullanın.)
"""

import ctypes
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk

if os.name == "nt":
    import winreg
else:
    winreg = None

try:
    import pystray
    from PIL import Image, ImageDraw
except ImportError:
    pystray = None
    Image = ImageDraw = None
import urllib.error
import urllib.request
from tkinter import filedialog, messagebox

# --------------------------------------------------------------------------
# Genel ayarlar
# --------------------------------------------------------------------------
# PyInstaller (onefile) ile paketlenince __file__ geçici bir klasörü gösterir;
# gerçek konum çalışan exe'nin bulunduğu klasördür.
FROZEN = bool(getattr(sys, "frozen", False))
APP_DIR = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
CONFIG_PATH = os.path.join(APP_DIR, "dpibreak_gui.json")
IS_WIN = os.name == "nt"

DEFAULTS = {
    "exe": "",
    "mode": "auto",
    "frag": "4",
    "proxy": "127.0.0.1:8890",
    "dns": "127.0.0.1:5354",
    "sysproxy": True,
    "autostart": False,
    "minimize_on_close": False,
}

# Renkler
BG = "#0e1117"
CARD = "#161b24"
FIELD = "#0f131a"
LINE = "#262d3b"
TEXT = "#e8ecf3"
MUTED = "#8b94a7"
DIM = "#4c5568"
ACCENT = "#4f8cff"
GREEN = "#2fd39a"
AMBER = "#ffb84d"
RED = "#ff5f6d"

FONT = ("Segoe UI", 10)
FONT_B = ("Segoe UI Semibold", 10)
FONT_S = ("Segoe UI", 9)
FONT_H = ("Segoe UI Semibold", 12)
FONT_BIG = ("Segoe UI Semibold", 20)
FONT_LOG = ("Consolas", 9)

MODE_NAMES = {"auto": "Otomatik", "proxy": "Proxy", "system": "Sistem geneli"}


# --------------------------------------------------------------------------
# Yardımcılar
# --------------------------------------------------------------------------
def blend(c1, c2, t):
    """c1 ile c2 arasında karışım (t=0 -> c1, t=1 -> c2)."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    m = [round(a[i] + (b[i] - a[i]) * t) for i in range(3)]
    return "#%02x%02x%02x" % tuple(m)


def rounded_rect(c, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return c.create_polygon(pts, smooth=True, **kw)


def is_admin():
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    return cfg


def save_config(cfg):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


ENGINE_NAMES = ("dpibreak.exe",) if IS_WIN else ("dpibreak.exe", "dpibreak")


def find_exe(configured=""):
    """Motoru (dpibreak.exe) otomatik bulur.

    Sırayla: kayıtlı yol -> arayüzün klasörü ve alt/üst klasörleri -> çalışma
    klasörü -> PATH. Kayıtlı yol artık yoksa sessizce bir sonrakine geçilir.
    """
    dirs = [APP_DIR, os.path.join(APP_DIR, "dpibreak"), os.path.join(APP_DIR, "bin"),
            os.path.dirname(APP_DIR), os.path.join(os.path.dirname(APP_DIR), "dpibreak"),
            os.getcwd(), getattr(sys, "_MEIPASS", "")]
    cands = [configured] if configured else []
    for d in dirs:
        if d:
            cands += [os.path.join(d, n) for n in ENGINE_NAMES]
    for n in ENGINE_NAMES:
        w = shutil.which(n)
        if w:
            cands.append(w)
    seen = set()
    for p in cands:
        if not p:
            continue
        p = os.path.abspath(p)
        if p in seen:
            continue
        seen.add(p)
        if os.path.isfile(p):
            return p
    return ""


# --------------------------------------------------------------------------
# Özel bileşenler
# --------------------------------------------------------------------------
class Card(tk.Canvas):
    """Yuvarlak köşeli kart. İçerik `inner` çerçevesine konur."""

    def __init__(self, parent, height=None, radius=16, pad=18, fill=CARD):
        kw = {"height": height} if height else {}
        super().__init__(parent, bg=parent["bg"], highlightthickness=0, **kw)
        self._fill, self._r, self._pad = fill, radius, pad
        self.inner = tk.Frame(self, bg=fill)
        self._win = self.create_window(pad, pad, window=self.inner, anchor="nw")
        self.bind("<Configure>", self._redraw)

    def _redraw(self, e):
        self.delete("bg")
        rounded_rect(self, 1, 1, e.width - 1, e.height - 1, self._r,
                     fill=self._fill, outline=LINE, tags="bg")
        self.tag_lower("bg")
        self.itemconfigure(self._win, width=max(e.width - 2 * self._pad, 10),
                           height=max(e.height - 2 * self._pad, 10))


class Btn(tk.Label):
    """Düz, üzerine gelince renk değiştiren düğme."""

    def __init__(self, parent, text, command, primary=False, bg=CARD, small=False):
        self._norm = ACCENT if primary else blend(bg, "#ffffff", 0.07)
        self._hover = blend(self._norm, "#ffffff", 0.12)
        super().__init__(parent, text=text, bg=self._norm, fg="white" if primary else TEXT,
                         font=FONT_S if small else FONT, padx=12 if small else 16,
                         pady=4 if small else 7, cursor="hand2", bd=0)
        self._cmd = command
        self._enabled = True
        self.bind("<Enter>", lambda e: self._enabled and self.configure(bg=self._hover))
        self.bind("<Leave>", lambda e: self.configure(bg=self._norm))
        self.bind("<Button-1>", lambda e: self._enabled and self._cmd())

    def set_enabled(self, on):
        self._enabled = on
        self.configure(fg=TEXT if on else DIM, cursor="hand2" if on else "arrow")


class Toggle(tk.Canvas):
    def __init__(self, parent, variable, bg=CARD):
        super().__init__(parent, width=46, height=26, bg=bg, highlightthickness=0, cursor="hand2")
        self.var = variable
        self.enabled = True
        self.bind("<Button-1>", self._click)
        variable.trace_add("write", lambda *a: self._draw())
        self._draw()

    def _click(self, _e):
        if self.enabled:
            self.var.set(not self.var.get())

    def set_enabled(self, on):
        self.enabled = on
        self._draw()

    def _draw(self):
        self.delete("all")
        on = self.var.get()
        col = ACCENT if on else "#2b3243"
        if not self.enabled:
            col = blend(col, BG, 0.5)
        rounded_rect(self, 1, 1, 45, 25, 12, fill=col, outline="")
        x = 33 if on else 13
        self.create_oval(x - 9, 4, x + 9, 22, fill="white" if self.enabled else MUTED, outline="")


class Segmented(tk.Frame):
    def __init__(self, parent, options, variable):
        super().__init__(parent, bg=FIELD, highlightthickness=1, highlightbackground=LINE)
        self.var = variable
        self.enabled = True
        self.labels = {}
        for val, text in options:
            lb = tk.Label(self, text=text, font=FONT, padx=13, pady=5, cursor="hand2", bd=0)
            lb.pack(side="left")
            lb.bind("<Button-1>", lambda e, v=val: self._pick(v))
            self.labels[val] = lb
        variable.trace_add("write", lambda *a: self._paint())
        self._paint()

    def _pick(self, v):
        if self.enabled:
            self.var.set(v)

    def _paint(self):
        for v, lb in self.labels.items():
            on = self.var.get() == v
            if on:
                lb.configure(bg=ACCENT if self.enabled else blend(ACCENT, BG, 0.5), fg="white")
            else:
                lb.configure(bg=FIELD, fg=MUTED if self.enabled else DIM)

    def set_enabled(self, on):
        self.enabled = on
        self._paint()


def make_entry(parent, variable, width=18):
    return tk.Entry(parent, textvariable=variable, width=width, font=FONT, bg=FIELD, fg=TEXT,
                    insertbackground=TEXT, relief="flat", highlightthickness=1,
                    highlightbackground=LINE, highlightcolor=ACCENT,
                    disabledbackground=FIELD, disabledforeground=DIM)


# --------------------------------------------------------------------------
# Ana uygulama
# --------------------------------------------------------------------------
class App:
    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        saved_exe = self.cfg.get("exe")
        self.exe = find_exe(saved_exe)
        self._exe_autofound = bool(self.exe) and os.path.abspath(saved_exe or "") != self.exe
        self.proc = None
        self.state = "stopped"     # stopped | starting | running | stopping | error
        self.want_stop = False
        self.failed = False
        self.used_mode = None
        self.started_at = 0.0
        self.phase = 0.0
        self.q = queue.Queue()
        self.log_lines = 0
        self.tray_icon = None
        self._tray_thread = None
        self._proxy_snapshot = None

        root.title("dpibreak")
        root.configure(bg=BG)
        root.geometry("980x720")
        root.minsize(900, 700)
        root.protocol("WM_DELETE_WINDOW", self.request_close)
        # Başlık çubuğundaki standart küçült düğmesini de tepsiye gönder.
        root.bind("<Unmap>", self._handle_window_unmap, add="+")

        self.v_mode = tk.StringVar(value=self.cfg["mode"])
        self.v_frag = tk.StringVar(value=str(self.cfg["frag"]))
        self.v_proxy = tk.StringVar(value=self.cfg["proxy"])
        self.v_dns = tk.StringVar(value=self.cfg["dns"])
        self.v_sysproxy = tk.BooleanVar(value=bool(self.cfg["sysproxy"]))
        self.v_autostart = tk.BooleanVar(value=bool(self.cfg["autostart"]))
        self.v_testhost = tk.StringVar(value="discord.com")
        self.v_mode.trace_add("write", lambda *a: self._refresh_notes())

        self._build()
        self._refresh_notes()
        self._set_state("stopped")
        self.log("Hazır. Başlatmak için büyük düğmeye tıklayın.", "muted")
        if self.exe:
            if self._exe_autofound:
                self.log("Motor otomatik bulundu: %s" % self.exe, "muted")
                self._save()
        else:
            self.log("dpibreak.exe bulunamadı. 'Motoru seç' ile dosyayı gösterin.", "warn")

        root.after(100, self._poll)
        root.after(40, self._tick)
        if self.cfg["autostart"] and self.exe:
            root.after(500, self.start)

    # ------------------------------------------------------------------ UI
    def _build(self):
        root = self.root
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)

        # ---- sol panel
        left = tk.Frame(root, bg=BG, width=340)
        left.grid(row=0, column=0, sticky="ns", padx=(26, 8), pady=24)
        left.grid_propagate(False)

        head = tk.Frame(left, bg=BG)
        head.pack(fill="x")
        tk.Label(head, text="dpibreak", font=("Segoe UI Semibold", 22), bg=BG, fg=TEXT).pack(anchor="w")
        tk.Label(head, text="Yerel DPI aşma aracı", font=FONT, bg=BG, fg=MUTED).pack(anchor="w")
        wbtns = tk.Frame(head, bg=BG)
        wbtns.place(relx=1.0, y=4, anchor="ne")
        Btn(wbtns, "Gizle", self.minimize, bg=BG, small=True).pack(side="left", padx=(0, 6))
        Btn(wbtns, "Çıkış", self.on_close, bg=BG, small=True).pack(side="left")

        self.power = tk.Canvas(left, width=240, height=240, bg=BG, highlightthickness=0, cursor="hand2")
        self.power.pack(pady=(26, 6))
        self.power.bind("<Button-1>", lambda e: self.toggle())

        self.lbl_state = tk.Label(left, text="", font=FONT_BIG, bg=BG, fg=TEXT)
        self.lbl_state.pack()
        self.lbl_sub = tk.Label(left, text="", font=FONT, bg=BG, fg=MUTED)
        self.lbl_sub.pack(pady=(2, 14))

        self.note_frame = tk.Frame(left, bg=BG)
        self.note_frame.pack(fill="x")
        self.lbl_note = tk.Label(self.note_frame, text="", font=FONT_S, bg=BG, fg=AMBER,
                                 wraplength=320, justify="left")
        self.lbl_note.pack(anchor="w")
        self.btn_admin = Btn(self.note_frame, "Yönetici olarak yeniden başlat", self.relaunch_admin,
                             primary=True, bg=BG, small=True)

        foot = tk.Frame(left, bg=BG)
        foot.pack(side="bottom", fill="x")
        self.lbl_exe = tk.Label(foot, text="", font=FONT_S, bg=BG, fg=MUTED, anchor="w",
                                wraplength=230, justify="left")
        self.lbl_exe.pack(side="left")
        Btn(foot, "Motoru seç", self.pick_exe, bg=BG, small=True).pack(side="right")

        # ---- sağ panel
        right = tk.Frame(root, bg=BG)
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 26), pady=24)

        # Ayarlar kartı
        sc = Card(right, height=300)
        sc.pack(fill="x")
        s = sc.inner
        tk.Label(s, text="Ayarlar", font=FONT_H, bg=CARD, fg=TEXT).pack(anchor="w")
        self.lbl_lock = tk.Label(s, text="", font=FONT_S, bg=CARD, fg=MUTED)
        self.lbl_lock.pack(anchor="w", pady=(0, 6))

        self.controls = []

        def row(title, desc=None):
            f = tk.Frame(s, bg=CARD)
            f.pack(fill="x", pady=5)
            lf = tk.Frame(f, bg=CARD)
            lf.pack(side="left")
            tk.Label(lf, text=title, font=FONT_B, bg=CARD, fg=TEXT).pack(anchor="w")
            if desc:
                tk.Label(lf, text=desc, font=FONT_S, bg=CARD, fg=MUTED).pack(anchor="w")
            rf = tk.Frame(f, bg=CARD)
            rf.pack(side="right")
            return rf

        seg = Segmented(row("Çalışma modu", "Sistem geneli: Discord masaüstü dahil"),
                        [("auto", "Otomatik"), ("proxy", "Proxy"), ("system", "Sistem geneli")], self.v_mode)
        seg.pack()
        self.controls.append(seg)

        seg2 = Segmented(row("TLS parça sayısı", "ClientHello kaç parçaya bölünsün"),
                         [(str(i), str(i)) for i in range(2, 9)], self.v_frag)
        seg2.pack()
        self.controls.append(seg2)

        ports = row("Yerel adresler", "Proxy ve DNS çözümleyici")
        e1 = make_entry(ports, self.v_proxy, 17)
        e1.pack(side="left", ipady=4, padx=(0, 8))
        e2 = make_entry(ports, self.v_dns, 17)
        e2.pack(side="left", ipady=4)
        self.controls += [e1, e2]

        t1 = Toggle(row("Windows sistem proxy'si", "Çalışırken otomatik aç, kapanınca geri al"), self.v_sysproxy)
        t1.pack()
        self.controls.append(t1)
        t2 = Toggle(row("Açılışta otomatik başlat", "Pencere açılınca korumayı başlat"), self.v_autostart)
        t2.pack()
        self.v_autostart.trace_add("write", lambda *a: self._save())


        # Kart yüksekliğini içeriğe (ve ekran ölçeğine) göre ayarla
        self.root.update_idletasks()
        sc.configure(height=s.winfo_reqheight() + 2 * 18)

        # Test kartı
        tc = Card(right, height=118)
        tc.pack(fill="x", pady=12)
        t = tc.inner
        top = tk.Frame(t, bg=CARD)
        top.pack(fill="x")
        tk.Label(top, text="Bağlantı testi", font=FONT_H, bg=CARD, fg=TEXT).pack(side="left")
        self.btn_test = Btn(top, "Test et", self.run_test, primary=True, small=True)
        self.btn_test.pack(side="right")
        ent = make_entry(top, self.v_testhost, 20)
        ent.pack(side="right", ipady=3, padx=8)
        ent.bind("<Return>", lambda e: self.run_test())
        chips = tk.Frame(t, bg=CARD)
        chips.pack(fill="x", pady=(8, 0))
        for h in ("discord.com", "youtube.com", "x.com", "wikipedia.org"):
            Btn(chips, h, lambda h=h: (self.v_testhost.set(h), self.run_test()), small=True).pack(side="left", padx=(0, 6))
        self.lbl_test = tk.Label(t, text="", font=FONT_S, bg=CARD, fg=MUTED, anchor="w")
        self.lbl_test.pack(fill="x", pady=(8, 0))

        # Günlük kartı
        lc = Card(right)
        lc.pack(fill="both", expand=True)
        l = lc.inner
        lh = tk.Frame(l, bg=CARD)
        lh.pack(fill="x")
        tk.Label(lh, text="Etkinlik günlüğü", font=FONT_H, bg=CARD, fg=TEXT).pack(side="left")
        Btn(lh, "Kopyala", self.copy_log, small=True).pack(side="right")
        Btn(lh, "Temizle", self.clear_log, small=True).pack(side="right", padx=6)
        self.txt = tk.Text(l, bg=FIELD, fg=TEXT, font=FONT_LOG, relief="flat", wrap="word",
                           highlightthickness=1, highlightbackground=LINE, padx=10, pady=8,
                           state="disabled", cursor="arrow", height=6)
        self.txt.pack(fill="both", expand=True, pady=(8, 0))
        self.txt.tag_configure("time", foreground=DIM)
        self.txt.tag_configure("muted", foreground=MUTED)
        self.txt.tag_configure("info", foreground=TEXT)
        self.txt.tag_configure("ok", foreground=GREEN)
        self.txt.tag_configure("warn", foreground=AMBER)
        self.txt.tag_configure("err", foreground=RED)

    # ----------------------------------------------------------- günlük
    def log(self, text, level="info"):
        self.txt.configure(state="normal")
        self.txt.insert("end", time.strftime("%H:%M:%S  "), "time")
        self.txt.insert("end", text + "\n", level)
        self.log_lines += 1
        if self.log_lines > 1500:
            self.txt.delete("1.0", "300.0")
            self.log_lines -= 299
        self.txt.see("end")
        self.txt.configure(state="disabled")

    def clear_log(self):
        self.txt.configure(state="normal")
        self.txt.delete("1.0", "end")
        self.txt.configure(state="disabled")
        self.log_lines = 0

    def copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.txt.get("1.0", "end"))
        self.log("Günlük panoya kopyalandı.", "muted")

    # --------------------------------------------------------- durumlar
    def _set_state(self, st):
        self.state = st
        text, sub = {
            "stopped": ("Kapalı", "Başlatmak için dokunun"),
            "starting": ("Başlatılıyor…", "Motor ayağa kalkıyor"),
            "running": ("Koruma açık", ""),
            "stopping": ("Durduruluyor…", "Ayarlar geri alınıyor"),
            "error": ("Hata", "Günlüğe bakın"),
        }[st]
        color = {"stopped": TEXT, "starting": AMBER, "running": GREEN,
                 "stopping": AMBER, "error": RED}[st]
        self.lbl_state.configure(text=text, fg=color)
        if st != "running":
            self.lbl_sub.configure(text=sub)
        busy = st in ("starting", "running", "stopping")
        for w in self.controls:
            if isinstance(w, tk.Entry):
                w.configure(state="disabled" if busy else "normal")
            else:
                w.set_enabled(not busy)
        self.lbl_lock.configure(text="Çalışırken ayarlar kilitli — değiştirmek için önce durdurun." if busy else "")

    def _refresh_notes(self):
        msgs, need_admin = [], False
        mode = self.v_mode.get()
        if mode in ("auto", "system"):
            if not is_admin():
                need_admin = True
                msgs.append("Sistem geneli mod için yönetici izni gerekir. İzin yoksa Proxy moduna düşülür.")
            if self.exe and not os.path.isfile(os.path.join(os.path.dirname(self.exe), "WinDivert.dll")):
                msgs.append("WinDivert.dll exe ile aynı klasörde bulunamadı; sistem geneli mod çalışmaz.")
        self.lbl_note.configure(text="\n".join(msgs))
        if need_admin and IS_WIN:
            self.btn_admin.pack(anchor="w", pady=(8, 0))
        else:
            self.btn_admin.pack_forget()
        self.lbl_exe.configure(text=("Motor: " + os.path.basename(self.exe)) if self.exe else "Motor bulunamadı")

    # ------------------------------------------------------- animasyon
    def _tick(self):
        self.phase = (self.phase + 0.012) % 1.0
        self._draw_power()
        if self.state == "running" and self.started_at:
            sec = int(time.time() - self.started_at)
            mode = MODE_NAMES.get(self.used_mode or "", "Proxy")
            self.lbl_sub.configure(text="%s modu  ·  %02d:%02d:%02d" % (mode, sec // 3600, sec // 60 % 60, sec % 60))
        self.root.after(40, self._tick)

    def _draw_power(self):
        c = self.power
        c.delete("all")
        cx = cy = 120
        color = {"stopped": DIM, "starting": AMBER, "running": GREEN,
                 "stopping": AMBER, "error": RED}[self.state]
        icon = {"stopped": MUTED}.get(self.state, color)

        if self.state == "running":
            for i in range(3):
                t = (self.phase * 2 + i / 3) % 1.0
                r = 84 + t * 30
                c.create_oval(cx - r, cy - r, cx + r, cy + r,
                              outline=blend(color, BG, 0.3 + 0.7 * t), width=2)
        c.create_oval(cx - 80, cy - 80, cx + 80, cy + 80, fill=blend(CARD, color, 0.06 if self.state != "stopped" else 0),
                      outline=blend(color, BG, 0.45 if self.state == "stopped" else 0.15), width=5)
        if self.state in ("starting", "stopping"):
            c.create_arc(cx - 80, cy - 80, cx + 80, cy + 80, start=-self.phase * 360 * 2, extent=100,
                         style="arc", outline=color, width=5)
        elif self.state in ("running", "error"):
            c.create_oval(cx - 80, cy - 80, cx + 80, cy + 80, outline=color, width=5)
        c.create_arc(cx - 28, cy - 28, cx + 28, cy + 28, start=120, extent=300, style="arc",
                     outline=icon, width=6)
        c.create_line(cx, cy - 38, cx, cy - 6, fill=icon, width=6, capstyle="round")

    # ---------------------------------------------------- motor kontrolü
    def toggle(self):
        if self.state in ("stopped", "error"):
            self.start()
        elif self.state == "running":
            self.stop()

    def _collect(self):
        proxy, dns = self.v_proxy.get().strip(), self.v_dns.get().strip()
        for name, val in (("Proxy", proxy), ("DNS", dns)):
            if not re.match(r"^[\w.\-]+:\d{1,5}$", val):
                messagebox.showwarning("dpibreak", "%s adresi 'ip:port' biçiminde olmalı (ör. 127.0.0.1:8890)." % name)
                return None
        return proxy, dns

    def _save(self):
        self.cfg.update({
            "exe": self.exe, "mode": self.v_mode.get(), "frag": self.v_frag.get(),
            "proxy": self.v_proxy.get().strip(), "dns": self.v_dns.get().strip(),
            "sysproxy": bool(self.v_sysproxy.get()), "autostart": bool(self.v_autostart.get()),
        })
        save_config(self.cfg)

    def _capture_system_proxy(self):
        """Windows proxy ayarlarını motor başlamadan önce yedekle."""
        if not IS_WIN or not self.v_sysproxy.get():
            return None
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        names = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect")
        snapshot = {}
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_QUERY_VALUE) as key:
                for name in names:
                    try:
                        value, value_type = winreg.QueryValueEx(key, name)
                        snapshot[name] = (True, value, value_type)
                    except FileNotFoundError:
                        snapshot[name] = (False, None, None)
        except OSError as ex:
            self.log("Windows proxy ayarları yedeklenemedi: %s" % ex, "warn")
            return None
        return snapshot

    def _restore_system_proxy(self):
        """Motor kapandıktan sonra Windows proxy ayarlarını önceki hâline döndür."""
        snapshot = self._proxy_snapshot
        if not IS_WIN or snapshot is None:
            return
        self._proxy_snapshot = None
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                for name, (existed, value, value_type) in snapshot.items():
                    try:
                        if existed:
                            winreg.SetValueEx(key, name, 0, value_type, value)
                        else:
                            try:
                                winreg.DeleteValue(key, name)
                            except FileNotFoundError:
                                pass
                    except OSError as ex:
                        self.log("Proxy ayarı geri yüklenemedi (%s): %s" % (name, ex), "warn")
            # Windows'a Internet Settings değişikliğini bildir.
            try:
                wininet = ctypes.windll.Wininet
                wininet.InternetSetOptionW(None, 39, None, 0)  # SETTINGS_CHANGED
                wininet.InternetSetOptionW(None, 37, None, 0)  # REFRESH
            except Exception:
                pass
            self.log("Windows proxy ayarları önceki hâline döndürüldü.", "ok")
        except OSError as ex:
            self.log("Windows proxy ayarları geri yüklenemedi: %s" % ex, "err")

    def start(self):
        if self.proc or self.state in ("starting", "running", "stopping"):
            return
        if not self.exe or not os.path.isfile(self.exe):
            self.exe = find_exe(self.cfg.get("exe"))
            if self.exe:
                self.log("Motor otomatik bulundu: %s" % self.exe, "muted")
                self._refresh_notes()
        if not self.exe:
            self.pick_exe()
            if not self.exe:
                return
        got = self._collect()
        if not got:
            return
        proxy, dns = got
        self._save()
        self._proxy_snapshot = self._capture_system_proxy()

        args = [self.exe, "-console", "-v", "-autostart=false",
                "-mode", self.v_mode.get(), "-proxy", proxy, "-dns", dns,
                "-frag", self.v_frag.get(),
                "-system-proxy=" + ("true" if self.v_sysproxy.get() else "false")]
        try:
            self.proc = subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                cwd=os.path.dirname(self.exe), bufsize=0,
                creationflags=0x08000000 if IS_WIN else 0)  # CREATE_NO_WINDOW
        except Exception as ex:
            self.proc = None
            self._restore_system_proxy()
            self.log("Motor çalıştırılamadı: %s" % ex, "err")
            self._set_state("error")
            return

        self.want_stop = False
        self.failed = False
        self.used_mode = None
        self.started_at = 0.0
        self._set_state("starting")
        self.log("Başlatılıyor (mod: %s, parça: %s)…" % (MODE_NAMES[self.v_mode.get()], self.v_frag.get()), "muted")
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
        self._send("baslat")
        proc = self.proc
        self.root.after(15000, lambda: self._start_timeout(proc))

    def _start_timeout(self, proc):
        if proc is self.proc and self.state == "starting":
            self.log("Motor zamanında yanıt vermedi, durduruluyor.", "err")
            try:
                proc.kill()
            except Exception:
                pass

    def _send(self, line):
        try:
            self.proc.stdin.write((line + "\n").encode())
        except Exception:
            pass

    def stop(self):
        p = self.proc
        if not p or self.state not in ("running", "starting"):
            return
        self.want_stop = True
        self._set_state("stopping")
        self.log("Durduruluyor…", "muted")
        self._send("cik")

        def reap():
            try:
                p.wait(6)
            except subprocess.TimeoutExpired:
                try:
                    p.kill()
                except Exception:
                    pass
        threading.Thread(target=reap, daemon=True).start()

    def _reader(self, p):
        try:
            for raw in iter(p.stdout.readline, b""):
                self.q.put(("line", p, raw.decode("utf-8", "replace").rstrip("\r\n")))
        except Exception:
            pass
        code = p.wait()
        self.q.put(("exit", p, code))

    # ----------------------------------------------------- olay döngüsü
    def _poll(self):
        try:
            while True:
                ev = self.q.get_nowait()
                if ev[0] == "line" and ev[1] is self.proc:
                    self._on_line(ev[2])
                elif ev[0] == "exit" and ev[1] is self.proc:
                    self._on_exit(ev[2])
                elif ev[0] == "log":
                    self.log(ev[2], ev[1])
                elif ev[0] == "test":
                    self.lbl_test.configure(text=ev[2], fg=ev[1])
                    self.btn_test.set_enabled(True)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _on_line(self, line):
        while line.startswith("> "):
            line = line[2:]
        line = line.strip()
        if not line or line.startswith("dpibreak - ") or line.startswith("komutlar:"):
            return
        # Motorun kendi zaman damgasını at (arayüz kendisi ekliyor)
        line = re.sub(r"^\d{2}:\d{2}:\d{2}\s+", "", line)

        level = "info"
        low = line.lower()
        if line.startswith("durum: calisiyor"):
            self.started_at = time.time()
            self._set_state("running")
            level = "ok"
            self.log("Koruma açık." + (" Etkin mod: %s." % MODE_NAMES.get(self.used_mode, self.used_mode)
                                       if self.used_mode else ""), "ok")
            return
        m = re.search(r"mod:\s*(\w+)", line)
        if m and "calisiyor" in low:
            self.used_mode = m.group(1)
        if "hata" in low or "error" in low:
            level = "err"
            if self.state == "starting" and "hatasi" in low and not self.failed:
                self.failed = True
                self.log(line, level)
                self.log("Başlatılamadı. Genellikle port başka bir programda kullanılıyordur — "
                         "ayarlardan farklı bir DNS/Proxy portu deneyin.", "warn")
                self.want_stop = True
                self._send("cik")
                return
        elif "geciliyor" in low or "kullanilamiyor" in low or "bulunamadi" in low:
            level = "warn"
        elif "durduruldu" in low:
            level = "muted"
        self.log(line, level)

    def _on_exit(self, code):
        was_running = self.state in ("running", "starting")
        self.proc = None
        self._restore_system_proxy()
        self.started_at = 0.0
        if self.failed:
            self._set_state("error")
        elif self.want_stop:
            self._set_state("stopped")
            self.log("Durduruldu.", "muted")
        elif was_running:
            self._set_state("error")
            self.log("Motor beklenmedik şekilde kapandı (kod %s)." % code, "err")
        else:
            self._set_state("stopped")
        self.want_stop = False

    # ------------------------------------------------------- diğer işler
    def pick_exe(self):
        p = filedialog.askopenfilename(title="dpibreak.exe dosyasını seçin",
                                       filetypes=[("Çalıştırılabilir", "*.exe"), ("Tümü", "*.*")])
        if p:
            self.exe = os.path.abspath(p)
            self._save()
            self.log("Motor seçildi: %s" % self.exe, "muted")
            self._refresh_notes()

    def relaunch_admin(self):
        if not IS_WIN:
            return
        if self.proc:
            self.on_close(destroy=False)
        py = sys.executable
        if FROZEN:
            params = ""
        else:
            script = os.path.abspath(sys.argv[0])
            if py.lower().endswith("python.exe"):
                pw = py[:-10] + "pythonw.exe"
                if os.path.isfile(pw):
                    py = pw
            params = '"%s"' % script
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", py, params, APP_DIR, 1)
        if rc > 32:
            self.root.destroy()
        else:
            self.log("Yönetici izni verilmedi.", "warn")

    def run_test(self):
        host = self.v_testhost.get().strip().replace("https://", "").replace("http://", "").split("/")[0]
        if not host:
            return
        self.btn_test.set_enabled(False)
        self.lbl_test.configure(text="Test ediliyor: %s …" % host, fg=MUTED)
        exe = self.exe

        def work():
            parts, ok = [], False
            # 1) DoH ile çözümleme (motorun kendi -check komutu)
            if exe:
                try:
                    r = subprocess.run([exe, "-check", host], capture_output=True, text=True, timeout=12,
                                       creationflags=0x08000000 if IS_WIN else 0)
                    ips = [x for x in r.stdout.split() if x]
                    parts.append("DNS: " + (ips[0] + (" (+%d)" % (len(ips) - 1) if len(ips) > 1 else "")
                                             if ips else "çözülemedi"))
                except Exception:
                    parts.append("DNS: zaman aşımı")
            # 2) HTTPS bağlantısı (Windows sistem proxy ayarını kullanır)
            t0 = time.time()
            try:
                req = urllib.request.Request("https://" + host, method="HEAD",
                                             headers={"User-Agent": "Mozilla/5.0"})
                urllib.request.urlopen(req, timeout=10).close()
                ok = True
                parts.append("HTTPS: %d ms" % ((time.time() - t0) * 1000))
            except urllib.error.HTTPError:
                ok = True   # sunucu yanıt verdi (403/405 vb.) → erişim var
                parts.append("HTTPS: %d ms" % ((time.time() - t0) * 1000))
            except Exception:
                parts.append("HTTPS: erişilemedi")
            msg = "%s  →  %s" % (host, "  ·  ".join(parts))
            self.q.put(("test", GREEN if ok else RED, ("✓ " if ok else "✗ ") + msg))
            self.q.put(("log", "ok" if ok else "err", "Test: " + msg))

        threading.Thread(target=work, daemon=True).start()

    def _create_tray_icon(self):
        """Bildirim alanı için dpibreak simgesi oluşturur."""
        image = Image.new("RGBA", (64, 64), (14, 17, 23, 255))
        draw = ImageDraw.Draw(image)
        draw.ellipse((7, 7, 57, 57), outline=(79, 140, 255, 255), width=6)
        draw.arc((21, 17, 43, 43), start=45, end=315, fill=(232, 236, 243, 255), width=5)
        draw.line((32, 10, 32, 29), fill=(232, 236, 243, 255), width=5)
        return image

    def _show_from_tray(self, icon=None, item=None):
        self.root.after(0, self._restore_window)

    def _restore_window(self):
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.focus_force()

    def _exit_from_tray(self, icon=None, item=None):
        self.root.after(0, self.on_close)

    def _start_tray(self):
        if pystray is None:
            messagebox.showerror(
                "dpibreak",
                "Sistem tepsisine küçültme için pystray ve Pillow gerekli.\\n\\n"
                "Komut İstemi'nde şu komutu çalıştırın:\\n"
                "py -m pip install pystray pillow"
            )
            return False
        if self.tray_icon is None:
            menu = pystray.Menu(
                pystray.MenuItem("dpibreak'i aç", self._show_from_tray, default=True),
                pystray.MenuItem("Çıkış", self._exit_from_tray)
            )
            self.tray_icon = pystray.Icon(
                "dpibreak", self._create_tray_icon(), "dpibreak", menu
            )
            self._tray_thread = threading.Thread(target=self.tray_icon.run, daemon=True)
            self._tray_thread.start()
        return True

    def _handle_window_unmap(self, event=None):
        """Windows başlık çubuğundaki küçült düğmesine basılınca tepsiye gizle."""
        if event is not None and event.widget is self.root:
            if self.root.state() == "iconic":
                self.root.after_idle(self.minimize)

    def minimize(self):
        """Pencereyi görev çubuğundan kaldırıp saat yanındaki alana gizler."""
        if self._start_tray():
            self.root.withdraw()

    def request_close(self):
        """Pencerenin X düğmesi her zaman uygulamadan tamamen çıkar."""
        self.on_close()

    def on_close(self, destroy=True):
        p = self.proc
        if p:
            self.want_stop = True
            self._send("cik")
            try:
                p.wait(5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self._restore_system_proxy()
        self._save()
        if self.tray_icon is not None:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
            self.tray_icon = None
        if destroy:
            self.root.destroy()


def main():
    if IS_WIN:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
