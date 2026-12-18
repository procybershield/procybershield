"""The Guard page: browser-file watch, clipboard watch, and the alert log."""
import threading
import time
import tkinter as tk
import tkinter.messagebox as messagebox

import customtkinter as ctk

from src.core import firewall as fw
from src.core import infostealer_guard as ig

SCAN_SECONDS = 8
CLIP_MS = 1000
BLUE = ("#3B8ED0", "#1F6AA5")


class InfostealerPage(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self.enabled = False
        self.scanning = False
        self.last_scan = 0.0
        self.clip = ig.ClipboardWatch()
        self.alerted: set[tuple[int, str]] = set()
        self.last_hit: ig.Hit | None = None
        self.current_alert = ""

        ctk.CTkLabel(
            self, text="Infostealer & Clipboard Guard",
            font=ctk.CTkFont(size=24, weight="bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        self.status = ctk.CTkLabel(self, text="", anchor="w", justify="left", wraplength=760)
        self.status.grid(row=1, column=0, sticky="ew", pady=(0, 8))

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=2, column=0, sticky="w", pady=(0, 8))
        self.toggle_btn = ctk.CTkButton(btns, text="Start guard", fg_color=BLUE, command=self._toggle)
        self.toggle_btn.pack(side="left", padx=4)
        self.block_btn = ctk.CTkButton(btns, text="Block last app", state="disabled", command=self._block_last)
        self.block_btn.pack(side="left", padx=4)
        self.kill_btn = ctk.CTkButton(
            btns, text="End last process", state="disabled",
            fg_color="#B33A3A", hover_color="#8A2C2C", command=self._kill_last,
        )
        self.kill_btn.pack(side="left", padx=4)
        ctk.CTkButton(btns, text="Dismiss alert", command=self._dismiss).pack(side="left", padx=4)

        self.log = ctk.CTkTextbox(self, corner_radius=12)
        self.log.grid(row=3, column=0, sticky="nsew")
        self._log("Guard is off. Start it to watch browser password and cookie files and the clipboard.")

        self._update_status()
        self._tick()

    # ---------- helpers ----------
    def _log(self, text: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.log.configure(state="normal")
        self.log.insert("end", f"[{stamp}] {text}\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _update_status(self) -> None:
        if not self.enabled:
            text, color = "Guard is off.", "gray60"
        elif self.current_alert:
            text, color = f"ALERT: {self.current_alert}", "red"
        else:
            text, color = "Guard is on. No suspicious activity seen.", "#4CAF50"
        if not fw.is_admin():
            text += "\nRun as Administrator for fuller coverage of other programs' files."
        self.status.configure(text=text, text_color=color)

    # ---------- controls ----------
    def _toggle(self) -> None:
        self.enabled = not self.enabled
        self.toggle_btn.configure(text="Stop guard" if self.enabled else "Start guard")
        if self.enabled:
            self.clip = ig.ClipboardWatch()
            self.last_scan = 0.0
            self._log("Guard started.")
        else:
            self._log("Guard stopped.")
        self._update_status()

    def _dismiss(self) -> None:
        self.current_alert = ""
        self._update_status()

    def _block_last(self) -> None:
        hit = self.last_hit
        if hit is None or not hit.exe:
            messagebox.showerror("CyberShield", "No app path is available to block.")
            return
        ok, msg = fw.block_app(hit.exe)
        self._log(f"Block app {hit.name}: {'done' if ok else msg}")
        if ok:
            messagebox.showinfo("CyberShield", f"Blocked outbound traffic for {hit.name}.")
        else:
            messagebox.showerror("CyberShield", msg)

    def _kill_last(self) -> None:
        hit = self.last_hit
        if hit is None:
            return
        if not messagebox.askyesno("End process", f"End {hit.name} (PID {hit.pid})?"):
            return
        ok, msg = fw.kill_process(hit.pid)
        self._log(f"End {hit.name} (PID {hit.pid}): {'done' if ok else msg}")
        if not ok:
            messagebox.showerror("CyberShield", msg)

    # ---------- refresh loop ----------
    def _tick(self) -> None:
        if self.enabled:
            self._check_clipboard()
            now = time.time()
            if not self.scanning and now - self.last_scan >= SCAN_SECONDS:
                self.last_scan = now
                self.scanning = True
                threading.Thread(target=self._scan_worker, daemon=True).start()
        self.after(CLIP_MS, self._tick)

    def _check_clipboard(self) -> None:
        try:
            text = self.clipboard_get()
        except tk.TclError:
            return
        warning = self.clip.check(text, time.time())
        if warning:
            self.current_alert = warning
            self._log(f"ALERT: {warning}")
            self._update_status()

    def _scan_worker(self) -> None:
        try:
            hits = ig.scan_once(ig.protected_files())
        except Exception:
            hits = []
        self.after(0, lambda: self._on_scan(hits))

    def _on_scan(self, hits: list[ig.Hit]) -> None:
        self.scanning = False
        for hit in hits:
            key = (hit.pid, hit.path)
            if key in self.alerted:
                continue
            self.alerted.add(key)
            self.last_hit = hit
            self.current_alert = f"{hit.name} is reading browser password or cookie files."
            self._log(f"ALERT: {hit.name} (PID {hit.pid}) has {hit.path} open. Path: {hit.exe or 'unknown'}")
            self.block_btn.configure(state="normal" if hit.exe else "disabled")
            self.kill_btn.configure(state="normal")
        self._update_status()
