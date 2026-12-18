"""The Ad Blocker page: hosts-file sinkhole, C2 blocking, and whitelist."""
import threading
import tkinter.messagebox as messagebox

import customtkinter as ctk

from src.core import adblocker as ab
from src.core import firewall as fw

BLUE = ("#3B8ED0", "#1F6AA5")


class AdBlockPage(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self, text="Ad & Tracker Blocker", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        self.status_label = ctk.CTkLabel(self, text="", anchor="w", justify="left", wraplength=760)
        self.status_label.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        # Sinkhole section
        sink = ctk.CTkFrame(self, corner_radius=12)
        sink.grid(row=2, column=0, sticky="ew", pady=6)
        sink.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(sink, text="System-wide ad & tracker blocking",
                     font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        ctk.CTkLabel(sink, text="Uses the StevenBlack hosts list. Changes apply to every app on this PC.",
                     text_color="gray60").grid(row=1, column=0, sticky="w", padx=16, pady=(2, 8))
        row_btns = ctk.CTkFrame(sink, fg_color="transparent")
        row_btns.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 12))
        self.sink_on_btn = ctk.CTkButton(row_btns, text="Turn on / update", fg_color=BLUE,
                                         command=self._sink_on)
        self.sink_on_btn.pack(side="left", padx=4)
        self.sink_off_btn = ctk.CTkButton(row_btns, text="Turn off", command=self._sink_off)
        self.sink_off_btn.pack(side="left", padx=4)
        self.restore_btn = ctk.CTkButton(row_btns, text="Restore original hosts file",
                                         fg_color="#7A5C1E", hover_color="#5C4416",
                                         command=self._restore)
        self.restore_btn.pack(side="left", padx=4)

        # C2 section
        c2 = ctk.CTkFrame(self, corner_radius=12)
        c2.grid(row=3, column=0, sticky="ew", pady=6)
        c2.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(c2, text="Botnet C2 IP blocking",
                     font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        ctk.CTkLabel(c2, text="Blocks outbound connections to known command-and-control servers (Abuse.ch Feodo).",
                     text_color="gray60").grid(row=1, column=0, sticky="w", padx=16, pady=(2, 8))
        c2_btns = ctk.CTkFrame(c2, fg_color="transparent")
        c2_btns.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 12))
        self.c2_on_btn = ctk.CTkButton(c2_btns, text="Turn on / update", fg_color=BLUE,
                                       command=self._c2_on)
        self.c2_on_btn.pack(side="left", padx=4)
        self.c2_off_btn = ctk.CTkButton(c2_btns, text="Turn off", command=self._c2_off)
        self.c2_off_btn.pack(side="left", padx=4)

        # Whitelist section
        wl = ctk.CTkFrame(self, corner_radius=12)
        wl.grid(row=4, column=0, sticky="ew", pady=6)
        wl.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(wl, text="Whitelist (never block these domains)",
                     font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(12, 0))
        self.wl_entry = ctk.CTkEntry(wl, placeholder_text="example.com")
        self.wl_entry.grid(row=1, column=0, sticky="ew", padx=(16, 8), pady=(8, 12))
        ctk.CTkButton(wl, text="Add", width=90, command=self._add_whitelist).grid(
            row=1, column=1, padx=(0, 16), pady=(8, 12))
        self.wl_label = ctk.CTkLabel(wl, text="", text_color="gray60", anchor="w", justify="left", wraplength=740)
        self.wl_label.grid(row=2, column=0, columnspan=2, sticky="w", padx=16, pady=(0, 12))

        self._refresh_status()

    # ---------- helpers ----------
    def _notify(self, message: str, ok: bool) -> None:
        if ok:
            messagebox.showinfo("CyberShield", message)
        else:
            messagebox.showerror("CyberShield", message)

    def _busy(self, work, on_done) -> None:
        """Run slow network and file work off the UI thread, then report the result."""
        self._set_buttons("disabled")
        self.status_label.configure(text="Working... this can take a minute.", text_color="gray60")

        def runner():
            result = work()
            self.after(0, lambda: self._finish(result, on_done))

        threading.Thread(target=runner, daemon=True).start()

    def _finish(self, result, on_done) -> None:
        self._set_buttons("normal")
        ok, msg = result
        self._notify(msg, ok)
        self._refresh_status()
        on_done()

    def _set_buttons(self, state: str) -> None:
        for btn in (self.sink_on_btn, self.sink_off_btn, self.restore_btn, self.c2_on_btn, self.c2_off_btn):
            btn.configure(state=state)

    def _refresh_status(self) -> None:
        admin = fw.is_admin()
        status = ab.adblock_status()
        parts = []
        if not admin:
            parts.append("View only: run CyberShield as Administrator to change these settings.")
        parts.append(
            f"Ad blocking: {'ON' if status['on'] else 'OFF'}"
            + (f" ({status['domains']} domains, updated {status['updated']})" if status["on"] else "")
        )
        parts.append(f"Original hosts backup: {'available' if status['has_backup'] else 'not yet created'}")
        self.status_label.configure(
            text="\n".join(parts),
            text_color="orange" if not admin else ("#4CAF50" if status["on"] else "gray60"),
        )
        state = "normal" if admin else "disabled"
        for btn in (self.sink_on_btn, self.sink_off_btn, self.restore_btn, self.c2_on_btn, self.c2_off_btn):
            btn.configure(state=state)
        self.wl_entry.configure(state=state)
        domains = ab.load_whitelist()
        self.wl_label.configure(text=("Whitelisted: " + ", ".join(domains)) if domains else "No domains whitelisted.")

    # ---------- actions ----------
    def _sink_on(self) -> None:
        self._busy(ab.enable_adblock, lambda: None)

    def _sink_off(self) -> None:
        self._busy(ab.disable_adblock, lambda: None)

    def _restore(self) -> None:
        if not messagebox.askyesno(
            "Restore hosts file",
            "This replaces your hosts file with the backup taken before CyberShield first changed it.\n\nContinue?",
        ):
            return
        self._busy(ab.restore_hosts_backup, lambda: None)

    def _c2_on(self) -> None:
        self._busy(ab.enable_c2_blocking, lambda: None)

    def _c2_off(self) -> None:
        self._busy(ab.disable_c2_blocking, lambda: None)

    def _add_whitelist(self) -> None:
        ok, msg = ab.add_whitelist_domain(self.wl_entry.get())
        if ok:
            self.wl_entry.delete(0, "end")
        self._notify(msg, ok)
        self._refresh_status()
