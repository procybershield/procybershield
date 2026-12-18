"""The Firewall page: mode buttons, status, and the live connection monitor."""
import os
import tkinter.filedialog as filedialog
import tkinter.messagebox as messagebox

import customtkinter as ctk

from src.core import firewall as fw

REFRESH_MS = 3000
MAX_ROWS = 60
BLUE = ("#3B8ED0", "#1F6AA5")


class FirewallPage(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)
        self.prompted: set[str] = set()   # Smart Guard: apps already asked about this session
        self.prompt_open = False

        ctk.CTkLabel(
            self, text="Firewall", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        self.status_label = ctk.CTkLabel(self, text="", anchor="w", justify="left")
        self.status_label.grid(row=1, column=0, sticky="ew", pady=(0, 8))

        # Mode buttons
        modes_frame = ctk.CTkFrame(self, fg_color="transparent")
        modes_frame.grid(row=2, column=0, sticky="ew")
        self.mode_buttons: dict[str, ctk.CTkButton] = {}
        for i, mode in enumerate(fw.MODES):
            modes_frame.grid_columnconfigure(i, weight=1)
            btn = ctk.CTkButton(
                modes_frame,
                text=mode,
                fg_color=BLUE,
                command=lambda m=mode: self.set_mode(m),
            )
            btn.grid(row=0, column=i, sticky="ew", padx=4)
            self.mode_buttons[mode] = btn

        # Extra actions
        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=3, column=0, sticky="ew", pady=8)
        self.restore_btn = ctk.CTkButton(
            actions, text="Restore normal", fg_color="#2E7D32", hover_color="#1B5E20",
            command=self.restore,
        )
        self.restore_btn.pack(side="left", padx=(0, 8))
        self.allow_btn = ctk.CTkButton(
            actions, text="Allow an app...", command=self.allow_app
        )
        self.allow_btn.pack(side="left")

        # Live monitor
        ctk.CTkLabel(
            self, text="Live connections (established outbound)",
            font=ctk.CTkFont(size=14, weight="bold"),
        ).grid(row=4, column=0, sticky="nw", pady=(4, 0))

        self.table = ctk.CTkScrollableFrame(self, corner_radius=12)
        self.table.grid(row=4, column=0, sticky="nsew", pady=(30, 0))
        self.table.grid_columnconfigure(0, weight=3)
        self.table.grid_columnconfigure(1, weight=2)
        self.table.grid_columnconfigure((2, 3, 4), weight=1)

        self._refresh()

    # ---------- helpers ----------
    def _notify(self, message: str, ok: bool) -> None:
        if ok:
            messagebox.showinfo("CyberShield", message)
        else:
            messagebox.showerror("CyberShield", message)

    def _update_status(self) -> None:
        admin = fw.is_admin()
        mode = fw.current_mode()

        if not admin:
            text = ("View only: CyberShield is not running as Administrator. "
                    "Right-click it and choose Run as administrator to change rules.")
            color = "orange"
        elif mode == fw.MODE_KILL:
            text = "Emergency Kill-Switch is ON: all internet traffic is blocked. Click Restore normal to reconnect."
            color = "red"
        elif mode:
            text = f"Active mode: {mode}"
            color = "#4CAF50"
        else:
            text = "No protection mode is active."
            color = "gray60"

        self.status_label.configure(text=text, text_color=color)
        state = "normal" if admin else "disabled"
        for m, btn in self.mode_buttons.items():
            btn.configure(state=state, fg_color="#2E7D32" if m == mode else BLUE)
        self.restore_btn.configure(state=state)
        self.allow_btn.configure(state=state)

    # ---------- actions ----------
    def set_mode(self, mode: str) -> None:
        if mode == fw.MODE_KILL:
            confirmed = messagebox.askyesno(
                "Emergency Kill-Switch",
                "This blocks ALL internet traffic on this PC, including browsers, "
                "updates and remote tools, until you click Restore normal.\n\nContinue?",
                icon="warning",
            )
            if not confirmed:
                return
        ok, msg = fw.apply_mode(mode)
        self._notify(msg, ok)
        self._update_status()

    def restore(self) -> None:
        ok, msg = fw.clear_mode()
        self._notify(
            "Normal connectivity restored. Block rules you added still apply." if ok else msg,
            ok,
        )
        self._update_status()

    def allow_app(self) -> None:
        path = filedialog.askopenfilename(
            title="Choose an app to allow", filetypes=[("Programs", "*.exe")]
        )
        if not path:
            return
        fw.add_allowed_app(path)
        if fw.current_mode() == fw.MODE_STRICT:
            fw.apply_mode(fw.MODE_STRICT)  # re-apply so the new app is allowed now
        self._notify(f"Allowed: {os.path.basename(path)}", True)
        self._update_status()

    def _block_app(self, exe: str) -> None:
        if not exe:
            self._notify("Could not find this app's file path.", False)
            return
        ok, msg = fw.block_app(exe)
        self._notify(f"Blocked {os.path.basename(exe)}." if ok else msg, ok)

    def _block_ip(self, ip: str) -> None:
        ok, msg = fw.block_ip(ip)
        self._notify(f"Blocked {ip}." if ok else msg, ok)

    def _kill(self, pid: int, app: str) -> None:
        if not messagebox.askyesno("Kill process", f"End {app} (PID {pid})?"):
            return
        ok, msg = fw.kill_process(pid)
        if not ok:
            self._notify(msg, False)

    # ---------- monitor drawing ----------
    def _draw_connections(self, conns: list[fw.Connection]) -> None:
        for widget in self.table.winfo_children():
            widget.destroy()

        headers = ["App", "Remote", "PID", "", ""]
        for col, text in enumerate(headers):
            ctk.CTkLabel(
                self.table, text=text, font=ctk.CTkFont(weight="bold")
            ).grid(row=0, column=col, sticky="w", padx=6, pady=(4, 2))

        admin = fw.is_admin()
        seen: set[tuple[int, str]] = set()
        row = 1
        for c in conns:
            key = (c.pid, c.remote_ip)
            if key in seen:
                continue
            seen.add(key)
            if row > MAX_ROWS:
                break
            ctk.CTkLabel(self.table, text=c.app).grid(row=row, column=0, sticky="w", padx=6)
            ctk.CTkLabel(
                self.table, text=f"{c.remote_ip}:{c.remote_port}", text_color="gray60"
            ).grid(row=row, column=1, sticky="w", padx=6)
            ctk.CTkLabel(self.table, text=str(c.pid)).grid(row=row, column=2, sticky="w", padx=6)
            ctk.CTkButton(
                self.table, text="Block App", width=90,
                state="normal" if admin else "disabled",
                command=lambda e=c.exe: self._block_app(e),
            ).grid(row=row, column=3, padx=4, pady=2)
            ctk.CTkButton(
                self.table, text="Block IP", width=80,
                state="normal" if admin else "disabled",
                command=lambda ip=c.remote_ip: self._block_ip(ip),
            ).grid(row=row, column=4, padx=4, pady=2)
            row += 1

        if row == 1:
            ctk.CTkLabel(self.table, text="No active outbound connections.", text_color="gray60").grid(
                row=1, column=0, columnspan=5, sticky="w", padx=6, pady=8
            )

    # ---------- Smart Guard ----------
    def _check_smart_guard(self, conns: list[fw.Connection]) -> None:
        if fw.current_mode() != fw.MODE_SMART or self.prompt_open:
            return
        for c in conns:
            if (fw.is_untrusted_path(c.exe)
                    and c.exe not in self.prompted
                    and not fw.is_approved(c.exe)):
                self.prompt_open = True
                self._show_prompt(c)
                return

    def _show_prompt(self, conn: fw.Connection) -> None:
        win = ctk.CTkToplevel(self)
        win.title("CyberShield: new app is connecting")
        win.geometry("480x240")
        win.attributes("-topmost", True)

        ctk.CTkLabel(
            win,
            text="A program outside Windows and Program Files is connecting to the internet.",
            wraplength=430, justify="left",
        ).pack(padx=20, pady=(20, 6), anchor="w")
        ctk.CTkLabel(
            win, text=f"{conn.app}  ->  {conn.remote_ip}:{conn.remote_port}",
            font=ctk.CTkFont(weight="bold"),
        ).pack(padx=20, anchor="w")
        ctk.CTkLabel(
            win, text=conn.exe, text_color="gray60", wraplength=430,
            font=ctk.CTkFont(size=11), justify="left",
        ).pack(padx=20, pady=(4, 0), anchor="w")

        buttons = ctk.CTkFrame(win, fg_color="transparent")
        buttons.pack(pady=16)

        def decide(block: bool) -> None:
            self.prompted.add(conn.exe)
            if block:
                ok, msg = fw.block_app(conn.exe)
                if not ok:
                    self._notify(msg, False)
            else:
                fw.approve_app(conn.exe)
            self.prompt_open = False
            win.destroy()

        ctk.CTkButton(buttons, text="Allow", width=120, command=lambda: decide(False)).pack(side="left", padx=8)
        ctk.CTkButton(
            buttons, text="Block App", width=120,
            fg_color="#B33A3A", hover_color="#8A2C2C",
            command=lambda: decide(True),
        ).pack(side="left", padx=8)
        # Closing the window without choosing only silences it for this session.
        win.protocol("WM_DELETE_WINDOW", lambda: decide(False))

    # ---------- refresh loop ----------
    def _refresh(self) -> None:
        self._update_status()
        if self.winfo_ismapped():
            conns = fw.list_connections()
            self._draw_connections(conns)
            self._check_smart_guard(conns)
        self.after(REFRESH_MS, self._refresh)
