"""The Vault page: create or unlock the vault, manage entries, copy with auto-clear."""
import threading
import time
import tkinter as tk
import tkinter.messagebox as messagebox

import customtkinter as ctk

from src.core import vault_db as vdb

CLIP_SECONDS = 20
AUTO_LOCK_MINUTES = 5
BLUE = ("#3B8ED0", "#1F6AA5")


class VaultPage(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.vault = vdb.Vault()
        self.entries: list[dict] = []
        self.selected_id: int | None = None
        self.reveal = False
        self.current_totp: str | None = None
        self.totp_code_label = None
        self.totp_timer_label = None
        self.breach_label = None
        self.msg_label = None
        self.gate_note = ""
        self.last_activity = time.time()

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            self, text="Password & 2FA Vault", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        self.body = ctk.CTkFrame(self, fg_color="transparent")
        self.body.grid(row=1, column=0, sticky="nsew")

        root = self.winfo_toplevel()
        root.bind_all("<Any-KeyPress>", self._touch, add="+")
        root.bind_all("<Motion>", self._touch, add="+")

        self._show_gate()
        self._tick()

    # ---------- helpers ----------
    def _clear_body(self) -> None:
        self.msg_label = None
        self.totp_code_label = None
        self.totp_timer_label = None
        self.breach_label = None
        for widget in self.body.winfo_children():
            widget.destroy()

    def _say(self, text: str, color: str = "gray60") -> None:
        label = self.msg_label
        if label is not None:
            try:
                label.configure(text=text, text_color=color)
            except tk.TclError:
                pass

    def _touch(self, _event=None) -> None:
        try:
            if self.winfo_exists():
                self.last_activity = time.time()
        except tk.TclError:
            pass

    def _current(self) -> dict | None:
        if self.selected_id is None:
            return None
        return next((e for e in self.entries if e["id"] == self.selected_id), None)

    # ---------- gate: create or unlock ----------
    def _show_gate(self) -> None:
        self._clear_body()
        self.selected_id = None
        self.reveal = False
        creating = not self.vault.exists

        box = ctk.CTkFrame(self.body, corner_radius=12)
        box.pack(anchor="w", pady=8, ipadx=16, ipady=12)

        ctk.CTkLabel(
            box,
            text="Create your vault" if creating else "Unlock your vault",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).pack(anchor="w", padx=16, pady=(12, 4))

        explanation = (
            f"Choose a master password of at least {vdb.MIN_MASTER_LENGTH} characters. "
            "It encrypts every entry. If you forget it, the vault cannot be recovered."
            if creating else
            "Enter your master password to open the vault."
        )
        ctk.CTkLabel(
            box, text=explanation, text_color="gray60", wraplength=460, justify="left"
        ).pack(anchor="w", padx=16, pady=(0, 8))

        self.pw1 = ctk.CTkEntry(box, show="*", placeholder_text="Master password", width=360)
        self.pw1.pack(anchor="w", padx=16, pady=4)
        self.pw2 = None
        if creating:
            self.pw2 = ctk.CTkEntry(box, show="*", placeholder_text="Confirm master password", width=360)
            self.pw2.pack(anchor="w", padx=16, pady=4)

        action = self._create if creating else self._unlock
        ctk.CTkButton(
            box, text="Create vault" if creating else "Unlock",
            fg_color=BLUE, width=160, command=action,
        ).pack(anchor="w", padx=16, pady=(8, 4))
        self.pw1.bind("<Return>", lambda _e: action())

        self.msg_label = ctk.CTkLabel(
            box, text=self.gate_note, text_color="orange", wraplength=460, justify="left"
        )
        self.msg_label.pack(anchor="w", padx=16, pady=(4, 0))
        self.gate_note = ""

    def _create(self) -> None:
        if self.pw2 is None or self.pw1.get() != self.pw2.get():
            self._say("The two passwords do not match.", "red")
            return
        try:
            self.vault.create(self.pw1.get())
        except vdb.VaultError as exc:
            self._say(str(exc), "red")
            return
        self._show_main()

    def _unlock(self) -> None:
        try:
            opened = self.vault.unlock(self.pw1.get())
        except vdb.VaultError as exc:
            self._say(str(exc), "red")
            return
        if not opened:
            self._say("Wrong master password.", "red")
            self.pw1.delete(0, "end")
            return
        self._show_main()

    def _lock(self, note: str = "") -> None:
        self.vault.lock()
        self.entries = []
        self.selected_id = None
        self.gate_note = note
        self._show_gate()

    # ---------- main view ----------
    def _show_main(self) -> None:
        self._clear_body()
        self.last_activity = time.time()
        self.body.grid_columnconfigure(1, weight=1)
        self.body.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(self.body, fg_color="transparent")
        top.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ctk.CTkButton(
            top, text="+ Add entry", fg_color=BLUE, width=120,
            command=lambda: self._edit_dialog(None),
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(top, text="Lock", width=90, command=self._lock).pack(side="left")
        self.msg_label = ctk.CTkLabel(top, text="", text_color="gray60")
        self.msg_label.pack(side="left", padx=12)

        self.list_frame = ctk.CTkScrollableFrame(
            self.body, width=260, corner_radius=12, label_text="Entries"
        )
        self.list_frame.grid(row=1, column=0, sticky="ns", padx=(0, 12))

        self.detail = ctk.CTkFrame(self.body, corner_radius=12)
        self.detail.grid(row=1, column=1, sticky="nsew")

        self._load_entries()

    def _load_entries(self) -> None:
        try:
            self.entries = self.vault.list_entries()
        except vdb.VaultError as exc:
            self._lock(str(exc))
            return
        self.entries.sort(key=lambda e: e.get("title", "").lower())

        for widget in self.list_frame.winfo_children():
            widget.destroy()
        if not self.entries:
            ctk.CTkLabel(self.list_frame, text="No entries yet.", text_color="gray60").pack(
                anchor="w", padx=8, pady=8
            )
        for entry in self.entries:
            selected = entry["id"] == self.selected_id
            ctk.CTkButton(
                self.list_frame,
                text=entry.get("title") or "(untitled)",
                anchor="w",
                fg_color=BLUE if selected else "transparent",
                text_color=("gray10", "gray90"),
                hover_color=("gray70", "gray30"),
                command=lambda i=entry["id"]: self._select(i),
            ).pack(fill="x", padx=4, pady=2)

        self._draw_detail()

    def _select(self, entry_id: int) -> None:
        self.selected_id = entry_id
        self.reveal = False
        self._load_entries()

    def _toggle_reveal(self) -> None:
        self.reveal = not self.reveal
        self._draw_detail()

    # ---------- detail panel ----------
    def _draw_detail(self) -> None:
        for widget in self.detail.winfo_children():
            widget.destroy()
        self.totp_code_label = None
        self.totp_timer_label = None
        self.breach_label = None
        self.current_totp = None

        entry = self._current()
        if entry is None:
            ctk.CTkLabel(
                self.detail, text="Select an entry, or add a new one.", text_color="gray60"
            ).pack(anchor="w", padx=20, pady=20)
            return

        ctk.CTkLabel(
            self.detail, text=entry.get("title") or "(untitled)",
            font=ctk.CTkFont(size=20, weight="bold"),
        ).pack(anchor="w", padx=20, pady=(16, 8))

        if entry.get("username"):
            row = self._row("Username")
            ctk.CTkLabel(row, text=entry["username"]).pack(side="left", padx=8)
            ctk.CTkButton(row, text="Copy", width=60,
                          command=lambda: self._copy(entry["username"], "Username")).pack(side="left")

        row = self._row("Password")
        if entry.get("password"):
            shown = entry["password"] if self.reveal else "•" * 12
            ctk.CTkLabel(row, text=shown, font=ctk.CTkFont(family="Consolas", size=13)).pack(side="left", padx=8)
            ctk.CTkButton(row, text="Hide" if self.reveal else "Show", width=60,
                          command=self._toggle_reveal).pack(side="left", padx=4)
            ctk.CTkButton(row, text="Copy", width=60,
                          command=lambda: self._copy(entry["password"], "Password")).pack(side="left")
        else:
            ctk.CTkLabel(row, text="(none)", text_color="gray60").pack(side="left", padx=8)

        if entry.get("totp"):
            row = self._row("2FA code")
            self.totp_code_label = ctk.CTkLabel(
                row, text="------", font=ctk.CTkFont(family="Consolas", size=18, weight="bold")
            )
            self.totp_code_label.pack(side="left", padx=8)
            self.totp_timer_label = ctk.CTkLabel(row, text="", text_color="gray60")
            self.totp_timer_label.pack(side="left")
            ctk.CTkButton(row, text="Copy", width=60, command=self._copy_totp).pack(side="left", padx=8)
            self._update_totp()

        if entry.get("url"):
            row = self._row("Website")
            ctk.CTkLabel(row, text=entry["url"]).pack(side="left", padx=8)

        if entry.get("notes"):
            row = self._row("Notes")
            ctk.CTkLabel(row, text=entry["notes"], wraplength=420, justify="left").pack(side="left", padx=8)

        self.breach_label = ctk.CTkLabel(self.detail, text="", text_color="gray60", wraplength=520, justify="left")
        self.breach_label.pack(anchor="w", padx=20, pady=(12, 0))

        actions = ctk.CTkFrame(self.detail, fg_color="transparent")
        actions.pack(anchor="w", padx=20, pady=12)
        if entry.get("password"):
            ctk.CTkButton(actions, text="Check breaches", width=130,
                          command=self._check_breach).pack(side="left", padx=4)
        ctk.CTkButton(actions, text="Edit", width=90,
                      command=lambda: self._edit_dialog(entry["id"])).pack(side="left", padx=4)
        ctk.CTkButton(actions, text="Delete", width=90, fg_color="#B33A3A", hover_color="#8A2C2C",
                      command=self._delete).pack(side="left", padx=4)

    def _row(self, label: str) -> ctk.CTkFrame:
        row = ctk.CTkFrame(self.detail, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=4)
        ctk.CTkLabel(row, text=label, width=90, anchor="w").pack(side="left")
        return row

    # ---------- clipboard with auto-clear ----------
    def _copy(self, value: str, label: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(value)
        self._say(f"{label} copied. The clipboard clears in {CLIP_SECONDS} seconds.", "#4CAF50")
        self.after(CLIP_SECONDS * 1000, lambda: self._clear_if_unchanged(value))

    def _clear_if_unchanged(self, value: str) -> None:
        try:
            if self.clipboard_get() == value:
                self.clipboard_clear()
        except tk.TclError:
            pass

    def _copy_totp(self) -> None:
        if self.current_totp:
            self._copy(self.current_totp, "2FA code")

    # ---------- live 2FA code ----------
    def _update_totp(self) -> None:
        entry = self._current()
        if entry is None or not entry.get("totp") or self.totp_code_label is None:
            return
        try:
            code = vdb.totp_code(entry["totp"])
        except ValueError:
            self.totp_code_label.configure(text="Invalid secret")
            self.totp_timer_label.configure(text="")
            self.current_totp = None
            return
        self.current_totp = code
        self.totp_code_label.configure(text=f"{code[:3]} {code[3:]}")
        self.totp_timer_label.configure(text=f"{vdb.totp_seconds_left()}s")

    # ---------- breach check (network, run off the UI thread) ----------
    def _check_breach(self) -> None:
        entry = self._current()
        if entry is None or not entry.get("password") or self.breach_label is None:
            return
        self.breach_label.configure(text="Checking...", text_color="gray60")
        password = entry["password"]

        def worker():
            try:
                count = vdb.check_breach(password)
                if count:
                    message, color = (f"This password appears in {count:,} known breaches. Change it.", "red")
                else:
                    message, color = ("Not found in known breach data.", "#4CAF50")
            except OSError:
                message, color = ("Could not reach the breach service. Check your connection and try again.", "orange")
            self.after(0, lambda: self._set_breach(message, color))

        threading.Thread(target=worker, daemon=True).start()

    def _set_breach(self, message: str, color: str) -> None:
        label = self.breach_label
        if label is None:
            return
        try:
            label.configure(text=message, text_color=color)
        except tk.TclError:
            pass

    # ---------- add / edit / delete ----------
    def _edit_dialog(self, existing_id: int | None) -> None:
        existing = next((e for e in self.entries if e["id"] == existing_id), None) if existing_id else None

        win = ctk.CTkToplevel(self)
        win.title("Edit entry" if existing else "New entry")
        win.geometry("480x600")
        win.grab_set()

        labels = [
            ("title", "Title"),
            ("username", "Username"),
            ("password", "Password"),
            ("url", "Website"),
            ("totp", "2FA secret (optional, from the site's setup page)"),
            ("notes", "Notes"),
        ]
        fields: dict[str, ctk.CTkEntry] = {}
        for key, text in labels:
            ctk.CTkLabel(win, text=text, anchor="w").pack(fill="x", padx=20, pady=(10, 0))
            field = ctk.CTkEntry(win, show="*" if key == "password" else "")
            field.pack(fill="x", padx=20)
            if existing:
                field.insert(0, existing.get(key, ""))
            fields[key] = field

            if key == "password":
                def fill_generated(target=field):
                    target.delete(0, "end")
                    target.insert(0, vdb.generate_password())
                ctk.CTkButton(win, text="Generate strong password", width=200,
                              command=fill_generated).pack(anchor="w", padx=20, pady=(4, 0))

        def save() -> None:
            data = {key: field.get().strip() for key, field in fields.items()}
            if not data["title"]:
                messagebox.showerror("CyberShield", "Enter a title for this entry.", parent=win)
                return
            if data["totp"] and not vdb.is_valid_totp_secret(data["totp"]):
                messagebox.showerror("CyberShield", "The 2FA secret is not valid Base32.", parent=win)
                return
            try:
                new_id = self.vault.save_entry(data, existing_id)
            except vdb.VaultError as exc:
                messagebox.showerror("CyberShield", str(exc), parent=win)
                return
            self.selected_id = new_id
            win.destroy()
            self._load_entries()

        ctk.CTkButton(win, text="Save", fg_color=BLUE, width=140, command=save).pack(pady=20)

    def _delete(self) -> None:
        entry = self._current()
        if entry is None:
            return
        if not messagebox.askyesno(
            "Delete entry", f"Delete '{entry.get('title') or 'this entry'}'? This cannot be undone."
        ):
            return
        self.vault.delete_entry(entry["id"])
        self.selected_id = None
        self._load_entries()

    # ---------- refresh loop and auto-lock ----------
    def _tick(self) -> None:
        try:
            if not self.winfo_exists():
                return
            if self.vault.is_unlocked:
                if time.time() - self.last_activity > AUTO_LOCK_MINUTES * 60:
                    self._lock(f"Vault locked after {AUTO_LOCK_MINUTES} minutes of inactivity.")
                else:
                    self._update_totp()
            self.after(1000, self._tick)
        except tk.TclError:
            return
