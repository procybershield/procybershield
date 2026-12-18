"""The File Vault page: keys, signed encryption, batch, passphrase change, PNG hiding."""
import os
import threading
import tkinter.filedialog as filedialog
import tkinter.messagebox as messagebox
from pathlib import Path

import customtkinter as ctk

from src.core import pqc_crypto as pq
from src.core import pqc_signing as pqs

BLUE = ("#3B8ED0", "#1F6AA5")


class FileVaultPage(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.keys: pq.Keys | None = None
        self.sign_sk: bytes | None = None   # held in memory only while unlocked
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self, text="File Vault", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        self.status = ctk.CTkLabel(self, text="", anchor="w", justify="left", wraplength=760)
        self.status.grid(row=1, column=0, sticky="ew", pady=(0, 12))

        # Keys section
        keys_box = ctk.CTkFrame(self, corner_radius=12)
        keys_box.grid(row=2, column=0, sticky="ew", pady=6)
        keys_box.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(keys_box, text="Keys", font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        ctk.CTkLabel(
            keys_box,
            text="Files are encrypted to your own keys. Your passphrase unlocks them on this PC.",
            text_color="gray60",
        ).grid(row=1, column=0, sticky="w", padx=16, pady=(2, 8))

        self.secret_entry = ctk.CTkEntry(
            keys_box, show="*", placeholder_text="Passphrase or recovery key", width=360
        )
        self.secret_entry.grid(row=2, column=0, sticky="w", padx=16, pady=4)
        self.use_recovery = ctk.CTkCheckBox(keys_box, text="Use recovery key instead")
        self.use_recovery.grid(row=3, column=0, sticky="w", padx=16, pady=4)

        key_btns = ctk.CTkFrame(keys_box, fg_color="transparent")
        key_btns.grid(row=4, column=0, sticky="w", padx=12, pady=(4, 12))
        self.create_btn = ctk.CTkButton(key_btns, text="Create keys", fg_color=BLUE, command=self._create_keys)
        self.create_btn.pack(side="left", padx=4)
        self.unlock_btn = ctk.CTkButton(key_btns, text="Unlock", command=self._unlock)
        self.unlock_btn.pack(side="left", padx=4)
        self.lock_btn = ctk.CTkButton(key_btns, text="Lock", command=self._lock)
        self.lock_btn.pack(side="left", padx=4)
        self.change_btn = ctk.CTkButton(key_btns, text="Change passphrase", command=self._change_passphrase)
        self.change_btn.pack(side="left", padx=4)

        # Files section
        files_box = ctk.CTkFrame(self, corner_radius=12)
        files_box.grid(row=3, column=0, sticky="ew", pady=6)
        files_box.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(files_box, text="Files", font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=16, pady=(12, 0))
        ctk.CTkLabel(
            files_box,
            text="Encrypted files use .cshield. Signed files get a .sig file beside them. "
                 "Decryption stops if a signature doesn't match.",
            text_color="gray60", wraplength=720, justify="left",
        ).grid(row=1, column=0, sticky="w", padx=16, pady=(2, 8))

        file_btns = ctk.CTkFrame(files_box, fg_color="transparent")
        file_btns.grid(row=2, column=0, sticky="w", padx=12, pady=(0, 12))
        self.enc_btn = ctk.CTkButton(file_btns, text="Encrypt file(s)", fg_color=BLUE, command=self._encrypt)
        self.enc_btn.pack(side="left", padx=4)
        self.dec_btn = ctk.CTkButton(file_btns, text="Decrypt a file", command=self._decrypt)
        self.dec_btn.pack(side="left", padx=4)
        self.hide_btn = ctk.CTkButton(file_btns, text="Hide in a PNG", command=self._hide)
        self.hide_btn.pack(side="left", padx=4)
        self.extract_btn = ctk.CTkButton(file_btns, text="Extract from PNG", command=self._extract)
        self.extract_btn.pack(side="left", padx=4)

        self._refresh()

    # ---------- state ----------
    def _refresh(self) -> None:
        if not pq.keystore_exists():
            text, color = "No keys yet. Enter a passphrase and click Create keys.", "gray60"
        elif self.keys is None:
            text, color = "Keys are locked. Unlock them to encrypt or decrypt files.", "orange"
        elif self.sign_sk is None:
            text, color = ("Keys are unlocked. Signing is unavailable because you unlocked "
                           "with the recovery key. Files will be encrypted without signatures."), "orange"
        else:
            text, color = "Keys are unlocked and signing is on.", "#4CAF50"
        self.status.configure(text=text, text_color=color)

        unlocked = self.keys is not None
        exists = pq.keystore_exists()
        self._set_state(self.create_btn, not exists)
        self._set_state(self.unlock_btn, exists and not unlocked)
        self._set_state(self.lock_btn, unlocked)
        self._set_state(self.change_btn, exists)
        for btn in (self.enc_btn, self.dec_btn, self.hide_btn, self.extract_btn):
            self._set_state(btn, unlocked)

    @staticmethod
    def _set_state(btn: ctk.CTkButton, enabled: bool) -> None:
        btn.configure(state="normal" if enabled else "disabled")

    # ---------- feedback ----------
    def _notify(self, message: str, ok: bool) -> None:
        if ok:
            messagebox.showinfo("CyberShield", message)
        else:
            messagebox.showerror("CyberShield", message)

    def _run(self, work) -> None:
        """Run slow crypto or image work off the UI thread.

        `work` returns the success message, or raises PQError for a clear failure.
        """
        self.status.configure(text="Working... large files can take a while.", text_color="gray60")

        def runner():
            try:
                result = (True, work())
            except pq.PQError as exc:
                result = (False, str(exc))
            except Exception as exc:
                result = (False, f"Unexpected error: {exc}")
            self.after(0, lambda: self._finish(result))

        threading.Thread(target=runner, daemon=True).start()

    def _finish(self, result) -> None:
        ok, msg = result
        self._notify(msg, ok)
        self._refresh()

    # ---------- keys ----------
    def _create_keys(self) -> None:
        try:
            recovery = pq.create_keystore(self.secret_entry.get())
        except pq.PQError as exc:
            self._notify(str(exc), False)
            return
        self.secret_entry.delete(0, "end")
        messagebox.showinfo(
            "Save your recovery key",
            "Write this recovery key down and store it somewhere safe. "
            "It is the only way back in if you forget your passphrase, and it is shown only once.\n\n"
            f"{recovery}",
        )
        self._notify("Keys created. Unlock them with your passphrase to continue.", True)
        self._refresh()

    def _unlock(self) -> None:
        secret = self.secret_entry.get()
        use_recovery = bool(self.use_recovery.get())
        try:
            keys = pq.unlock_keystore(secret, use_recovery)
            sign_sk = None
            if not use_recovery:
                pqs.ensure_signing_key(secret)
                sign_sk = pqs.load_signing_key(secret)
        except pq.PQError as exc:
            self._notify(str(exc), False)
            return
        self.keys = keys
        self.sign_sk = sign_sk
        self.secret_entry.delete(0, "end")
        self._refresh()

    def _lock(self) -> None:
        self.keys = None
        self.sign_sk = None
        self._refresh()

    def _change_passphrase(self) -> None:
        win = ctk.CTkToplevel(self)
        win.title("Change passphrase")
        win.geometry("420x320")
        win.grab_set()

        fields: dict[str, ctk.CTkEntry] = {}
        for key, label in [("old", "Current passphrase"),
                           ("new", "New passphrase"),
                           ("confirm", "Confirm new passphrase")]:
            ctk.CTkLabel(win, text=label, anchor="w").pack(fill="x", padx=20, pady=(10, 0))
            entry = ctk.CTkEntry(win, show="*")
            entry.pack(fill="x", padx=20)
            fields[key] = entry

        def save() -> None:
            if fields["new"].get() != fields["confirm"].get():
                messagebox.showerror("CyberShield", "The new passphrases do not match.", parent=win)
                return
            try:
                pqs.change_passphrase(fields["old"].get(), fields["new"].get())
            except pq.PQError as exc:
                messagebox.showerror("CyberShield", str(exc), parent=win)
                return
            win.destroy()
            self._notify("Passphrase changed. Your recovery key still works.", True)

        ctk.CTkButton(win, text="Change passphrase", fg_color=BLUE, command=save).pack(pady=16)

    # ---------- encrypt (single or batch) ----------
    def _encrypt(self) -> None:
        paths = list(filedialog.askopenfilenames(title="Choose one or more files to encrypt"))
        if not paths:
            return
        keys, sign_sk = self.keys, self.sign_sk

        def work() -> str:
            lines = []
            for p in paths:
                src = Path(p)
                dst = Path(str(src) + ".cshield")
                try:
                    pq.encrypt_file(src, dst, keys)
                except pq.PQError as exc:
                    lines.append(f"{src.name}: failed ({exc})")
                    continue
                if sign_sk is not None:
                    pqs.sign_file(dst, sign_sk)
                    lines.append(f"{src.name}: encrypted and signed")
                else:
                    lines.append(f"{src.name}: encrypted (unsigned)")
            return f"Finished {len(paths)} file(s).\n" + "\n".join(lines)

        self._run(work)

    # ---------- decrypt with signature check ----------
    def _decrypt(self) -> None:
        src = filedialog.askopenfilename(
            title="Choose a .cshield file",
            filetypes=[("CyberShield", "*.cshield"), ("All files", "*.*")])
        if not src:
            return
        dst = Path(src[:-len(".cshield")] if src.endswith(".cshield") else src + ".decrypted")
        if dst.exists():
            dst = dst.with_name(dst.stem + "_restored" + dst.suffix)
        keys = self.keys

        def work() -> str:
            status = pqs.verify_file(Path(src))
            if status == "invalid":
                raise pq.PQError(
                    "The signature does not match this file. It may have been changed, "
                    "so decryption was stopped."
                )
            pq.decrypt_file(Path(src), dst, keys)
            notes = {
                "valid": "Signature verified.",
                "unsigned": "No signature was found, so the sender could not be verified.",
                "no-key": "No signing key exists, so the signature could not be checked.",
            }
            return f"Decrypted to {dst.name}. {notes[status]}"

        self._run(work)

    # ---------- PNG hiding ----------
    def _hide(self) -> None:
        payload_path = filedialog.askopenfilename(
            title="Choose a .cshield file to hide", filetypes=[("CyberShield", "*.cshield")])
        if not payload_path:
            return
        cover = filedialog.askopenfilename(
            title="Choose a PNG picture to hide it in", filetypes=[("PNG image", "*.png")])
        if not cover:
            return
        out = filedialog.asksaveasfilename(
            title="Save the picture as", defaultextension=".png", initialfile="hidden.png",
            filetypes=[("PNG image", "*.png")])
        if not out:
            return

        def work() -> str:
            pq.hide_in_png(Path(payload_path).read_bytes(), Path(cover), Path(out))
            return (f"Hidden inside {os.path.basename(out)}. Keep the PNG unchanged, "
                    "because re-saving or editing it can destroy the data.")

        self._run(work)

    def _extract(self) -> None:
        image = filedialog.askopenfilename(
            title="Choose a picture with hidden data", filetypes=[("PNG image", "*.png")])
        if not image:
            return
        out = filedialog.asksaveasfilename(
            title="Save the extracted file as", defaultextension=".cshield",
            filetypes=[("CyberShield", "*.cshield")])
        if not out:
            return

        def work() -> str:
            Path(out).write_bytes(pq.extract_from_png(Path(image)))
            return f"Extracted to {os.path.basename(out)}. Decrypt it to read the contents."

        self._run(work)
