import threading

import customtkinter as ctk
import psutil
import pystray
from PIL import Image, ImageDraw

from src.ui.adblock_page import AdBlockPage
from src.ui.file_vault_page import FileVaultPage
from src.ui.firewall_page import FirewallPage
from src.ui.infostealer_page import InfostealerPage
from src.ui.vault_page import VaultPage

APP_NAME = "CyberShield"
APP_VERSION = "0.1.0"
NAV_ITEMS = ["Dashboard", "Firewall", "Ad Blocker", "Vault", "File Vault", "Guard", "Settings"]

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def _make_tray_icon() -> Image.Image:
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.polygon(
        [(32, 4), (58, 14), (54, 40), (32, 60), (10, 40), (6, 14)],
        fill=(30, 144, 255, 255),
    )
    draw.polygon(
        [(32, 14), (48, 20), (45, 38), (32, 50), (19, 38), (16, 20)],
        fill=(10, 20, 40, 255),
    )
    return img


class StatusCard(ctk.CTkFrame):
    def __init__(self, master, title: str, **kwargs):
        super().__init__(master, corner_radius=12, **kwargs)
        ctk.CTkLabel(
            self, text=title, font=ctk.CTkFont(size=13, weight="bold")
        ).pack(anchor="w", padx=16, pady=(12, 0))
        self.value_label = ctk.CTkLabel(
            self, text="--", font=ctk.CTkFont(size=22, weight="bold")
        )
        self.value_label.pack(anchor="w", padx=16, pady=(4, 12))

    def set_value(self, text: str, color: str | None = None):
        self.value_label.configure(text=text)
        if color:
            self.value_label.configure(text_color=color)


class CyberShieldApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} {APP_VERSION}")
        self.geometry("900x560")
        self.minsize(820, 520)
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        self.tray_icon = None
        self.current_page = None
        self.pages = {}

        self._build_layout()
        self._build_pages()
        self.show_page("Dashboard")
        self._start_tray()
        self._refresh_status()

    # ---------- layout ----------
    def _build_layout(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = ctk.CTkFrame(self, width=190, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        ctk.CTkLabel(
            self.sidebar, text="CyberShield",
            font=ctk.CTkFont(size=20, weight="bold"),
        ).pack(pady=(24, 4), padx=16, anchor="w")
        ctk.CTkLabel(
            self.sidebar, text=f"v{APP_VERSION}",
            text_color="gray60", font=ctk.CTkFont(size=12),
        ).pack(padx=16, anchor="w")

        self.nav_buttons = {}
        for name in NAV_ITEMS:
            btn = ctk.CTkButton(
                self.sidebar,
                text=name,
                anchor="w",
                fg_color="transparent",
                text_color=("gray10", "gray90"),
                hover_color=("gray70", "gray30"),
                command=lambda n=name: self.show_page(n),
            )
            btn.pack(fill="x", padx=10, pady=3)
            self.nav_buttons[name] = btn

        self.content = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.content.grid_columnconfigure((0, 1, 2), weight=1)
        self.content.grid_rowconfigure(2, weight=1)

    def _build_pages(self):
        dash = ctk.CTkFrame(self.content, fg_color="transparent")
        dash.grid_columnconfigure((0, 1, 2), weight=1)
        ctk.CTkLabel(
            dash, text="Security Overview",
            font=ctk.CTkFont(size=24, weight="bold"),
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 12))

        self.card_cpu = StatusCard(dash, "CPU Usage")
        self.card_mem = StatusCard(dash, "Memory Usage")
        self.card_conn = StatusCard(dash, "Active Connections")
        self.card_cpu.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        self.card_mem.grid(row=1, column=1, sticky="nsew", padx=6, pady=6)
        self.card_conn.grid(row=1, column=2, sticky="nsew", padx=6, pady=6)

        ctk.CTkLabel(
            dash,
            text="Protection modules are listed in the sidebar.",
            text_color="gray60",
        ).grid(row=2, column=0, columnspan=3, sticky="nw", pady=12)
        self.pages["Dashboard"] = dash

        self.pages["Firewall"] = FirewallPage(self.content)
        self.pages["Ad Blocker"] = AdBlockPage(self.content)
        self.pages["Vault"] = VaultPage(self.content)
        self.pages["File Vault"] = FileVaultPage(self.content)
        self.pages["Guard"] = InfostealerPage(self.content)

        settings = ctk.CTkFrame(self.content, fg_color="transparent")
        ctk.CTkLabel(
            settings, text="Settings", font=ctk.CTkFont(size=24, weight="bold")
        ).pack(anchor="w", pady=(0, 12))
        ctk.CTkLabel(
            settings, text="Settings will be added in a later step.", text_color="gray60"
        ).pack(anchor="w")
        self.pages["Settings"] = settings

    # ---------- navigation ----------
    def show_page(self, name: str):
        if self.current_page is not None:
            self.pages[self.current_page].grid_forget()
        self.pages[name].grid(row=0, column=0, sticky="nsew")
        self.current_page = name
        for n, btn in self.nav_buttons.items():
            btn.configure(fg_color=("gray75", "gray25") if n == name else "transparent")

    # ---------- live status ----------
    def _refresh_status(self):
        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory().percent
            conns = len(psutil.net_connections(kind="inet"))
            self.card_cpu.set_value(f"{cpu:.0f}%")
            self.card_mem.set_value(f"{mem:.0f}%")
            self.card_conn.set_value(str(conns))
        except (psutil.AccessDenied, PermissionError):
            self.card_conn.set_value("Admin needed", color="orange")
        self.after(2000, self._refresh_status)

    # ---------- system tray ----------
    def _start_tray(self):
        menu = pystray.Menu(
            pystray.MenuItem("Open CyberShield", self._tray_show, default=True),
            pystray.MenuItem("Exit", self._tray_exit),
        )
        self.tray_icon = pystray.Icon(APP_NAME, _make_tray_icon(), APP_NAME, menu)
        threading.Thread(target=self.tray_icon.run, daemon=True).start()

    def hide_to_tray(self):
        self.withdraw()

    def _tray_show(self, icon=None, item=None):
        self.after(0, self._restore_window)

    def _restore_window(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def _tray_exit(self, icon=None, item=None):
        if self.tray_icon is not None:
            self.tray_icon.stop()
        self.after(0, self.destroy)


def run_app():
    app = CyberShieldApp()
    app.mainloop()
