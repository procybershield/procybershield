# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules

block_cipher = None

ctk_datas, ctk_binaries, ctk_hiddenimports = collect_all("customtkinter")

datas = ctk_datas + collect_data_files("tkinter")
for folder in ("extension", "scripts", "assets"):
    if os.path.isdir(folder):
        datas.append((folder, folder))

if os.path.isfile("native_host_manifest.json"):
    datas.append(("native_host_manifest.json", "."))

binaries = list(ctk_binaries)

hiddenimports = (
    collect_submodules("src")
    + ctk_hiddenimports
    + [
        "tkinter",
        "_tkinter",
        "tkinter.ttk",
        "tkinter.filedialog",
        "tkinter.messagebox",
        "customtkinter",
        "PIL._tkinter_finder",
        "cryptography",
        "psutil",
        "requests",
    ]
)

icon_path = "assets/icon.ico" if os.path.isfile("assets/icon.ico") else None

a = Analysis(
    ["main.py"],
    pathex=["."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "scipy", "pandas", "pytest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

gui_exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CyberShield",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)

host_script = "src/native_host.py" if os.path.isfile("src/native_host.py") else "main.py"
host_a = Analysis(
    [host_script],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=["cryptography", "psutil", "requests"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "_tkinter", "customtkinter", "matplotlib", "numpy", "scipy", "pandas", "pytest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
host_pyz = PYZ(host_a.pure, host_a.zipped_data, cipher=block_cipher)

host_exe = EXE(
    host_pyz,
    host_a.scripts,
    [],
    exclude_binaries=True,
    name="CyberShieldHost",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)

coll = COLLECT(
    gui_exe,
    host_exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    host_a.binaries,
    host_a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="CyberShield",
)
