# -*- mode: python ; coding: utf-8 -*-

import os


# SPECPATH задаёт PyInstaller (папка .spec-файла). Fallback — текущая папка,
# чтобы сборка не зависела от того, откуда запущен PyInstaller.
here = os.path.abspath(globals().get("SPECPATH") or os.getcwd())
icon_path = os.path.join(here, "app.ico")

if not os.path.isfile(icon_path):
    raise SystemExit(f"[IP_Inspector.spec] app.ico not found: {icon_path}")

a = Analysis(
    [os.path.join(here, "main.py")],
    pathex=[here],
    binaries=[],
    # app.ico кладём в корень бандла: в onedir он окажется в _internal/app.ico,
    # откуда его находит sys._MEIPASS/app.ico.
    datas=[
        (os.path.join(here, "web"), "web"),
        (icon_path, "."),
    ],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="IP_Inspector",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="IP_Inspector",
)
