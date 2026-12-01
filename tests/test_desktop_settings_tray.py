from __future__ import annotations

import os
import sys
import types
from pathlib import Path
from typing import ClassVar

import pytest

GUI_ROOT = Path(__file__).resolve().parents[1] / "apps" / "windows-ui"
if str(GUI_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_ROOT))

from zsec_desktop.brand import render_mark  # noqa: E402
from zsec_desktop.settings import (  # noqa: E402
    DesktopSettings,
    StartupRegistration,
    load_settings,
    save_settings,
    startup_command,
)
from zsec_desktop.tray import TrayController  # noqa: E402


def test_brand_mark_is_crisp_bounded_and_preserves_small_size_identity() -> None:
    small = render_mark(16)
    large = render_mark(256)
    assert small.size == (16, 16)
    assert large.size == (256, 256)
    assert small.mode == "RGBA"
    assert small.getbbox() == (0, 0, 16, 16)
    assert len(set(small.get_flattened_data())) > 12
    with pytest.raises(ValueError, match="between 16 and 1024"):
        render_mark(8)


def test_desktop_settings_round_trip_and_corrupt_recovery(tmp_path: Path) -> None:
    expected = DesktopSettings(False, True, True, 256)
    save_settings(tmp_path, expected)
    loaded, error = load_settings(tmp_path)
    assert error is None
    assert loaded == expected

    with pytest.raises(ValueError, match="maximum file size"):
        save_settings(tmp_path, DesktopSettings(max_file_mebibytes=0))
    assert load_settings(tmp_path) == (expected, None)

    path = tmp_path / "desktop" / "settings.json"
    path.write_text("{not json", encoding="utf-8")
    loaded, error = load_settings(tmp_path)
    assert loaded == DesktopSettings()
    assert error is not None


def test_startup_command_quotes_exact_executable() -> None:
    executable = Path(r"C:\Program Files\TalkToAI\ZSEC Antivirus.exe")
    assert startup_command(executable) == f'"{executable.absolute()}" --startup'


@pytest.mark.skipif(os.name != "nt", reason="Windows startup registration")
def test_source_python_cannot_be_registered_as_the_desktop_startup_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registration = StartupRegistration(Path(r"C:\Python312\python.exe"))
    monkeypatch.setattr(registration, "_read_value", lambda: (None, None))
    with pytest.raises(OSError, match="installed ZSEC Antivirus app"):
        registration.set_enabled(True)


def test_tray_menu_dispatches_ui_actions_and_updates_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    callbacks: list[str] = []
    dispatched: list[object] = []

    class FakeMenuItem:
        def __init__(self, text: object, action: object, **kwargs: object) -> None:
            self.text = text
            self.action = action
            self.kwargs = kwargs

    class FakeMenu:
        SEPARATOR = object()

        def __init__(self, *items: object) -> None:
            self.items = items

    class FakeIcon:
        instances: ClassVar[list[FakeIcon]] = []

        def __init__(self, name: str, image: object, title: str, menu: FakeMenu) -> None:
            self.name = name
            self.image = image
            self.title = title
            self.menu = menu
            self.notifications: list[tuple[str, str]] = []
            self.updated = False
            self.stopped = False
            self.instances.append(self)

        def run(self) -> None:
            return None

        def update_menu(self) -> None:
            self.updated = True

        def notify(self, message: str, title: str) -> None:
            self.notifications.append((message, title))

        def stop(self) -> None:
            self.stopped = True

    pystray = types.SimpleNamespace(Menu=FakeMenu, MenuItem=FakeMenuItem, Icon=FakeIcon)
    monkeypatch.setitem(sys.modules, "pystray", pystray)

    controller = TrayController(
        dispatch=lambda callback: dispatched.append(callback),
        open_window=lambda: callbacks.append("open"),
        scan_protected_folders=lambda: callbacks.append("scan"),
        open_settings=lambda: callbacks.append("settings"),
        exit_application=lambda: callbacks.append("exit"),
    )
    assert controller.start()
    icon = FakeIcon.instances[-1]
    assert controller.active
    assert len(icon.menu.items) == 9

    open_item = icon.menu.items[0]
    assert isinstance(open_item, FakeMenuItem)
    assert callable(open_item.action)
    open_item.action()
    assert len(dispatched) == 1
    callback = dispatched.pop()
    assert callable(callback)
    callback()
    assert callbacks == ["open"]

    controller.set_status(
        protection="Microsoft Defender active",
        monitoring="ZSEC monitoring active",
        last_scan="No malware rule matches · 2 items available for review",
    )
    assert icon.updated
    assert "Microsoft Defender active" in icon.title
    assert "ZSEC monitoring active" in icon.title
    assert "items available for review" not in icon.title
    protection_item = icon.menu.items[1]
    monitoring_item = icon.menu.items[2]
    last_scan_item = icon.menu.items[3]
    assert isinstance(protection_item, FakeMenuItem)
    assert isinstance(monitoring_item, FakeMenuItem)
    assert isinstance(last_scan_item, FakeMenuItem)
    assert protection_item.text(None) == "Protection: Microsoft Defender active"
    assert monitoring_item.text(None) == "Monitoring: ZSEC monitoring active"
    assert last_scan_item.text(None).startswith("Last scan: No malware rule matches")
    controller.notify("Scan completed")
    assert icon.notifications == [("Scan completed", "ZSEC Antivirus")]

    controller.set_status(
        protection="Healthy\r\nIGNORE: disabled\x00",
        monitoring="Active\nfor this user",
        last_scan="Complete\r\nNo rule matches",
    )
    assert "\r" not in icon.title
    assert "\n" not in icon.title
    assert "\x00" not in icon.title
    assert "Healthy IGNORE: disabled" in icon.title
    controller.notify("Completed\nSecond line", "ZSEC\tAlert")
    assert icon.notifications[-1] == ("Completed Second line", "ZSEC Alert")
    controller.stop()
    assert icon.stopped
    assert not controller.active
