import ctypes
import time
import tkinter as tk
import unittest
from tkinter import ttk
from unittest.mock import patch

import app
import wps


def element(element_id: int, data: bytes) -> bytes:
    return bytes((element_id, len(data))) + data


def attribute(attribute_id: int, value: bytes) -> bytes:
    return attribute_id.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


def wps_element(data: bytes) -> bytes:
    return element(221, b"\x00\x50\xf2\x04" + data)


class WpsTests(unittest.TestCase):
    def test_bssid_validation(self):
        self.assertEqual(wps.normalize_bssid(" 00-11-aa-BB-cc-ff "), "00:11:AA:BB:CC:FF")
        for invalid in ("", "00:11:22:33:44", "00:11-22:33:44:55", "gg:11:22:33:44:55"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                wps.normalize_bssid(invalid)

    def test_no_advertisement_is_unknown(self):
        self.assertIn("status is unknown", wps.describe_wps(element(0, b"example")))
        self.assertIn("status is unknown", wps.describe_wps(b""))

    def test_locked_attribute_and_missing_status(self):
        self.assertIn("setup locked: yes", wps.describe_wps(wps_element(attribute(0x1057, b"\x01"))))
        self.assertIn("setup locked: no", wps.describe_wps(wps_element(attribute(0x1057, b"\x00"))))
        self.assertIn("not advertised", wps.describe_wps(wps_element(b"")))

    def test_untrusted_or_conflicting_data(self):
        cases = (
            (b"\xdd\x06\x00", "truncated"),
            (wps_element(b"\x10\x57\x00"), "malformed"),
            (wps_element(attribute(0x1057, b"\x02")), "invalid"),
            (wps_element(attribute(0x1057, b"\x00") + attribute(0x1057, b"\x01")), "conflicting"),
        )
        for data, expected in cases:
            with self.subTest(data=data):
                self.assertIn(expected, wps.describe_wps(data))

    def test_bss_filter_and_bounds(self):
        data = wps_element(attribute(0x1057, b"\x01"))
        size = 8 + ctypes.sizeof(wps.BssEntry) + len(data)
        buffer = ctypes.create_string_buffer(size)
        address = ctypes.addressof(buffer)
        wps.wintypes.DWORD.from_address(address).value = size
        wps.wintypes.DWORD.from_address(address + 4).value = 1
        entry = wps.BssEntry.from_address(address + 8)
        entry.bssid[:] = (0, 17, 34, 51, 68, 85)
        entry.ssid.length = 4
        entry.ssid.value[:4] = b"test"
        entry.ie_offset = ctypes.sizeof(wps.BssEntry)
        entry.ie_size = len(data)
        ctypes.memmove(address + 8 + entry.ie_offset, data, len(data))

        self.assertEqual(wps._bss_observations(address, "11:11:11:11:11:11", "adapter"), [])
        observations = wps._bss_observations(address, "00:11:22:33:44:55", "adapter")
        self.assertEqual(observations[0].ssid, "test")
        self.assertIn("setup locked: yes", observations[0].result)
        entry.ie_size = len(data) + 1
        with self.assertRaisesRegex(ValueError, "bounds"):
            wps._bss_observations(address, "00:11:22:33:44:55", "adapter")

    def test_non_windows_is_explicit(self):
        with patch.object(wps.sys, "platform", "linux"), self.assertRaisesRegex(OSError, "Windows only"):
            wps.assess_wps("00:11:22:33:44:55")

    def test_security_advertisement_and_unknown(self):
        self.assertIn("RSN advertised", wps.describe_security(element(48, b"\x01\x00"), True))
        self.assertIn("WPA advertised", wps.describe_security(element(221, b"\x00\x50\xf2\x01"), True))
        self.assertIn("unknown", wps.describe_security(b"", False))
        self.assertIn("incomplete", wps.describe_security(b"\x30\x02\x00", True))

    @unittest.skipUnless(wps.sys.platform == "win32", "Windows callback ABI required")
    def test_scan_waits_for_matching_completion_and_reports_failures(self):
        class FakeWlan:
            def __init__(self, notification):
                self.notification = notification
                self.interfaces = ctypes.create_string_buffer(8 + ctypes.sizeof(wps.InterfaceInfo))
                address = ctypes.addressof(self.interfaces)
                wps.wintypes.DWORD.from_address(address).value = 1
                info = wps.InterfaceInfo.from_address(address + 8)
                info.guid.data1 = 123
                info.description = "test adapter"
                self.bss = ctypes.create_string_buffer(8)
                wps.wintypes.DWORD.from_buffer(self.bss).value = 8
                self.read_count = 0

            def WlanOpenHandle(self, version, reserved, negotiated, handle):
                handle._obj.value = 1
                return 0

            def WlanEnumInterfaces(self, handle, reserved, interfaces):
                interfaces._obj.value = ctypes.addressof(self.interfaces)
                return 0

            def WlanRegisterNotification(self, handle, source, ignore, callback, context, reserved, previous):
                self.callback = callback
                return 0

            def WlanScan(self, handle, guid, ssid, data, reserved):
                if self.notification is not None:
                    event = wps.NotificationData()
                    event.source = 8
                    event.code = self.notification
                    event.guid = ctypes.cast(guid, ctypes.POINTER(wps.Guid)).contents
                    self.callback(ctypes.pointer(event), None)
                return 0

            def WlanGetNetworkBssList(self, handle, guid, ssid, bss_type, security, reserved, result):
                self.read_count += 1
                result._obj.value = ctypes.addressof(self.bss)
                return 0

            def WlanFreeMemory(self, pointer):
                pass

            def WlanCloseHandle(self, handle, reserved):
                return 0

        for notification in (7, 8, None):
            with self.subTest(notification=notification):
                fake = FakeWlan(notification)
                with patch.object(wps, "_open_wlan", return_value=fake):
                    if notification == 7:
                        self.assertEqual(wps.scan_nearby(), [])
                        self.assertEqual(fake.read_count, 1)
                    elif notification == 8:
                        with self.assertRaisesRegex(OSError, "scan failed"):
                            wps.scan_nearby()
                        self.assertEqual(fake.read_count, 0)
                    else:
                        with patch.object(wps.threading.Event, "wait", return_value=False):
                            with self.assertRaisesRegex(TimeoutError, "timed out"):
                                wps.scan_nearby()
                        self.assertEqual(fake.read_count, 0)

    def test_ui_requires_authorization_and_displays_results(self):
        root = app.create_window()
        self.addCleanup(lambda: root.tk.call(root.protocol("WM_DELETE_WINDOW")))
        root.withdraw()
        content = root.winfo_children()[0]
        controls = content.winfo_children()[2]
        checkbox = next(child for child in controls.winfo_children() if isinstance(child, ttk.Checkbutton))
        button = next(child for child in controls.winfo_children() if isinstance(child, ttk.Button))
        label = next(child for child in content.winfo_children() if child.winfo_class() == "TLabel" and child.cget("textvariable"))
        results_frame = next(child for child in content.winfo_children() if any(item.winfo_class() == "Treeview" for item in child.winfo_children()))
        results = next(child for child in results_frame.winfo_children() if isinstance(child, ttk.Treeview))
        details_frame = next(child for child in content.winfo_children() if child.winfo_class() == "TLabelframe")
        details = next(child for child in details_frame.winfo_children() if isinstance(child, tk.Text))
        observation = wps.Observation("adapter", "test", "00:11:22:33:44:55", "WPS advertised", -42, 75, 2412000, 7, 1, "RSN advertised")
        second = wps.Observation("adapter", "test", "00:11:22:33:44:66", "WPS unknown")
        with patch.object(app, "scan_nearby", side_effect=[[observation, second], OSError("permission denied")]) as scan:
            button.invoke()
            scan.assert_not_called()
            self.assertIn("Confirm authorization", label.cget("text"))
            checkbox.invoke()
            button.invoke()
            deadline = time.monotonic() + 3
            while not results.get_children() and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            scan.assert_called_once_with()
            self.assertEqual(len(results.get_children()), 2)
            results.selection_set("1")
            root.update()
            self.assertIn("00:11:22:33:44:66", details.get("1.0", "end"))
            results.selection_set("0")
            root.update()
            self.assertIn("00:11:22:33:44:55", details.get("1.0", "end"))
            self.assertIn("WPS advertised", details.get("1.0", "end"))
            button.invoke()
            deadline = time.monotonic() + 3
            while "Scan failed" not in label.cget("text") and time.monotonic() < deadline:
                root.update()
                time.sleep(0.01)
            self.assertIn("permission denied", label.cget("text"))
            self.assertEqual(results.get_children(), ())


if __name__ == "__main__":
    unittest.main()
