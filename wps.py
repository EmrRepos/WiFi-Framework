"""Read WPS advertisements from the Windows WLAN BSS cache."""

import ctypes
import re
import sys
import threading
from ctypes import wintypes
from dataclasses import dataclass


class Guid(ctypes.Structure):
    _fields_ = [
        ("data1", wintypes.DWORD),
        ("data2", wintypes.WORD),
        ("data3", wintypes.WORD),
        ("data4", ctypes.c_ubyte * 8),
    ]


class InterfaceInfo(ctypes.Structure):
    _fields_ = [
        ("guid", Guid),
        ("description", wintypes.WCHAR * 256),
        ("state", wintypes.DWORD),
    ]


class Ssid(ctypes.Structure):
    _fields_ = [("length", wintypes.ULONG), ("value", ctypes.c_ubyte * 32)]


class RateSet(ctypes.Structure):
    _fields_ = [("length", wintypes.ULONG), ("rates", wintypes.USHORT * 126)]


class BssEntry(ctypes.Structure):
    _fields_ = [
        ("ssid", Ssid),
        ("phy_id", wintypes.ULONG),
        ("bssid", ctypes.c_ubyte * 6),
        ("bss_type", ctypes.c_int),
        ("phy_type", ctypes.c_int),
        ("rssi", wintypes.LONG),
        ("quality", wintypes.ULONG),
        ("in_reg_domain", ctypes.c_ubyte),
        ("beacon_period", wintypes.USHORT),
        ("timestamp", ctypes.c_ulonglong),
        ("host_timestamp", ctypes.c_ulonglong),
        ("capability", wintypes.USHORT),
        ("frequency", wintypes.ULONG),
        ("rate_set", RateSet),
        ("ie_offset", wintypes.ULONG),
        ("ie_size", wintypes.ULONG),
    ]


class NotificationData(ctypes.Structure):
    _fields_ = [
        ("source", wintypes.DWORD),
        ("code", wintypes.DWORD),
        ("guid", Guid),
        ("data_size", wintypes.DWORD),
        ("data", ctypes.c_void_p),
    ]


@dataclass(frozen=True)
class Observation:
    interface: str
    ssid: str
    bssid: str
    result: str
    rssi: int = 0
    quality: int = 0
    frequency: int = 0
    phy_type: int = 0
    bss_type: int = 0
    security: str = "Unknown"


def normalize_bssid(value: str) -> str:
    value = value.strip()
    if not re.fullmatch(r"[0-9a-fA-F]{2}([:-])[0-9a-fA-F]{2}(?:\1[0-9a-fA-F]{2}){4}", value):
        raise ValueError("Enter a BSSID as six hexadecimal pairs, e.g. 00:11:22:33:44:55.")
    return value.replace("-", ":").upper()


def describe_wps(data: bytes) -> str:
    """Interpret untrusted information elements without assuming absence means disabled."""
    offset = 0
    wps_data = bytearray()
    found = False
    while offset < len(data):
        if offset + 2 > len(data):
            return "Inconclusive: truncated information element."
        element_id, length = data[offset : offset + 2]
        offset += 2
        if offset + length > len(data):
            return "Inconclusive: truncated information element."
        value = data[offset : offset + length]
        offset += length
        if element_id == 221 and value.startswith(b"\x00\x50\xf2\x04"):
            found = True
            wps_data.extend(value[4:])
    if not found:
        return "No WPS advertisement observed; WPS status is unknown."

    locked_values = []
    offset = 0
    while offset < len(wps_data):
        if offset + 4 > len(wps_data):
            return "WPS advertised; attributes are malformed or incomplete."
        attribute = int.from_bytes(wps_data[offset : offset + 2], "big")
        length = int.from_bytes(wps_data[offset + 2 : offset + 4], "big")
        offset += 4
        if offset + length > len(wps_data):
            return "WPS advertised; attributes are malformed or incomplete."
        value = wps_data[offset : offset + length]
        offset += length
        if attribute == 0x1057:
            if len(value) != 1 or value[0] not in (0, 1):
                return "WPS advertised; setup-locked attribute is invalid."
            locked_values.append(value[0])

    if len(set(locked_values)) > 1:
        return "WPS advertised; conflicting setup-locked attributes."
    if locked_values:
        locked = "yes" if locked_values[0] else "no"
        return f"WPS advertised; setup locked: {locked} (as advertised)."
    return "WPS advertised; setup-locked status was not advertised."


def _check(code: int, operation: str) -> None:
    if code:
        raise OSError(code, f"{operation} failed: {ctypes.FormatError(code).strip()}")


def describe_security(data: bytes, privacy: bool) -> str:
    offset = 0
    protocols = []
    while offset < len(data):
        if offset + 2 > len(data):
            return "Unknown: incomplete information elements"
        element_id, length = data[offset : offset + 2]
        offset += 2
        if offset + length > len(data):
            return "Unknown: incomplete information elements"
        value = data[offset : offset + length]
        offset += length
        if element_id == 48:
            protocols.append("RSN")
        elif element_id == 221 and value.startswith(b"\x00\x50\xf2\x01"):
            protocols.append("WPA")
    if protocols:
        return f"{', '.join(dict.fromkeys(protocols))} advertised; exact authentication unknown"
    if privacy:
        return "Privacy bit set; exact security unknown"
    return "No security advertisement observed; security status unknown"


def _bss_observations(address: int, target: str | None, interface: str) -> list[Observation]:
    total = wintypes.DWORD.from_address(address).value
    count = wintypes.DWORD.from_address(address + 4).value
    header_size = 8
    entry_size = ctypes.sizeof(BssEntry)
    if total < header_size or count > (total - header_size) // entry_size:
        raise ValueError("Windows returned an invalid BSS list.")
    results = []
    for index in range(count):
        entry_address = address + header_size + index * entry_size
        entry = BssEntry.from_address(entry_address)
        bssid = ":".join(f"{part:02X}" for part in entry.bssid)
        if target is not None and bssid != target:
            continue
        if entry.ssid.length > 32:
            raise ValueError("Windows returned an invalid SSID length.")
        start = entry_address - address + entry.ie_offset
        if entry.ie_size > 2324 or start > total or entry.ie_size > total - start:
            raise ValueError("Windows returned invalid information element bounds.")
        data = ctypes.string_at(address + start, entry.ie_size)
        ssid = bytes(entry.ssid.value[: entry.ssid.length]).decode("utf-8", errors="replace")
        results.append(Observation(
            interface, ssid or "<hidden>", bssid, describe_wps(data),
            entry.rssi, entry.quality, entry.frequency, entry.phy_type, entry.bss_type,
            describe_security(data, bool(entry.capability & 0x10)),
        ))
    return results


def _open_wlan():
    if sys.platform != "win32":
        raise OSError("Live Wi-Fi assessment is currently supported on Windows only.")

    wlan = ctypes.WinDLL("wlanapi")
    wlan.WlanOpenHandle.argtypes = [wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.HANDLE)]
    wlan.WlanOpenHandle.restype = wintypes.DWORD
    wlan.WlanEnumInterfaces.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    wlan.WlanEnumInterfaces.restype = wintypes.DWORD
    wlan.WlanGetNetworkBssList.argtypes = [wintypes.HANDLE, ctypes.POINTER(Guid), ctypes.c_void_p, ctypes.c_int, wintypes.BOOL, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    wlan.WlanGetNetworkBssList.restype = wintypes.DWORD
    wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    wlan.WlanFreeMemory.restype = None
    wlan.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    wlan.WlanCloseHandle.restype = wintypes.DWORD
    wlan.WlanScan.argtypes = [wintypes.HANDLE, ctypes.POINTER(Guid), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    wlan.WlanScan.restype = wintypes.DWORD
    wlan.WlanRegisterNotification.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
    ]
    wlan.WlanRegisterNotification.restype = wintypes.DWORD
    return wlan


def _read_networks(target: str | None, scan: bool) -> list[Observation]:
    wlan = _open_wlan()
    handle = wintypes.HANDLE()
    version = wintypes.DWORD()
    _check(wlan.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(handle)), "Opening WLAN service")
    interfaces = ctypes.c_void_p()
    callback = None
    try:
        _check(wlan.WlanEnumInterfaces(handle, None, ctypes.byref(interfaces)), "Enumerating wireless adapters")
        if not interfaces.value:
            raise ValueError("Windows returned no adapter list.")
        count = wintypes.DWORD.from_address(interfaces.value).value
        if not count:
            raise OSError("No wireless adapters found. Enable a Wi-Fi adapter and try again.")
        completed = threading.Event()
        scan_result = []
        current_guid = b""
        if scan:
            callback_type = ctypes.WINFUNCTYPE(None, ctypes.POINTER(NotificationData), ctypes.c_void_p)

            def on_notification(notification, _context):
                data = notification.contents
                if data.source == 8 and bytes(data.guid) == current_guid and data.code in (7, 8):
                    scan_result.append(data.code)
                    completed.set()

            callback = callback_type(on_notification)
            _check(wlan.WlanRegisterNotification(handle, 8, False, callback, None, None, None), "Registering scan notifications")
        results = []
        for index in range(count):
            info = InterfaceInfo.from_address(interfaces.value + 8 + index * ctypes.sizeof(InterfaceInfo))
            if scan:
                completed.clear()
                scan_result.clear()
                current_guid = bytes(info.guid)
                _check(wlan.WlanScan(handle, ctypes.byref(info.guid), None, None, None), f"Starting scan for {info.description}")
                if not completed.wait(10):
                    raise TimeoutError(f"Scan timed out for {info.description}; results may be stale. Try again.")
                if scan_result[0] == 8:
                    raise OSError(f"Windows reported that the scan failed for {info.description}.")
            bss_list = ctypes.c_void_p()
            _check(wlan.WlanGetNetworkBssList(handle, ctypes.byref(info.guid), None, 3, False, None, ctypes.byref(bss_list)), f"Reading BSS cache for {info.description}")
            try:
                if not bss_list.value:
                    raise ValueError("Windows returned no BSS list.")
                results.extend(_bss_observations(bss_list.value, target, info.description))
            finally:
                wlan.WlanFreeMemory(bss_list)
        return results
    finally:
        if interfaces.value:
            wlan.WlanFreeMemory(interfaces)
        _check(wlan.WlanCloseHandle(handle, None), "Closing WLAN service")


def assess_wps(bssid: str) -> list[Observation]:
    return _read_networks(normalize_bssid(bssid), False)


def scan_nearby() -> list[Observation]:
    return _read_networks(None, True)
