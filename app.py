"""Desktop application for authorized Wi-Fi security assessments."""

import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import ttk

from wps import Observation, scan_nearby


def create_window() -> tk.Tk:
    root = tk.Tk()
    root.title("WiFi Security Testing Framework")
    root.geometry("900x700")
    root.minsize(650, 520)
    executor = ThreadPoolExecutor(max_workers=1)

    def close() -> None:
        executor.shutdown(wait=False, cancel_futures=True)
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    content = ttk.Frame(root, padding=18)
    content.pack(fill="both", expand=True)
    ttk.Label(content, text="WiFi Security Testing Framework", font=("TkDefaultFont", 18, "bold")).pack(anchor="w")
    ttk.Label(content, text="Only assess networks you own or are explicitly authorized to test.").pack(anchor="w", pady=(6, 8))

    controls = ttk.Frame(content)
    controls.pack(fill="x")
    authorized = tk.BooleanVar(value=False)
    ttk.Checkbutton(controls, text="I am authorized to conduct wireless discovery here.", variable=authorized).pack(side="left")
    status = tk.StringVar(value="Select Scan to discover nearby access points.")
    ttk.Label(content, textvariable=status, wraplength=800).pack(anchor="w", pady=8)

    results_frame = ttk.Frame(content)
    results_frame.pack(fill="both", expand=True)
    results = ttk.Treeview(results_frame, columns=("ssid", "bssid", "signal", "adapter"), show="headings", selectmode="browse", height=10)
    for column, heading, width in (
        ("ssid", "SSID", 220), ("bssid", "BSSID", 150),
        ("signal", "Signal", 90), ("adapter", "Adapter", 220),
    ):
        results.heading(column, text=heading)
        results.column(column, width=width, minwidth=70)
    scrollbar = ttk.Scrollbar(results_frame, orient="vertical", command=results.yview)
    results.configure(yscrollcommand=scrollbar.set)
    results.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")

    details_frame = ttk.LabelFrame(content, text="Selected access point", padding=10)
    details_frame.pack(fill="both", expand=True, pady=(12, 0))
    details = tk.Text(details_frame, height=8, wrap="word", state="disabled")
    details_scrollbar = ttk.Scrollbar(details_frame, orient="vertical", command=details.yview)
    details.configure(yscrollcommand=details_scrollbar.set)
    details.pack(side="left", fill="both", expand=True)
    details_scrollbar.pack(side="right", fill="y")
    observations: list[Observation] = []

    def show_details(text: str) -> None:
        details.configure(state="normal")
        details.delete("1.0", "end")
        details.insert("1.0", text)
        details.configure(state="disabled")

    def select_network(_event: tk.Event) -> None:
        selection = results.selection()
        if not selection:
            return
        item = observations[int(selection[0])]
        phy = {1: "FHSS", 2: "DSSS", 3: "IR", 4: "OFDM", 5: "HR-DSSS", 6: "ERP", 7: "HT", 8: "VHT", 9: "DMG", 10: "HE"}.get(item.phy_type, f"Unknown ({item.phy_type})")
        network_type = {1: "Infrastructure", 2: "Ad hoc"}.get(item.bss_type, f"Unknown ({item.bss_type})")
        show_details(
            f"SSID: {item.ssid}\nBSSID: {item.bssid}\nAdapter: {item.interface}\n"
            f"Signal: {item.rssi} dBm; link quality: {item.quality}%\n"
            f"Center frequency: {item.frequency / 1000:g} MHz\n"
            f"Network type: {network_type}; PHY: {phy}\n"
            f"Security: {item.security}\nWPS: {item.result}\n\n"
            "Advertised data is unverified and may be incomplete or stale."
        )

    results.bind("<<TreeviewSelect>>", select_network)

    def start_scan() -> None:
        if not authorized.get():
            status.set("Confirm authorization before scanning.")
            return
        results.delete(*results.get_children())
        observations.clear()
        show_details("")
        status.set("Scanning... Windows may request location permission.")
        scan_button.configure(state="disabled")
        future = executor.submit(scan_nearby)

        def finish_scan() -> None:
            if not future.done():
                root.after(100, finish_scan)
                return
            try:
                observations.extend(future.result())
                for index, item in enumerate(observations):
                    results.insert("", "end", iid=str(index), values=(item.ssid, item.bssid, f"{item.rssi} dBm", item.interface))
                status.set(f"Found {len(observations)} access point(s). Select one to view details.")
            except (OSError, ValueError) as error:
                status.set(f"Scan failed: {error}")
            finally:
                scan_button.configure(state="normal")

        root.after(100, finish_scan)

    scan_button = ttk.Button(controls, text="Scan", command=start_scan)
    scan_button.pack(side="right")
    return root


def main() -> None:
    create_window().mainloop()


if __name__ == "__main__":
    main()
