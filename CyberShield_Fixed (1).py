import tkinter as tk
from tkinter import filedialog, messagebox
import csv
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime


class CyberShield:
    """Educational Blue Team log analysis dashboard."""

    IPV4_PATTERN = re.compile(
        r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
    )

    FAILED_LOGIN_PATTERN = re.compile(
        r"failed\s+login|login\s+failed|authentication\s+failed",
        re.IGNORECASE,
    )
    SCAN_PATTERN = re.compile(
        r"port\s*scan|nmap|syn\s*scan",
        re.IGNORECASE,
    )
    SUSPICIOUS_PATTERN = re.compile(
        r"malware|unauthorized|ransomware|intrusion",
        re.IGNORECASE,
    )

    def __init__(self, root):
        self.root = root
        self.root.title("CyberShield - Security Threat Detection System")
        self.root.geometry("1150x740")
        self.root.minsize(900, 600)
        self.root.configure(bg="#101820")

        self.logs = []
        self.alerts = []
        self.risk_data = {}

        self.setup_ui()
        self.load_sample_logs()

    # ---------------- USER INTERFACE ----------------

    def setup_ui(self):
        header = tk.Frame(self.root, bg="#172B3A", height=75)
        header.pack(fill="x")

        tk.Label(
            header,
            text="CYBERSHIELD",
            font=("Arial", 23, "bold"),
            fg="#00E5FF",
            bg="#172B3A",
        ).pack(side="left", padx=25, pady=18)

        tk.Label(
            header,
            text="Blue Team Security & Threat Detection",
            font=("Arial", 11),
            fg="white",
            bg="#172B3A",
        ).pack(side="right", padx=25)

        cards = tk.Frame(self.root, bg="#101820")
        cards.pack(fill="x", padx=15, pady=15)

        self.total_label = self.create_card(cards, "TOTAL LOGS", "0", 0)
        self.threat_label = self.create_card(cards, "THREATS FOUND", "0", 1)
        self.ip_label = self.create_card(cards, "UNIQUE IPs", "0", 2)
        self.risk_label = self.create_card(cards, "RISK SCORE", "0/100", 3)
        self.status_label = self.create_card(cards, "SYSTEM STATUS", "READY", 4)

        button_frame = tk.Frame(self.root, bg="#101820")
        button_frame.pack(fill="x", padx=12, pady=5)

        buttons = [
            ("Load Log File", self.load_log_file),
            ("Analyze Logs", self.analyze_logs),
            ("IP Analysis", self.ip_analysis),
            ("Risk Analysis", self.risk_analysis),
            ("Export Report", self.export_report),
            ("Clear Logs", self.clear_logs),
        ]

        for title, command in buttons:
            tk.Button(
                button_frame,
                text=title,
                command=command,
                bg="#007C91",
                fg="white",
                activebackground="#00A6BD",
                activeforeground="white",
                font=("Arial", 9, "bold"),
                relief="flat",
                padx=10,
                pady=9,
                cursor="hand2",
            ).pack(side="left", padx=4)

        content = tk.Frame(self.root, bg="#101820")
        content.pack(fill="both", expand=True, padx=15, pady=10)

        left = tk.Frame(content, bg="#172B3A")
        left.pack(side="left", fill="both", expand=True, padx=(0, 7))

        tk.Label(
            left,
            text="SECURITY LOGS",
            font=("Arial", 12, "bold"),
            fg="#00E5FF",
            bg="#172B3A",
        ).pack(anchor="w", padx=10, pady=8)

        self.log_box = tk.Text(
            left,
            bg="#0B1118",
            fg="#D7E3EA",
            insertbackground="white",
            font=("Consolas", 10),
            wrap="word",
            relief="flat",
        )
        self.log_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        right = tk.Frame(content, bg="#172B3A")
        right.pack(side="right", fill="both", expand=True, padx=(7, 0))

        tk.Label(
            right,
            text="THREAT ALERTS / ANALYSIS",
            font=("Arial", 12, "bold"),
            fg="#FF5252",
            bg="#172B3A",
        ).pack(anchor="w", padx=10, pady=8)

        self.alert_box = tk.Text(
            right,
            bg="#0B1118",
            fg="#FF8A80",
            insertbackground="white",
            font=("Consolas", 10),
            wrap="word",
            relief="flat",
        )
        self.alert_box.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        tk.Label(
            self.root,
            text="CyberShield | Educational Blue Team Security Project",
            bg="#172B3A",
            fg="#AAB7C4",
            font=("Arial", 9),
        ).pack(fill="x", side="bottom", pady=5)

    def create_card(self, parent, title, value, column):
        card = tk.Frame(parent, bg="#172B3A", padx=12, pady=10)
        card.grid(row=0, column=column, padx=5, sticky="nsew")
        parent.grid_columnconfigure(column, weight=1)

        tk.Label(
            card,
            text=title,
            bg="#172B3A",
            fg="#AAB7C4",
            font=("Arial", 8, "bold"),
        ).pack()

        label = tk.Label(
            card,
            text=value,
            bg="#172B3A",
            fg="#00E5FF",
            font=("Arial", 17, "bold"),
        )
        label.pack(pady=5)
        return label

    # ---------------- LOG DATA ----------------

    def load_sample_logs(self):
        self.logs = [
            "2026-10-30 10:00:01 FAILED LOGIN from 192.168.1.10",
            "2026-10-30 10:00:05 FAILED LOGIN from 192.168.1.10",
            "2026-10-30 10:00:08 FAILED LOGIN from 192.168.1.10",
            "2026-10-30 10:01:00 SUCCESSFUL LOGIN from 192.168.1.20",
            "2026-10-30 10:02:00 PORT SCAN detected from 192.168.1.30",
            "2026-10-30 10:03:00 FAILED LOGIN from 10.0.0.5",
            "2026-10-30 10:04:00 NMAP SYN SCAN detected from 192.168.1.40",
            "2026-10-30 10:05:00 SUCCESSFUL LOGIN from 8.8.8.8",
        ]
        self.alerts = []
        self.risk_data = {}
        self.display_logs()
        self.update_dashboard()
        self.show_message("Sample security logs loaded. Choose an analysis button.")

    def display_logs(self):
        self.log_box.delete("1.0", tk.END)
        if not self.logs:
            self.log_box.insert(tk.END, "No logs loaded.\n")
            return
        self.log_box.insert(tk.END, "\n".join(self.logs) + "\n")

    def load_log_file(self):
        path = filedialog.askopenfilename(
            title="Select Security Log File",
            filetypes=[
                ("Text and Log Files", "*.txt *.log"),
                ("Text Files", "*.txt"),
                ("Log Files", "*.log"),
                ("All Files", "*.*"),
            ],
        )
        if not path:
            return

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as file:
                loaded_logs = [line.strip() for line in file if line.strip()]
        except OSError as error:
            messagebox.showerror("File Error", str(error))
            return

        self.logs = loaded_logs
        self.alerts = []
        self.risk_data = {}
        self.display_logs()
        self.alert_box.delete("1.0", tk.END)
        self.update_dashboard()
        self.show_message(f"Loaded {len(self.logs)} log line(s).")

    # ---------------- IP EXTRACTION ----------------

    @classmethod
    def extract_ips(cls, log_line):
        """Return every valid IPv4 address found in one log line."""
        found = set()
        for candidate in cls.IPV4_PATTERN.findall(log_line):
            try:
                parsed = ipaddress.IPv4Address(candidate)
                found.add(str(parsed))
            except ipaddress.AddressValueError:
                # Ignore invalid dotted numbers such as 999.999.1.1
                continue
        return found

    def get_all_ips(self):
        ips = set()
        for log in self.logs:
            ips.update(self.extract_ips(log))
        return ips

    # ---------------- THREAT ANALYSIS ----------------

    def analyze_logs(self):
        if not self.logs:
            messagebox.showwarning("No Logs", "Load a log file before running analysis.")
            return

        failed_attempts = Counter()
        self.alerts = []

        for log in self.logs:
            ips = self.extract_ips(log)
            is_failed_login = bool(self.FAILED_LOGIN_PATTERN.search(log))
            is_scan = bool(self.SCAN_PATTERN.search(log))
            is_suspicious = bool(self.SUSPICIOUS_PATTERN.search(log))

            if is_failed_login:
                for ip in ips:
                    failed_attempts[ip] += 1

            if is_scan:
                source = ", ".join(sorted(ips)) if ips else "Unknown IP"
                self.alerts.append(f"[HIGH] Possible port scan detected: {source}")

            if is_suspicious:
                source = ", ".join(sorted(ips)) if ips else "Unknown IP"
                self.alerts.append(f"[HIGH] Suspicious security event: {source}")

        for ip, count in sorted(failed_attempts.items()):
            if count >= 3:
                self.alerts.append(
                    f"[CRITICAL] Possible brute-force activity: {ip} "
                    f"({count} failed attempts)"
                )

        self.alert_box.delete("1.0", tk.END)
        if self.alerts:
            self.alert_box.insert(tk.END, "THREAT DETECTION RESULTS\n")
            self.alert_box.insert(tk.END, "========================\n\n")
            for alert in self.alerts:
                self.alert_box.insert(tk.END, alert + "\n\n")
        else:
            self.alert_box.insert(tk.END, "No suspicious activity detected in the loaded logs.\n")

        self.calculate_risk_score()
        self.update_dashboard()
        messagebox.showinfo(
            "Analysis Complete",
            f"Analysis completed.\nThreat alerts found: {len(self.alerts)}",
        )

    # ---------------- IP ANALYSIS ----------------

    def ip_analysis(self):
        ips = self.get_all_ips()
        self.alert_box.delete("1.0", tk.END)
        self.alert_box.insert(tk.END, "IP ADDRESS ANALYSIS\n")
        self.alert_box.insert(tk.END, "===================\n\n")

        if not ips:
            self.alert_box.insert(
                tk.END,
                "No valid IPv4 addresses found in the loaded logs.\n\n"
                "Load a .txt or .log file containing addresses such as 192.168.1.10.",
            )
            return

        for ip in sorted(ips, key=lambda value: int(ipaddress.IPv4Address(value))):
            address = ipaddress.ip_address(ip)
            if address.is_loopback:
                category = "Loopback IP"
            elif address.is_private:
                category = "Private IP"
            elif address.is_link_local:
                category = "Link-local IP"
            elif address.is_reserved or address.is_multicast:
                category = "Reserved / Multicast IP"
            else:
                category = "Public IP"

            self.alert_box.insert(
                tk.END,
                f"IP: {ip}\nType: {category}\n\n",
            )

        self.update_dashboard()

    # ---------------- RISK SCORING ----------------

    def calculate_risk_score(self):
        failed_attempts = Counter()
        port_scans = Counter()
        suspicious_events = Counter()
        all_ips = self.get_all_ips()

        for log in self.logs:
            ips = self.extract_ips(log)
            for ip in ips:
                if self.FAILED_LOGIN_PATTERN.search(log):
                    failed_attempts[ip] += 1
                if self.SCAN_PATTERN.search(log):
                    port_scans[ip] += 1
                if self.SUSPICIOUS_PATTERN.search(log):
                    suspicious_events[ip] += 1

        self.risk_data = {}
        overall_score = 0

        for ip in sorted(all_ips):
            failed = failed_attempts[ip]
            scans = port_scans[ip]
            suspicious = suspicious_events[ip]

            score = 0
            recommendations = []

            if failed:
                score += min(failed * 10, 50)
                recommendations.append("Review failed login attempts; enable MFA and account lockout.")
            if scans:
                score += min(scans * 25, 50)
                recommendations.append("Investigate the source and review exposed network ports.")
            if suspicious:
                score += min(suspicious * 30, 60)
                recommendations.append("Investigate the suspicious event and check affected systems.")

            score = min(score, 100)
            if score >= 80:
                level = "CRITICAL"
            elif score >= 60:
                level = "HIGH"
            elif score >= 30:
                level = "MEDIUM"
            else:
                level = "LOW"

            if not recommendations:
                recommendations.append("No matching suspicious activity found for this IP.")

            self.risk_data[ip] = {
                "score": score,
                "level": level,
                "failed": failed,
                "scans": scans,
                "suspicious": suspicious,
                "recommendations": recommendations,
            }
            overall_score = max(overall_score, score)

        return overall_score

    def risk_analysis(self):
        if not self.logs:
            messagebox.showwarning("No Logs", "Load a log file before running risk analysis.")
            return

        overall_score = self.calculate_risk_score()
        self.alert_box.delete("1.0", tk.END)
        self.alert_box.insert(tk.END, "CYBERSHIELD RISK ANALYSIS\n")
        self.alert_box.insert(tk.END, "=========================\n\n")
        self.alert_box.insert(tk.END, f"Overall Risk Score: {overall_score}/100\n\n")

        if not self.risk_data:
            self.alert_box.insert(tk.END, "No valid IP addresses were found in the logs.")
        else:
            for ip, data in self.risk_data.items():
                self.alert_box.insert(
                    tk.END,
                    f"IP ADDRESS: {ip}\n"
                    f"RISK SCORE: {data['score']}/100\n"
                    f"RISK LEVEL: {data['level']}\n"
                    f"Failed Logins: {data['failed']}\n"
                    f"Scan Events: {data['scans']}\n"
                    f"Other Suspicious Events: {data['suspicious']}\n"
                    "SECURITY RECOMMENDATIONS:\n",
                )
                for recommendation in data["recommendations"]:
                    self.alert_box.insert(tk.END, f"  - {recommendation}\n")
                self.alert_box.insert(tk.END, "\n------------------------------\n\n")

        self.update_dashboard()
        messagebox.showinfo("Risk Analysis Complete", "Risk scoring completed successfully.")

    # ---------------- DASHBOARD ----------------

    def update_dashboard(self):
        unique_ips = self.get_all_ips()
        score = self.calculate_risk_score() if self.logs else 0

        self.total_label.config(text=str(len(self.logs)))
        self.threat_label.config(text=str(len(self.alerts)))
        self.ip_label.config(text=str(len(unique_ips)))
        self.risk_label.config(text=f"{score}/100")
        self.status_label.config(text="ACTIVE")

    # ---------------- REPORT EXPORT ----------------

    def export_report(self):
        if not self.logs:
            messagebox.showwarning("No Data", "There are no logs to export.")
            return

        if not self.risk_data:
            self.calculate_risk_score()

        path = filedialog.asksaveasfilename(
            title="Save CyberShield Report",
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
            initialfile="CyberShield_Report.csv",
        )
        if not path:
            return

        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as file:
                writer = csv.writer(file)
                writer.writerow(["CYBERSHIELD SECURITY REPORT"])
                writer.writerow(["Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
                writer.writerow([])
                writer.writerow(["SECURITY LOGS"])
                writer.writerow(["Security Log"])
                for log in self.logs:
                    writer.writerow([log])

                writer.writerow([])
                writer.writerow(["THREAT ALERTS"])
                for alert in self.alerts:
                    writer.writerow([alert])

                writer.writerow([])
                writer.writerow([
                    "IP ADDRESS", "RISK SCORE", "RISK LEVEL",
                    "FAILED LOGINS", "SCAN EVENTS", "SUSPICIOUS EVENTS",
                    "RECOMMENDATIONS",
                ])
                for ip, data in self.risk_data.items():
                    writer.writerow([
                        ip,
                        data["score"],
                        data["level"],
                        data["failed"],
                        data["scans"],
                        data["suspicious"],
                        " | ".join(data["recommendations"]),
                    ])

            messagebox.showinfo("Export Successful", "Security report exported successfully.")
        except OSError as error:
            messagebox.showerror("Export Error", str(error))

    # ---------------- CLEAR LOGS ----------------

    def clear_logs(self):
        if not messagebox.askyesno("Confirm", "Are you sure you want to clear all logs?"):
            return

        self.logs = []
        self.alerts = []
        self.risk_data = {}
        self.log_box.delete("1.0", tk.END)
        self.alert_box.delete("1.0", tk.END)
        self.update_dashboard()
        self.show_message("All logs and analysis results have been cleared.")

    def show_message(self, message):
        self.alert_box.delete("1.0", tk.END)
        self.alert_box.insert(tk.END, message + "\n")


if __name__ == "__main__":
    root = tk.Tk()
    app = CyberShield(root)
    root.mainloop()
