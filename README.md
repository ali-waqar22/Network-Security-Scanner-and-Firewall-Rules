# 🔐 Network Security Scanner & Firewall Visualizer
### Assignment 3 — Information Security

---

## 📁 Project Structure

```
A3_NetworkScanner/
├── app.py              ← Flask server (run this)
├── scanner.py          ← Nmap scanning engine
├── firewall.py         ← Firewall rule logic
├── requirements.txt    ← Python dependencies
├── templates/
│   └── index.html      ← Frontend HTML UI
└── static/
    ├── style.css       ← Dark theme stylesheet
    └── app.js          ← Frontend JavaScript
```

---

## ⚙️ Setup & Run

### Step 1 — Install Nmap (system tool)
```bash
# macOS
brew install nmap

# Ubuntu / Debian
sudo apt install nmap

# Windows — download from https://nmap.org/download.html
```

### Step 2 — Install Python dependencies
```bash
pip install -r requirements.txt
```

### Step 3 — Run the Flask server
```bash
python app.py
```

### Step 4 — Open in browser
```
http://127.0.0.1:5000
```

---

## 🚀 Features

| Feature | Description |
|---|---|
| TCP Port Scan | Full connect scan (no root needed) |
| UDP Port Scan | UDP scan (requires root/admin) |
| SYN Stealth Scan | Half-open scan (requires root/admin) |
| Results Table | IP, Port, Protocol, State, Service, Version |
| Export CSV | Download scan results as .csv file |
| Firewall Rules | Add allow/deny rules with priority |
| Rule Chaining | Rules evaluated in priority order |
| Packet Simulator | Test any packet against active rules |
| Traffic Diagram | Canvas visual showing ALLOW/BLOCK flow |

---

## 📝 Notes

- UDP and SYN scans require running with `sudo` (Linux/macOS) or as Administrator (Windows)
- Use `scanme.nmap.org` as a safe public test target (Nmap's official test host)
- Firewall rules reset when the server restarts (in-memory storage)
