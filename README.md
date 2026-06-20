# STRUGGLER v2.0

Advanced Python-based port scanner designed for network reconnaissance and security analysis.

## Features

✅ TCP Scanner
✅ UDP Scanner
✅ IPv4 / IPv6 auto-detection
✅ Banner grabbing
✅ Live progress bar
✅ Risk classification (SAFE / CAUTION / DANGER)
✅ Protocol badges
✅ Vulnerability hints
✅ TXT/JSON export
✅ Scan history
✅ Graceful Ctrl+C handling

## Architecture

* Colors → ANSI color management
* UDPScanner → UDP scanning engine
* StrugglerScanner → TCP/UDP scan core
* ReportManager → Export and history management
* UI → Menus and display logic

## Run

```bash
python scanner.py
```

UDP mode:

```bash
sudo python scanner.py
```

## Screenshots

![Main](images/screenshot1.png)

![Results](images/screenshot2.png)

## Disclaimer

This tool is intended for educational purposes and authorized security testing only.
