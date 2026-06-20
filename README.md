# STRUGGLER v2.0

Advanced Python-based port scanner designed for network reconnaissance and security analysis.


![Main](<img width="932" height="685" alt="image" src="https://github.com/user-attachments/assets/b4cf60f0-1538-4df8-a0da-c025c4fa5c89" />
)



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

![how to use](<img width="772" height="542" alt="image" src="https://github.com/user-attachments/assets/4e100b8d-4b2b-4ae4-936a-49a6eab9bec0" />
)

## Disclaimer

This tool is intended for educational purposes and authorized security testing only.
