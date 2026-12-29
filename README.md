# pentool

Menu-driven nmap automation. Run nmap without typing flags — pick from
menus, the tool builds and runs the command.

For authorized penetration testing and security research only.

## Requirements

- Linux or macOS (Windows: use WSL)
- Python 3.9+
- nmap installed

## Run

```bash
sudo python3 nmap_tool.py     # full feature set
python3 nmap_tool.py          # non-root (connect scans only)
