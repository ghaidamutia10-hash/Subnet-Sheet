# Subnet-Sheet
Lightweight IPv4/CIDR calculator and 32-bit binary visualizer built with Python, Flask, and IP address.
# subnet-sheet

A lightweight IPv4/CIDR calculator and subnetting sheet built with Python and Flask. It breaks down network specs, maps IP and subnet mask bits into a 32-bit grid, and splits a network into smaller subnet blocks.

## Features

- **IPv4 / CIDR Analysis:** Computes network address, broadcast address, subnet mask, wildcard mask, usable host range, total addresses, and IP classification (private, public, loopback, etc.).
- **32-Bit Binary Map:** Separates network bits and host bits visually across four octets.
- **Subnet Splitter:** Splits a CIDR block into a smaller target prefix (up to 64 blocks previewed) with a clean range table.
- **Edge-Case Handling:** Supports `/31` and `/32` host calculations cleanly.
- **Quick Presets:** One-click sample inputs (`192.168.10.0/24`, `10.0.4.25/22`, `172.16.8.1/28`).

## Built With

- Python 3 + Flask (`ipaddress` standard library)
- HTML5, CSS3, Vanilla JavaScript

## Project Structure

```text
subnet-sheet/
├── app.py
├── requirements.txt
├── templates/
│   └── index.html
└── static/
    ├── style.css
    └── script.js
