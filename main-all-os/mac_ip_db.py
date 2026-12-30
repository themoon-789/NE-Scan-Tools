#!/usr/bin/env python3
"""
NE_Scan — Unified App Metadata, MAC/OUI Database & IP/CIDR Intelligence
========================================================================
Single Source of Truth สำหรับ:
  - เวอร์ชันแอปและวันที่อัปเดตฐานข้อมูล
  - ฐานข้อมูล MAC / OUI (รวมทุกโมดูล + Vendor รุ่นใหม่ 2023–2026)
  - การตรวจจับ Private/Randomized MAC (LAA) และ Multicast MAC
  - ตัวอัปเดตฐานข้อมูล IEEE OUI CSV Cache แบบ Optional
  - ฐานข้อมูล IPv4 / IPv6 Special Ranges (IANA/RFC), DNS, Cloud และ Multicast
  - ตัวคำนวณ Subnet (IPv4/IPv6 + Cisco Wildcard Mask)

Zero External Dependencies (Pure Python Standard Library)
"""

import csv
import io
import ipaddress
import json
import math
import os
import re
import socket
import urllib.parse
import urllib.request
from datetime import datetime

from ne_paths import DATA_DIR
from ne_sources import IEEE_OUI_CSV_URL, ONLINE_OUI_API_URL
import ne_tls
from ne_version import APP_NAME, __version__ as APP_VERSION

# ─── App & Database Metadata ────────────────────────────────────────
DB_UPDATED = "2026-12"
OUI_CACHE_PATH = os.path.join(DATA_DIR, "oui_cache.json")

_OUI_CACHE_MEM = {}
_OUI_CACHE_META = (None, None)  # (path, mtime)

# ─── Unified Built-in OUI Database (Deduplicated) ───────────────────
OUI_DATABASE = {
    '00:00:0C': 'Cisco', '00:00:48': 'Epson', '00:00:5E': 'Cisco/VRRP',
    '00:00:85': 'Canon', '00:00:AA': 'HP', '00:00:F0': 'Samsung Print',
    '00:01:42': 'Cisco', '00:01:43': 'Cisco', '00:01:63': 'Cisco',
    '00:01:64': 'Cisco', '00:01:96': 'Cisco', '00:01:97': 'Cisco',
    '00:01:C7': 'Cisco', '00:01:C9': 'Cisco', '00:01:E6': 'Hewlett-Packard',
    '00:01:E7': 'Hewlett-Packard', '00:02:16': 'Cisco', '00:02:17': 'Cisco',
    '00:02:3D': 'Cisco', '00:02:4A': 'Cisco', '00:02:4B': 'Cisco',
    '00:02:7D': 'Cisco', '00:02:7E': 'Cisco', '00:02:A5': 'Hewlett-Packard',
    '00:02:B3': 'Intel', '00:02:B9': 'Cisco', '00:02:BA': 'Cisco',
    '00:02:FC': 'Cisco', '00:02:FD': 'Cisco', '00:03:31': 'Cisco',
    '00:03:32': 'Cisco', '00:03:47': 'Intel', '00:03:6B': 'Cisco',
    '00:03:6C': 'Cisco', '00:03:93': 'Apple', '00:03:9F': 'Cisco',
    '00:03:A0': 'Cisco', '00:03:BA': 'Oracle/Sun', '00:03:E3': 'Cisco',
    '00:03:E4': 'Cisco', '00:03:FD': 'Cisco', '00:03:FE': 'Cisco',
    '00:03:FF': 'Microsoft Hyper-V', '00:04:23': 'Intel', '00:04:27': 'Cisco',
    '00:04:28': 'Cisco', '00:04:4D': 'Cisco', '00:04:4E': 'Cisco',
    '00:04:6D': 'Cisco', '00:04:6E': 'Cisco', '00:04:9A': 'Cisco',
    '00:04:9B': 'Cisco', '00:04:AC': 'IBM', '00:04:C0': 'Cisco',
    '00:04:C1': 'Cisco', '00:04:DD': 'Cisco', '00:04:DE': 'Cisco',
    '00:04:E2': 'Cisco Linksys', '00:04:EA': 'Hewlett-Packard', '00:05:00': 'Cisco',
    '00:05:01': 'Cisco', '00:05:31': 'Cisco', '00:05:32': 'Cisco',
    '00:05:5D': 'D-Link', '00:05:5E': 'Cisco', '00:05:5F': 'Cisco',
    '00:05:69': 'VMware', '00:05:73': 'Cisco', '00:05:74': 'Cisco',
    '00:05:85': 'Juniper Networks', '00:05:9A': 'Cisco', '00:05:9B': 'Cisco',
    '00:05:DC': 'Cisco', '00:05:DD': 'Cisco', '00:06:28': 'Cisco',
    '00:06:29': 'IBM', '00:06:2A': 'Cisco', '00:06:52': 'Cisco',
    '00:06:53': 'Cisco', '00:06:5B': 'Dell', '00:06:7C': 'Cisco',
    '00:06:C1': 'Cisco', '00:06:D6': 'Cisco', '00:06:D7': 'Cisco',
    '00:06:F6': 'Cisco', '00:07:0D': 'Cisco', '00:07:0E': 'Cisco',
    '00:07:4F': 'Cisco', '00:07:50': 'Cisco', '00:07:7D': 'Cisco',
    '00:07:85': 'Cisco', '00:07:AB': 'Samsung', '00:07:B3': 'Cisco',
    '00:07:B4': 'Cisco', '00:07:E9': 'Intel', '00:07:EB': 'Cisco',
    '00:07:EC': 'Cisco', '00:08:02': 'Hewlett-Packard', '00:08:20': 'Cisco',
    '00:08:21': 'Cisco', '00:08:2F': 'Cisco', '00:08:30': 'Cisco',
    '00:08:31': 'Cisco', '00:08:32': 'Cisco', '00:08:74': 'Dell',
    '00:08:7C': 'Cisco', '00:08:7D': 'Cisco', '00:08:83': 'Hewlett-Packard',
    '00:08:9B': 'QNAP', '00:08:A3': 'Cisco', '00:08:A4': 'Cisco',
    '00:08:C2': 'Cisco', '00:08:E1': 'STMicro', '00:08:E2': 'Cisco',
    '00:08:E3': 'Cisco', '00:09:0F': 'Fortinet', '00:09:11': 'Cisco',
    '00:09:12': 'Cisco', '00:09:43': 'Cisco', '00:09:44': 'Cisco',
    '00:09:5B': 'Netgear', '00:09:6B': 'IBM', '00:09:7B': 'Cisco',
    '00:09:7C': 'Cisco', '00:09:B6': 'Cisco', '00:09:B7': 'Cisco',
    '00:09:E8': 'Cisco', '00:09:E9': 'Cisco', '00:0A:41': 'Cisco',
    '00:0A:42': 'Cisco', '00:0A:57': 'Hewlett-Packard', '00:0A:8A': 'Cisco',
    '00:0A:8B': 'Cisco', '00:0A:95': 'Apple', '00:0A:B7': 'Cisco',
    '00:0A:B8': 'Cisco', '00:0A:E4': 'IBM', '00:0A:F3': 'Cisco',
    '00:0A:F4': 'Cisco', '00:0B:45': 'Cisco', '00:0B:46': 'Cisco',
    '00:0B:5F': 'Cisco', '00:0B:60': 'Cisco', '00:0B:85': 'Cisco',
    '00:0B:86': 'Aruba/HPE', '00:0B:BE': 'Cisco', '00:0B:BF': 'Cisco',
    '00:0B:CD': 'Hewlett-Packard', '00:0B:DB': 'Dell', '00:0B:FC': 'Cisco',
    '00:0B:FD': 'Cisco', '00:0C:29': 'VMware', '00:0C:30': 'Cisco',
    '00:0C:31': 'Cisco', '00:0C:41': 'Cisco-Linksys', '00:0C:42': 'MikroTik',
    '00:0C:6E': 'ASUSTek', '00:0C:85': 'Cisco', '00:0C:86': 'Cisco',
    '00:0C:CE': 'Cisco', '00:0C:CF': 'Cisco', '00:0C:E5': 'Hikvision',
    '00:0D:28': 'Cisco', '00:0D:29': 'Cisco', '00:0D:56': 'Dell',
    '00:0D:60': 'IBM', '00:0D:61': 'D-Link', '00:0D:65': 'Cisco',
    '00:0D:66': 'Cisco', '00:0D:88': 'D-Link', '00:0D:93': 'Apple',
    '00:0D:9D': 'Hewlett-Packard', '00:0D:BC': 'Cisco', '00:0D:BD': 'Cisco',
    '00:0D:EC': 'Cisco', '00:0D:ED': 'Cisco', '00:0E:08': 'Cisco',
    '00:0E:0C': 'Intel', '00:0E:35': 'Intel', '00:0E:38': 'Cisco',
    '00:0E:39': 'Cisco', '00:0E:7F': 'Hewlett-Packard', '00:0E:83': 'Cisco',
    '00:0E:84': 'Cisco', '00:0E:A6': 'ASUSTek', '00:0E:D6': 'Cisco',
    '00:0E:D7': 'Cisco', '00:0F:1F': 'Dell', '00:0F:20': 'Hewlett-Packard',
    '00:0F:23': 'Cisco', '00:0F:24': 'Cisco', '00:0F:34': 'Cisco',
    '00:0F:35': 'Cisco', '00:0F:3D': 'D-Link', '00:0F:4B': 'Oracle VirtualBox',
    '00:0F:61': 'Hewlett-Packard', '00:0F:8F': 'Cisco', '00:0F:90': 'Cisco',
    '00:0F:B5': 'Netgear', '00:10:07': 'Cisco', '00:10:0B': 'Cisco',
    '00:10:0D': 'Cisco', '00:10:11': 'Cisco', '00:10:14': 'Cisco',
    '00:10:1F': 'Cisco', '00:10:29': 'Cisco', '00:10:2F': 'Cisco',
    '00:10:54': 'Cisco', '00:10:79': 'Cisco', '00:10:7B': 'Cisco',
    '00:10:83': 'Hewlett-Packard', '00:10:A6': 'Cisco', '00:10:D9': 'IBM',
    '00:10:DB': 'Juniper Networks', '00:10:E0': 'Oracle/Sun', '00:10:E3': 'Hewlett-Packard',
    '00:10:F6': 'Cisco', '00:10:FF': 'Cisco', '00:11:0A': 'Hewlett-Packard',
    '00:11:11': 'Intel', '00:11:20': 'Cisco', '00:11:21': 'Cisco',
    '00:11:25': 'IBM', '00:11:2F': 'ASUSTek', '00:11:32': 'Synology',
    '00:11:43': 'Dell', '00:11:5C': 'Cisco', '00:11:5D': 'Cisco',
    '00:11:85': 'Hewlett-Packard', '00:11:92': 'Cisco', '00:11:93': 'Cisco',
    '00:11:95': 'D-Link', '00:11:BB': 'Cisco', '00:11:BC': 'Cisco',
    '00:12:00': 'Cisco', '00:12:01': 'Cisco', '00:12:17': 'Cisco',
    '00:12:1E': 'Juniper Networks', '00:12:3F': 'Dell', '00:12:43': 'Cisco',
    '00:12:44': 'Cisco', '00:12:47': 'Samsung', '00:12:79': 'Hewlett-Packard',
    '00:12:7F': 'Cisco', '00:12:80': 'Cisco', '00:12:D9': 'Cisco',
    '00:12:DA': 'Cisco', '00:12:F0': 'Intel', '00:12:FB': 'Samsung',
    '00:12:FE': 'Lenovo', '00:13:02': 'Intel', '00:13:10': 'Cisco',
    '00:13:19': 'Cisco', '00:13:1A': 'Cisco', '00:13:20': 'Intel',
    '00:13:21': 'Hewlett-Packard', '00:13:46': 'D-Link', '00:13:49': 'ZyXEL',
    '00:13:5F': 'Cisco', '00:13:60': 'Cisco', '00:13:72': 'Dell',
    '00:13:77': 'Samsung', '00:13:7F': 'Cisco', '00:13:80': 'Cisco',
    '00:13:A9': 'Sony', '00:13:C3': 'Cisco', '00:13:C4': 'Cisco',
    '00:13:CE': 'Intel', '00:13:D4': 'ASUSTek', '00:13:E8': 'Intel',
    '00:14:1B': 'Cisco', '00:14:1C': 'Cisco', '00:14:22': 'Dell',
    '00:14:38': 'Hewlett-Packard', '00:14:4F': 'Oracle/Sun', '00:14:51': 'Apple',
    '00:14:5E': 'IBM', '00:14:69': 'Cisco', '00:14:6A': 'Cisco',
    '00:14:6C': 'Netgear', '00:14:A8': 'Cisco', '00:14:A9': 'Cisco',
    '00:14:BF': 'Cisco-Linksys', '00:14:C2': 'Hewlett-Packard', '00:14:F1': 'Cisco',
    '00:14:F2': 'Cisco', '00:15:00': 'Intel', '00:15:17': 'Cisco',
    '00:15:2B': 'Cisco', '00:15:2C': 'Cisco', '00:15:5D': 'Microsoft Hyper-V',
    '00:15:60': 'Hewlett-Packard', '00:15:62': 'Cisco', '00:15:63': 'Cisco',
    '00:15:6D': 'Ubiquiti', '00:15:99': 'Samsung', '00:15:C5': 'Dell',
    '00:15:C6': 'Cisco', '00:15:C7': 'Cisco', '00:15:E9': 'D-Link',
    '00:15:F2': 'ASUSTek', '00:15:FA': 'Cisco', '00:15:FB': 'Cisco',
    '00:16:32': 'Samsung', '00:16:35': 'IBM', '00:16:3E': 'Xen',
    '00:16:46': 'Cisco', '00:16:47': 'Cisco', '00:16:6B': 'Samsung',
    '00:16:6C': 'Samsung', '00:16:6F': 'Intel', '00:16:76': 'Intel',
    '00:16:9C': 'Cisco', '00:16:9D': 'Cisco', '00:16:B6': 'Cisco',
    '00:16:C7': 'Cisco', '00:16:C8': 'Cisco', '00:16:DB': 'Samsung',
    '00:16:EA': 'Intel', '00:16:F0': 'Dell', '00:17:08': 'Hewlett-Packard',
    '00:17:0E': 'Cisco', '00:17:0F': 'Cisco', '00:17:31': 'ASUSTek',
    '00:17:3B': 'Cisco', '00:17:59': 'Cisco', '00:17:5A': 'Cisco',
    '00:17:94': 'Cisco', '00:17:95': 'Cisco', '00:17:9A': 'D-Link',
    '00:17:A4': 'Hewlett-Packard', '00:17:C9': 'Samsung', '00:17:D5': 'Samsung',
    '00:17:DF': 'Cisco', '00:17:E0': 'Cisco', '00:17:EF': 'IBM',
    '00:17:F2': 'Apple', '00:18:0A': 'Cisco Meraki', '00:18:18': 'Cisco',
    '00:18:19': 'Cisco', '00:18:39': 'Cisco-Linksys', '00:18:4D': 'Netgear',
    '00:18:68': 'Cisco', '00:18:73': 'Cisco', '00:18:74': 'Cisco',
    '00:18:82': 'Huawei', '00:18:8B': 'Dell', '00:18:AF': 'Samsung',
    '00:18:B1': 'IBM', '00:18:B9': 'Cisco', '00:18:BA': 'Cisco',
    '00:18:DE': 'Intel', '00:18:E7': 'MikroTik', '00:18:F3': 'ASUSTek',
    '00:18:F8': 'Cisco', '00:18:FE': 'Hewlett-Packard', '00:19:06': 'Cisco',
    '00:19:07': 'Cisco', '00:19:2F': 'Cisco', '00:19:30': 'Cisco',
    '00:19:47': 'Cisco', '00:19:55': 'Cisco', '00:19:56': 'Cisco',
    '00:19:5B': 'D-Link', '00:19:A9': 'Cisco', '00:19:AA': 'Cisco',
    '00:19:B9': 'Dell', '00:19:BB': 'Hewlett-Packard', '00:19:CB': 'ZyXEL',
    '00:19:D1': 'Intel', '00:19:D2': 'Intel', '00:19:E2': 'Juniper Networks',
    '00:19:E7': 'Cisco', '00:19:E8': 'Cisco', '00:1A:07': 'Axis Communications',
    '00:1A:1E': 'Aruba/HPE', '00:1A:2F': 'Cisco', '00:1A:30': 'Cisco',
    '00:1A:4A': 'Qumranet (KVM)', '00:1A:4B': 'Hewlett-Packard', '00:1A:64': 'IBM',
    '00:1A:6C': 'Cisco', '00:1A:6D': 'Cisco', '00:1A:80': 'Sony',
    '00:1A:8A': 'Samsung', '00:1A:8C': 'Sophos', '00:1A:92': 'ASUSTek',
    '00:1A:A0': 'Dell', '00:1A:A1': 'Cisco', '00:1A:A2': 'Cisco',
    '00:1A:E0': 'IBM', '00:1A:E2': 'Cisco', '00:1A:E3': 'Cisco',
    '00:1B:0C': 'Cisco', '00:1B:0D': 'Cisco', '00:1B:11': 'D-Link',
    '00:1B:17': 'Palo Alto Networks', '00:1B:21': 'Intel', '00:1B:24': 'Quanta (ODM)',
    '00:1B:2A': 'Cisco', '00:1B:2B': 'Cisco', '00:1B:2F': 'Netgear',
    '00:1B:53': 'Cisco', '00:1B:54': 'Cisco', '00:1B:63': 'Apple',
    '00:1B:67': 'Cisco', '00:1B:77': 'Intel', '00:1B:78': 'Hewlett-Packard',
    '00:1B:8F': 'Cisco', '00:1B:90': 'Cisco', '00:1B:98': 'Samsung',
    '00:1B:A9': 'Brother', '00:1B:D4': 'Cisco', '00:1B:D5': 'Cisco',
    '00:1B:D7': 'Cisco', '00:1B:FB': 'Sony', '00:1C:0E': 'Cisco',
    '00:1C:0F': 'Cisco', '00:1C:10': 'Cisco-Linksys', '00:1C:14': 'VMware',
    '00:1C:23': 'Dell', '00:1C:43': 'Samsung', '00:1C:57': 'Cisco',
    '00:1C:58': 'Cisco', '00:1C:B0': 'Cisco', '00:1C:B1': 'Cisco',
    '00:1C:BF': 'Intel', '00:1C:C0': 'ASUS', '00:1C:C4': 'Hewlett-Packard',
    '00:1C:DF': 'Belkin', '00:1C:F0': 'D-Link', '00:1C:F6': 'Cisco',
    '00:1C:F9': 'Cisco', '00:1D:09': 'Dell', '00:1D:25': 'Samsung',
    '00:1D:2E': 'Ruckus', '00:1D:45': 'Cisco', '00:1D:46': 'Cisco',
    '00:1D:4F': 'Canon', '00:1D:60': 'ASUSTek', '00:1D:70': 'Cisco',
    '00:1D:71': 'Cisco', '00:1D:A1': 'Cisco', '00:1D:A2': 'Cisco',
    '00:1D:BA': 'Sony', '00:1D:D8': 'Microsoft', '00:1D:E0': 'Intel',
    '00:1D:E5': 'Cisco', '00:1D:E6': 'Cisco', '00:1D:F6': 'Samsung',
    '00:1E:0B': 'Hewlett-Packard', '00:1E:10': 'Huawei', '00:1E:13': 'Cisco',
    '00:1E:14': 'Cisco', '00:1E:2A': 'Netgear', '00:1E:49': 'Cisco',
    '00:1E:4A': 'Cisco', '00:1E:4F': 'Dell', '00:1E:58': 'D-Link',
    '00:1E:64': 'Intel', '00:1E:65': 'Intel', '00:1E:67': 'Intel',
    '00:1E:79': 'Cisco', '00:1E:7A': 'Cisco', '00:1E:8F': 'Canon',
    '00:1E:A4': 'Sony', '00:1E:BD': 'Cisco', '00:1E:BE': 'Cisco',
    '00:1E:C2': 'Apple', '00:1E:C9': 'Dell', '00:1E:E1': 'Samsung',
    '00:1E:E2': 'Samsung', '00:1E:E5': 'Cisco-Linksys', '00:1E:F6': 'Cisco',
    '00:1E:F7': 'Cisco', '00:1F:26': 'Cisco', '00:1F:27': 'Cisco',
    '00:1F:29': 'Hewlett-Packard', '00:1F:33': 'Netgear', '00:1F:3B': 'Intel',
    '00:1F:3C': 'Intel', '00:1F:6C': 'Cisco', '00:1F:6D': 'Cisco',
    '00:1F:9D': 'Cisco', '00:1F:9E': 'Cisco', '00:1F:A7': 'Sony',
    '00:1F:C6': 'ASUSTek', '00:1F:C9': 'Cisco', '00:1F:CA': 'Cisco',
    '00:1F:CC': 'Samsung', '00:1F:CD': 'Samsung', '00:1F:F3': 'Apple',
    '00:20:35': 'IBM', '00:20:99': 'IBM', '00:21:19': 'Samsung',
    '00:21:1B': 'Cisco', '00:21:1C': 'Cisco', '00:21:29': 'Cisco-Linksys',
    '00:21:55': 'Cisco', '00:21:56': 'Cisco', '00:21:59': 'Juniper Networks',
    '00:21:5A': 'Hewlett-Packard', '00:21:5C': 'Intel', '00:21:6A': 'Intel',
    '00:21:70': 'Dell', '00:21:91': 'D-Link', '00:21:9B': 'Dell',
    '00:21:A0': 'Cisco', '00:21:A1': 'Cisco', '00:21:BE': 'Cisco',
    '00:21:D1': 'Samsung', '00:21:D2': 'Samsung', '00:21:D7': 'Cisco',
    '00:21:D8': 'Cisco', '00:21:F6': 'Oracle/Sun', '00:22:0C': 'Cisco',
    '00:22:0D': 'Cisco', '00:22:15': 'ASUSTek', '00:22:19': 'Dell',
    '00:22:3A': 'Cisco', '00:22:3F': 'Netgear', '00:22:55': 'Cisco',
    '00:22:56': 'Cisco', '00:22:64': 'Hewlett-Packard', '00:22:6B': 'Cisco-Linksys',
    '00:22:75': 'Belkin', '00:22:83': 'Juniper Networks', '00:22:90': 'Cisco',
    '00:22:91': 'Cisco', '00:22:A1': 'Huawei', '00:22:B0': 'D-Link',
    '00:22:BD': 'Cisco', '00:22:BE': 'Cisco', '00:22:CE': 'Cisco',
    '00:22:FA': 'Intel', '00:22:FB': 'Intel', '00:23:04': 'Cisco',
    '00:23:05': 'Cisco', '00:23:12': 'Apple', '00:23:14': 'Intel',
    '00:23:33': 'Cisco', '00:23:34': 'Cisco', '00:23:39': 'Samsung',
    '00:23:3A': 'Samsung', '00:23:54': 'ASUSTek', '00:23:5D': 'Cisco',
    '00:23:5E': 'Cisco', '00:23:69': 'Cisco-Linksys', '00:23:7D': 'IBM',
    '00:23:99': 'Samsung', '00:23:AB': 'Cisco', '00:23:AC': 'Cisco',
    '00:23:AE': 'Dell', '00:23:BE': 'Cisco', '00:23:D6': 'Samsung',
    '00:23:D7': 'Samsung', '00:23:EA': 'Cisco', '00:23:EB': 'Cisco',
    '00:23:F8': 'ZyXEL', '00:24:01': 'D-Link', '00:24:13': 'Cisco',
    '00:24:14': 'Cisco', '00:24:36': 'Apple', '00:24:50': 'Cisco',
    '00:24:51': 'Cisco', '00:24:54': 'Samsung', '00:24:6C': 'Aruba/HPE',
    '00:24:7F': 'IBM', '00:24:81': 'Hewlett-Packard', '00:24:8C': 'ASUSTek',
    '00:24:90': 'Samsung', '00:24:91': 'Samsung', '00:24:97': 'Cisco',
    '00:24:98': 'Cisco', '00:24:B2': 'Netgear', '00:24:BE': 'Sony',
    '00:24:C3': 'Cisco', '00:24:C4': 'Cisco', '00:24:D6': 'Intel',
    '00:24:D7': 'Intel', '00:24:E8': 'Dell', '00:24:E9': 'Samsung',
    '00:24:F7': 'Cisco', '00:24:F9': 'Cisco', '00:25:00': 'Apple',
    '00:25:2E': 'Cisco', '00:25:45': 'Cisco', '00:25:46': 'Cisco',
    '00:25:64': 'Dell', '00:25:66': 'Samsung', '00:25:67': 'Samsung',
    '00:25:68': 'Huawei', '00:25:83': 'Cisco', '00:25:84': 'Cisco',
    '00:25:90': 'Supermicro', '00:25:9C': 'Cisco/Linksys', '00:25:9E': 'Huawei',
    '00:25:B3': 'Hewlett-Packard', '00:25:B4': 'Cisco', '00:25:B5': 'Cisco',
    '00:25:BC': 'Apple', '00:26:08': 'Apple', '00:26:0A': 'Cisco',
    '00:26:0B': 'Cisco', '00:26:12': 'SpaceX/Starlink', '00:26:18': 'ASUSTek',
    '00:26:37': 'Samsung', '00:26:51': 'Cisco', '00:26:52': 'Cisco',
    '00:26:55': 'Hewlett-Packard', '00:26:5A': 'D-Link', '00:26:5D': 'Samsung',
    '00:26:5F': 'Samsung', '00:26:98': 'Cisco', '00:26:99': 'Cisco',
    '00:26:AB': 'Epson', '00:26:B9': 'Dell', '00:26:BB': 'Apple',
    '00:26:C6': 'Intel', '00:26:C7': 'Intel', '00:26:CB': 'Cisco',
    '00:26:CC': 'Cisco', '00:26:F2': 'Netgear', '00:27:0C': 'Cisco',
    '00:27:0D': 'Cisco', '00:27:10': 'Intel', '00:27:1A': 'Hewlett-Packard',
    '00:27:22': 'Ubiquiti', '00:30:19': 'Cisco', '00:30:24': 'Cisco',
    '00:30:40': 'Cisco', '00:30:48': 'Supermicro', '00:30:6E': 'Hewlett-Packard',
    '00:30:71': 'Cisco', '00:30:78': 'Cisco', '00:30:7B': 'Cisco',
    '00:30:80': 'Cisco', '00:30:94': 'Cisco', '00:30:96': 'Cisco',
    '00:30:A3': 'Cisco', '00:30:B6': 'Cisco', '00:30:C1': 'Hewlett-Packard',
    '00:30:F2': 'Cisco', '00:30:FA': 'Cisco', '00:33:7A': 'Tuya',
    '00:40:8C': 'Axis Communications', '00:40:96': 'Cisco', '00:40:F4': 'Cameo (D-Link)',
    '00:46:4B': 'Huawei', '00:4B:12': 'Espressif', '00:50:0B': 'Cisco',
    '00:50:0F': 'Cisco', '00:50:14': 'Cisco', '00:50:2A': 'Cisco',
    '00:50:3E': 'Cisco', '00:50:50': 'Cisco', '00:50:53': 'Cisco',
    '00:50:54': 'Cisco', '00:50:56': 'VMware', '00:50:73': 'Cisco',
    '00:50:80': 'Cisco', '00:50:8B': 'Hewlett-Packard', '00:50:A2': 'Cisco',
    '00:50:A7': 'Cisco', '00:50:BA': 'D-Link', '00:50:BD': 'Cisco',
    '00:50:D1': 'Cisco', '00:50:E2': 'Cisco', '00:50:F0': 'Cisco',
    '00:60:09': 'Cisco', '00:60:2F': 'Cisco', '00:60:3E': 'Cisco',
    '00:60:47': 'Cisco', '00:60:5C': 'Cisco', '00:60:70': 'Cisco',
    '00:60:83': 'Cisco', '00:60:B0': 'Hewlett-Packard', '00:66:4B': 'Huawei',
    '00:70:07': 'Espressif', '00:74:9C': 'Ruijie Networks', '00:80:77': 'Brother',
    '00:80:A0': 'Hewlett-Packard', '00:80:E1': 'STMicro', '00:86:9C': 'Palo Alto Networks',
    '00:90:0C': 'Cisco', '00:90:21': 'Cisco', '00:90:2B': 'Cisco',
    '00:90:6D': 'Cisco', '00:90:6F': 'Cisco', '00:90:86': 'Cisco',
    '00:90:92': 'Cisco', '00:90:A6': 'Cisco', '00:90:AB': 'Cisco',
    '00:90:B1': 'Cisco', '00:90:BF': 'Cisco', '00:90:D9': 'Cisco',
    '00:90:F2': 'Cisco', '00:A0:C5': 'Cisco', '00:A0:C9': 'Cisco',
    '00:A0:CC': 'Cisco', '00:A2:89': 'Cisco', '00:A2:EE': 'Cisco',
    '00:A7:42': 'Cisco', '00:AA:00': 'Intel', '00:AF:1F': 'Cisco',
    '00:B0:4A': 'Cisco', '00:B0:64': 'Cisco', '00:B0:8E': 'Cisco',
    '00:B0:C2': 'Cisco', '00:B0:E1': 'Cisco', '00:BB:C1': 'Canon',
    '00:BC:99': 'Hikvision', '00:C0:1D': 'Cisco', '00:CB:00': 'Cisco',
    '00:CC:FC': 'Cisco', '00:D0:06': 'Cisco', '00:D0:58': 'Cisco',
    '00:D0:63': 'Cisco', '00:D0:79': 'Cisco', '00:D0:97': 'Cisco',
    '00:D0:BA': 'Cisco', '00:D0:BB': 'Cisco', '00:D0:BC': 'Cisco',
    '00:D0:C0': 'Cisco', '00:D0:D3': 'Cisco', '00:D0:E4': 'Cisco',
    '00:D0:FF': 'Cisco', '00:DA:27': 'Palo Alto Networks', '00:E0:14': 'Cisco',
    '00:E0:18': 'ASUSTek', '00:E0:1E': 'Cisco', '00:E0:34': 'Cisco',
    '00:E0:4C': 'Realtek', '00:E0:4F': 'Cisco', '00:E0:8F': 'Cisco',
    '00:E0:A3': 'Cisco', '00:E0:B0': 'Cisco', '00:E0:F7': 'Cisco',
    '00:E0:F9': 'Cisco', '00:E0:FC': 'Huawei', '00:E0:FE': 'Cisco',
    '00:E1:6D': 'Cisco', '00:EB:D5': 'Cisco', '00:F2:8B': 'Cisco',
    '00:F6:63': 'Cisco', '00:FE:C8': 'Cisco', '02:42': 'Docker Container',
    '04:01:A1': 'Fortinet', '04:02:1F': 'Huawei', '04:03:12': 'Hikvision',
    '04:18:D6': 'Ubiquiti', '04:25:C5': 'Huawei', '04:27:58': 'Huawei',
    '04:2A:E2': 'Cisco', '04:33:89': 'Huawei', '04:47:2A': 'Palo Alto Networks',
    '04:4F:4C': 'Huawei', '04:5D:4B': 'Sony', '04:62:73': 'Cisco',
    '04:83:08': 'Espressif', '04:92:26': 'ASUSTek', '04:B0:E7': 'Huawei',
    '04:BD:70': 'Huawei', '04:C0:6F': 'Huawei', '04:C5:A4': 'Cisco',
    '04:D4:C4': 'ASUSTek', '04:DA:D2': 'Cisco', '04:EE:CD': 'Hikvision',
    '04:F9:38': 'Huawei', '04:FE:7F': 'Cisco', '04:FE:8D': 'Huawei',
    '08:00:09': 'Hewlett-Packard', '08:00:20': 'Sun Microsystems', '08:00:27': 'Oracle VirtualBox',
    '08:00:46': 'Canon', '08:02:8E': 'Netgear', '08:08:C2': 'Samsung',
    '08:17:35': 'Cisco', '08:17:F4': 'IBM', '08:19:A6': 'Huawei',
    '08:1F:F3': 'Cisco', '08:34:DC': 'Huawei', '08:3B:C1': 'Hikvision',
    '08:4F:0A': 'Huawei', '08:54:11': 'Hikvision', '08:55:31': 'MikroTik',
    '08:5B:0E': 'Fortinet', '08:60:6E': 'ASUSTek', '08:62:66': 'ASUSTek',
    '08:63:61': 'Huawei', '08:66:98': 'Apple', '08:7A:4C': 'Huawei',
    '08:80:39': 'Cisco', '08:86:3B': 'Belkin', '08:A1:89': 'Hikvision',
    '08:CC:68': 'Cisco', '08:CC:81': 'Hikvision', '08:CC:A7': 'Cisco',
    '08:D4:2B': 'Samsung', '08:E8:4F': 'Huawei', '08:EC:A9': 'Samsung',
    '08:FC:88': 'Samsung', '0C:11:67': 'Cisco', '0C:14:20': 'Samsung',
    '0C:1D:AF': 'Xiaomi', '0C:27:24': 'Cisco', '0C:37:DC': 'Huawei',
    '0C:45:BA': 'Huawei', '0C:68:03': 'Cisco', '0C:71:5D': 'Samsung',
    '0C:75:BD': 'Cisco', '0C:75:D2': 'Hikvision', '0C:85:25': 'Cisco',
    '0C:89:10': 'Samsung', '0C:8D:DB': 'Cisco', '0C:96:BF': 'Huawei',
    '0C:A6:4C': 'Hikvision', '0C:C4:7A': 'Supermicro', '0C:D6:BD': 'Huawei',
    '0C:D9:96': 'Cisco', '0C:F5:A4': 'Cisco', '10:00:3B': 'Espressif',
    '10:05:CA': 'Cisco',
    '10:0C:6B': 'Netgear', '10:0D:7F': 'Netgear', '10:12:FB': 'Hikvision',
    '10:1B:54': 'Huawei', '10:1D:C0': 'Samsung', '10:1F:74': 'Hewlett-Packard',
    '10:2A:B3': 'Xiaomi', '10:30:47': 'Samsung', '10:40:F3': 'Apple',
    '10:44:00': 'Huawei', '10:47:80': 'Huawei', '10:51:72': 'Huawei',
    '10:5A:17': 'Tuya', '10:5F:49': 'Cisco', '10:60:4B': 'Hewlett-Packard',
    '10:62:EB': 'D-Link', '10:8C:CF': 'Cisco', '10:98:36': 'Dell',
    '10:BD:18': 'Cisco', '10:BF:48': 'TP-Link', '10:C3:7B': 'ASUSTek',
    '10:C5:95': 'Lenovo', '10:C6:1F': 'Huawei', '10:D5:61': 'Tuya',
    '10:DD:B1': 'Apple', '10:EA:59': 'Cisco', '14:02:EC': 'Hewlett-Packard',
    '14:10:9F': 'Apple', '14:18:77': 'Dell', '14:1F:BA': 'Cisco',
    '14:30:04': 'Huawei', '14:32:D1': 'Samsung', '14:36:C6': 'Lenovo',
    '14:49:E0': 'Samsung', '14:57:9F': 'Huawei', '14:58:D0': 'Hewlett-Packard',
    '14:5F:94': 'Huawei', '14:7D:DA': 'Apple', '14:89:FD': 'Samsung',
    '14:91:82': 'Xiaomi', '14:9E:CF': 'Dell', '14:A2:A0': 'Cisco',
    '14:A3:64': 'Samsung', '14:A7:8B': 'Dahua', '14:B3:1F': 'Dell',
    '14:B4:84': 'Samsung', '14:B9:68': 'Huawei', '14:CC:20': 'TP-Link',
    '14:D6:4D': 'D-Link', '14:DA:E9': 'ASUSTek', '14:DD:A9': 'Netgear',
    '14:EB:B6': 'TP-Link', '14:F6:5A': 'Xiaomi', '14:FE:B5': 'Dell',
    '18:03:73': 'Dell', '18:0C:AC': 'Canon', '18:22:7E': 'Samsung',
    '18:33:9D': 'Cisco', '18:3A:2D': 'Samsung', '18:3D:A2': 'Huawei',
    '18:3E:EF': 'Apple', '18:55:0F': 'Cisco', '18:59:33': 'Cisco', '18:59:36': 'Xiaomi',
    '18:64:72': 'Aruba/HPE', '18:66:DA': 'Dell', '18:67:B0': 'Samsung',
    '18:68:CB': 'Hikvision', '18:69:D8': 'Tuya', '18:80:25': 'Hikvision',
    '18:8B:45': 'Cisco', '18:8B:9D': 'Cisco', '18:9C:5D': 'Cisco',
    '18:9E:FC': 'Apple', '18:A6:F7': 'TP-Link', '18:A9:05': 'Hewlett-Packard',
    '18:A9:9B': 'Dell', '18:C5:8A': 'Huawei', '18:D2:76': 'Huawei',
    '18:D6:C7': 'TP-Link', '18:DB:F2': 'Dell', '18:DE:50': 'Tuya',
    '18:E7:28': 'Cisco', '18:E8:29': 'Ubiquiti', '18:EF:63': 'Cisco',
    '18:FB:7B': 'Dell', '18:FD:74': 'MikroTik', '1C:15:1F': 'Huawei',
    '1C:17:D3': 'Cisco', '1C:1D:67': 'Huawei', '1C:1D:86': 'Cisco',
    '1C:3B:F3': 'TP-Link', '1C:40:24': 'Dell', '1C:5A:3E': 'Xiaomi',
    '1C:5F:2B': 'D-Link', '1C:62:B8': 'Samsung', '1C:66:AA': 'Samsung',
    '1C:6A:1B': 'Ubiquiti', '1C:6A:7A': 'Cisco', '1C:7E:E5': 'D-Link', '1C:87:2C': 'ASUSTek',
    '1C:8E:5C': 'Huawei', '1C:AA:07': 'Cisco', '1C:AB:A7': 'Apple',
    '1C:AF:05': 'Samsung', '1C:B7:2C': 'ASUSTek', '1C:C1:DE': 'Hewlett-Packard',
    '1C:DE:A7': 'Cisco', '1C:E6:C7': 'Cisco', '1C:E8:5D': 'Cisco',
    '20:08:ED': 'Huawei', '20:0B:C7': 'Huawei', '20:0C:C8': 'Netgear',
    '20:13:E0': 'Samsung', '20:17:11': 'Dahua', '20:2B:C1': 'Huawei',
    '20:37:06': 'Cisco', '20:3A:07': 'Cisco', '20:47:47': 'Dell',
    '20:4C:9E': 'Cisco', '20:4E:7F': 'Netgear', '20:55:31': 'Samsung',
    '20:6E:9C': 'Samsung', '20:82:C0': 'Xiaomi', '20:88:10': 'Dell',
    '20:9C:B4': 'Aruba/HPE', '20:A2:E4': 'Apple', '20:A6:80': 'Huawei',
    '20:AA:4B': 'Cisco-Linksys', '20:BB:BC': 'Hikvision', '20:BB:C0': 'Cisco',
    '20:C9:D0': 'Apple', '20:CF:30': 'ASUSTek', '20:E5:2A': 'Netgear',
    '20:F3:A3': 'Huawei', '24:01:C7': 'Cisco', '24:09:95': 'Huawei',
    '24:0A:C4': 'Espressif', '24:0F:9B': 'Hikvision', '24:1F:A0': 'Huawei',
    '24:24:05': 'Uniview', '24:28:FD': 'Hikvision', '24:2C:E4': 'Dahua',
    '24:32:AE': 'Hikvision', '24:37:4C': 'Cisco', '24:44:27': 'Huawei',
    '24:48:45': 'Hikvision', '24:4B:03': 'Samsung', '24:5A:4C': 'Ubiquiti',
    '24:5E:BE': 'QNAP', '24:62:AB': 'Espressif', '24:69:68': 'TP-Link',
    '24:69:A5': 'Huawei', '24:6E:96': 'Dell', '24:76:7D': 'Cisco',
    '24:7F:3C': 'Huawei', '24:A1:60': 'Espressif', '24:A4:3C': 'Ubiquiti',
    '24:AB:81': 'Apple', '24:B1:05': 'Hikvision', '24:B6:57': 'Cisco',
    '24:B6:FD': 'Dell', '24:BE:05': 'Hewlett-Packard', '24:C6:96': 'Samsung',
    '24:DB:AC': 'Huawei', '24:DB:ED': 'Samsung', '24:DE:C6': 'Aruba/HPE',
    '24:E9:B3': 'Cisco', '24:F6:77': 'Apple', '28:0D:FC': 'Sony', '28:10:7B': 'D-Link',
    '28:27:BF': 'Samsung', '28:34:A2': 'Cisco', '28:37:37': 'Apple',
    '28:3C:E4': 'Huawei', '28:52:61': 'Cisco', '28:57:BE': 'Hikvision',
    '28:5F:DB': 'Huawei', '28:6A:BA': 'Apple', '28:6C:07': 'Xiaomi',
    '28:6E:D4': 'Huawei', '28:6F:7F': 'Cisco', '28:80:23': 'Hewlett-Packard',
    '28:92:4A': 'Hewlett-Packard', '28:93:FE': 'Cisco', '28:94:0F': 'Cisco',
    '28:98:7B': 'Samsung', '28:A6:DB': 'Huawei', '28:B4:48': 'Huawei',
    '28:BA:B5': 'Samsung', '28:C6:8E': 'Netgear', '28:C8:25': 'Dell',
    '28:CC:01': 'Samsung', '28:CD:C1': 'Raspberry Pi', '28:D0:F5': 'Ruijie Networks',
    '28:E3:1F': 'Xiaomi', '28:F1:0E': 'Dell', '2C:27:D7': 'Hewlett-Packard',
    '2C:31:24': 'Cisco', '2C:33:11': 'Cisco', '2C:36:F8': 'Cisco',
    '2C:3E:CF': 'Cisco', '2C:3F:38': 'Cisco', '2C:41:38': 'Hewlett-Packard',
    '2C:44:01': 'Samsung', '2C:44:FD': 'Hewlett-Packard', '2C:54:2D': 'Cisco',
    '2C:56:DC': 'ASUSTek', '2C:59:E5': 'Hewlett-Packard', '2C:5A:0F': 'Cisco',
    '2C:6B:F5': 'Juniper Networks', '2C:76:8A': 'Hewlett-Packard', '2C:9E:FC': 'Canon',
    '2C:A5:9C': 'Hikvision', '2C:AB:00': 'Huawei', '2C:AB:A4': 'Cisco',
    '2C:AE:2B': 'Samsung', '2C:B0:5D': 'Cisco', '2C:C8:1B': 'MikroTik',
    '2C:CF:58': 'Huawei', '2C:CF:67': 'Raspberry Pi', '2C:D0:2D': 'Cisco',
    '2C:F0:EE': 'Apple', '2C:F2:15': 'Huawei', '30:05:5C': 'Brother',
    '30:17:C8': 'Sony', '30:19:66': 'Samsung', '30:23:03': 'Belkin',
    '30:37:A6': 'Cisco', '30:46:9A': 'Netgear', '30:48:7D': 'Tuya',
    '30:5A:3A': 'ASUSTek', '30:8D:99': 'Hewlett-Packard', '30:96:FB': 'Samsung',
    '30:AE:A4': 'Espressif', '30:B4:9E': 'TP-Link', '30:B5:C2': 'TP-Link',
    '30:C7:AE': 'Samsung', '30:CD:A7': 'Samsung', '30:D1:7E': 'Huawei',
    '30:D6:C9': 'Samsung', '30:E1:71': 'Hewlett-Packard', '30:E4:DB': 'Cisco',
    '30:E9:8E': 'Huawei', '30:F3:35': 'Huawei', '30:F7:0D': 'Cisco',
    '34:00:A3': 'Huawei', '34:08:04': 'D-Link', '34:09:62': 'Hikvision',
    '34:12:98': 'Huawei', '34:14:5F': 'Samsung', '34:15:9E': 'Apple',
    '34:17:EB': 'Dell', '34:23:BA': 'Samsung', '34:36:3B': 'Apple',
    '34:40:B5': 'IBM', '34:56:FE': 'Cisco Meraki', '34:62:88': 'Cisco', '34:64:A9': 'Hewlett-Packard',
    '34:6A:C2': 'Huawei', '34:6F:90': 'Cisco', '34:7C:25': 'Apple', '34:80:B3': 'Xiaomi',
    '34:A8:4E': 'Cisco', '34:BD:C8': 'Cisco', '34:C3:AC': 'Samsung',
    '34:C6:DD': 'Hikvision', '34:CD:BE': 'Huawei', '34:CE:00': 'Xiaomi',
    '34:DB:FD': 'Cisco', '34:E5:EC': 'Palo Alto Networks', '34:E6:D7': 'Dell',
    '34:E8:94': 'TP-Link', '34:FC:B9': 'Hewlett-Packard', '38:01:97': 'Samsung',
    '38:0A:94': 'Samsung', '38:16:D1': 'Samsung', '38:1A:52': 'Epson',
    '38:1C:1A': 'Cisco', '38:20:56': 'Cisco', '38:37:8B': 'Huawei',
    '38:4C:4F': 'Huawei', '38:63:BB': 'Hewlett-Packard', '38:94:96': 'Netgear',
    '38:9D:92': 'Epson', '38:A4:ED': 'Xiaomi', '38:AA:3C': 'Samsung',
    '38:B5:4D': 'Apple', '38:BC:01': 'Huawei', '38:C0:EA': 'Fortinet',
    '38:C8:5C': 'Cisco', '38:D5:47': 'ASUSTek', '38:EA:A7': 'Hewlett-Packard',
    '38:EC:E4': 'Samsung', '38:ED:18': 'Cisco', '3C:06:30': 'Apple',
    '3C:08:F6': 'Cisco', '3C:0E:23': 'Cisco', '3C:1B:F8': 'Hikvision',
    '3C:22:FB': 'Apple', '3C:2A:F4': 'Brother', '3C:47:11': 'Huawei',
    '3C:4A:92': 'Hewlett-Packard', '3C:52:82': 'Hewlett-Packard', '3C:52:A1': 'TP-Link',
    '3C:5A:37': 'Samsung',
    '3C:5E:C3': 'Cisco', '3C:62:00': 'Samsung', '3C:67:8C': 'Huawei',
    '3C:7A:8A': 'Huawei', '3C:84:27': 'Espressif', '3C:8B:FE': 'Samsung', '3C:97:0E': 'Intel',
    '3C:A8:2A': 'Dell', '3C:BD:3E': 'Xiaomi', '3C:CD:5D': 'Xiaomi',
    '3C:CE:73': 'Cisco', '3C:D9:2B': 'Hewlett-Packard', '3C:DA:2A': 'Dahua',
    '3C:DF:1E': 'Cisco', '3C:EC:EF': 'Supermicro', '3C:EF:8C': 'Dahua',
    '3C:F8:08': 'Huawei', '3C:FA:30': 'Palo Alto Networks', '40:0E:85': 'Samsung',
    '40:1C:83': 'Epson', '40:31:3C': 'Xiaomi', '40:34:8E': 'Dahua',
    '40:4D:8E': 'Huawei', '40:55:39': 'Cisco', '40:6C:8F': 'Apple',
    '40:A6:D9': 'Apple', '40:A6:E8': 'Cisco', '40:A8:F0': 'Hewlett-Packard',
    '40:AC:BF': 'Hikvision', '40:B0:34': 'ASUSTek', '40:B0:76': 'ASUSTek/ASUS Router',
    '40:B4:F0': 'Juniper Networks', '40:B5:70': 'Hikvision', '40:B8:37': 'Sony',
    '40:B9:3C': 'Hewlett-Packard', '40:CB:A8': 'Huawei', '40:ED:00': 'TP-Link',
    '40:F2:E9': 'IBM', '40:F4:EC': 'Cisco', '44:03:A7': 'Cisco',
    '44:15:2B': 'Uniview', '44:19:B6': 'Hikvision', '44:1E:A1': 'Hewlett-Packard',
    '44:2B:03': 'Cisco', '44:31:92': 'Hewlett-Packard', '44:47:CC': 'Hikvision',
    '44:48:C1': 'Hewlett-Packard', '44:4E:1A': 'Samsung', '44:55:B1': 'Huawei',
    '44:58:29': 'Cisco', '44:6A:2E': 'Huawei', '44:6D:6C': 'Samsung',
    '44:78:3E': 'Samsung', '44:7B:30': 'Espressif', '44:94:FC': 'Netgear',
    '44:A1:91': 'Huawei', '44:A6:42': 'Hikvision', '44:A8:42': 'Dell',
    '44:AD:D9': 'Cisco', '44:C3:46': 'Huawei', '44:D2:44': 'Epson',
    '44:D3:CA': 'Cisco', '44:D8:84': 'Apple', '44:D9:E7': 'Ubiquiti',
    '44:F4:59': 'Samsung', '48:00:31': 'Huawei', '48:0F:CF': 'Hewlett-Packard',
    '48:1D:70': 'Cisco', '48:21:0B': 'Intel', '48:22:54': 'TP-Link',
    '48:31:B7': 'Espressif', '48:43:7C': 'Apple', '48:44:87': 'Cisco',
    '48:44:F7': 'Samsung', '48:46:FB': 'Huawei', '48:4D:7E': 'Dell',
    '48:5A:3F': 'Samsung', '48:5B:39': 'ASUSTek', '48:62:76': 'Huawei',
    '48:78:5B': 'Hikvision', '48:81:D4': 'Ruijie Networks', '48:8F:5A': 'MikroTik',
    '48:A9:8A': 'MikroTik', '48:AD:08': 'Huawei', '48:B4:C3': 'Aruba/HPE',
    '48:D5:39': 'Huawei', '48:DF:37': 'Hewlett-Packard', '48:E8:DB': 'Dahua',
    '48:FD:8E': 'Huawei', '4C:11:BF': 'Dahua', '4C:1F:86': 'Hikvision',
    '4C:1F:CC': 'Huawei', '4C:32:75': 'Apple', '4C:39:09': 'Hewlett-Packard',
    '4C:3C:16': 'Samsung', '4C:54:99': 'Huawei', '4C:5E:0C': 'MikroTik',
    '4C:60:DE': 'Netgear', '4C:62:DF': 'Hikvision', '4C:76:25': 'Dell',
    '4C:8B:EF': 'Huawei', '4C:B1:6C': 'Huawei', '4C:BC:A5': 'Samsung',
    '4C:BD:8F': 'Hikvision', '4C:D5:87': 'Aruba/HPE', '4C:ED:FB': 'ASUSTek',
    '4C:F5:DC': 'Hikvision', '50:01:6B': 'Huawei', '50:01:BB': 'Samsung',
    '50:1D:93': 'Huawei', '50:32:75': 'Samsung', '50:46:5D': 'ASUSTek',
    '50:57:9C': 'Epson', '50:64:2B': 'Xiaomi', '50:65:F3': 'Hewlett-Packard',
    '50:67:F0': 'ZyXEL', '50:68:0A': 'IBM', '50:85:69': 'Samsung',
    '50:8A:06': 'Tuya', '50:9A:4C': 'Dell', '50:A4:C8': 'Samsung',
    '50:A7:2B': 'Huawei', '50:C7:BF': 'TP-Link', '50:CC:F8': 'Samsung',
    '50:D4:F7': 'TP-Link', '50:E5:38': 'Hikvision', '50:EA:D6': 'Apple',
    '50:F0:D3': 'Samsung', '50:F5:20': 'Samsung', '52:54:00': 'QEMU/KVM',
    '54:04:A6': 'ASUSTek', '54:23:E3': 'Ruijie Networks', '54:25:EA': 'Huawei',
    '54:39:DF': 'Huawei', '54:40:AD': 'Samsung', '54:42:49': 'Sony',
    '54:83:3A': 'Dahua', '54:89:98': 'Huawei', '54:8C:81': 'Hikvision',
    '54:92:BE': 'Samsung', '54:9B:12': 'Samsung', '54:9F:35': 'Dell',
    '54:A5:1B': 'Huawei', '54:C4:15': 'Hikvision', '54:C8:0F': 'TP-Link',
    '54:D6:0D': 'Hikvision', '54:E1:AD': 'Lenovo', '54:E4:3A': 'Apple',
    '54:F0:06': 'Uniview', '58:03:FB': 'Hikvision', '58:10:8C': 'Dahua',
    '58:1F:28': 'Huawei', '58:20:B1': 'Hewlett-Packard', '58:2A:F7': 'Huawei',
    '58:44:98': 'Xiaomi', '58:48:22': 'Sony', '58:50:ED': 'Hikvision',
    '58:55:CA': 'Apple', '58:60:5F': 'Huawei', '58:6D:8F': 'Cisco-Linksys',
    '58:7F:66': 'Huawei', '58:8F:CF': 'Hikvision', '58:93:96': 'Ruckus',
    '58:B0:35': 'Apple', '58:C3:8B': 'Samsung', '5C:0A:5B': 'Samsung',
    '5C:26:0A': 'Dell', '5C:2E:59': 'Samsung', '5C:34:5B': 'Hikvision',
    '5C:3C:27': 'Samsung', '5C:4C:A9': 'Huawei', '5C:5E:AB': 'Juniper Networks',
    '5C:7D:5E': 'Huawei', '5C:96:9D': 'Apple', '5C:A3:9D': 'Samsung',
    '5C:B3:95': 'Huawei', '5C:B4:3E': 'Huawei', '5C:B9:01': 'Hewlett-Packard',
    '5C:B9:02': 'Hewlett-Packard', '5C:DD:70': 'Hikvision', '5C:E9:31': 'TP-Link',
    '5C:F3:FC': 'IBM', '5C:F9:38': 'Apple', '5C:F9:DD': 'Dell',
    '60:08:10': 'Huawei', '60:08:91': 'Hikvision', '60:12:8B': 'Canon',
    '60:1E:02': 'Samsung', '60:22:32': 'Ubiquiti', '60:45:BD': 'Hewlett-Packard', '60:45:CB': 'ASUSTek',
    '60:6B:BD': 'Samsung', '60:8F:5C': 'Samsung', '60:A1:0A': 'Samsung',
    '60:AF:6D': 'Samsung', '60:D0:A9': 'Samsung', '60:DE:44': 'Huawei',
    '60:E3:27': 'TP-Link', '60:E7:01': 'Huawei', '60:F4:45': 'Apple',
    '60:FA:CD': 'Apple', '64:00:6A': 'Dell', '64:09:80': 'Xiaomi',
    '64:16:F0': 'Huawei', '64:24:4D': 'Hikvision', '64:31:50': 'Hewlett-Packard',
    '64:3E:8C': 'Huawei', '64:51:06': 'Hewlett-Packard', '64:70:02': 'TP-Link',
    '64:77:91': 'Samsung', '64:7C:E8': 'Palo Alto Networks', '64:7E:B0': 'Hikvision',
    '64:B3:10': 'Samsung', '64:B4:73': 'Xiaomi', '64:CC:2E': 'Xiaomi',
    '64:D1:54': 'MikroTik', '64:DB:8B': 'Hikvision', '64:EB:8C': 'Epson',
    '64:F2:FB': 'Hikvision', '68:05:CA': 'Intel', '68:3A:1E': 'Cisco Meraki', '68:48:98': 'Samsung',
    '68:5B:35': 'Apple', '68:6D:BC': 'Hikvision', '68:72:51': 'Ubiquiti',
    '68:89:C1': 'Huawei', '68:96:7B': 'Apple', '68:A0:F6': 'Huawei',
    '68:B5:99': 'Hewlett-Packard', '68:DA:73': 'Haiyingzhilian', '68:DA:73:A': 'Haiyingzhilian',
    '68:DA:73:AB': 'Haiyingzhilian', '68:DF:DD': 'Xiaomi', '68:EB:AE': 'Samsung',
    '68:FF:7B': 'TP-Link',
    '6C:0E:0D': 'Huawei', '6C:2F:2C': 'Samsung', '6C:3B:6B': 'MikroTik',
    '6C:3B:E5': 'Hewlett-Packard', '6C:5A:B0': 'TP-Link', '6C:72:E7': 'Apple',
    '6C:AE:8B': 'IBM', '6C:B0:CE': 'Netgear', '6C:C2:17': 'Hewlett-Packard',
    '6C:C3:14': 'Huawei', '6C:EF:C6': 'Hikvision', '6C:F3:73': 'Samsung',
    '6C:F3:7F': 'Aruba/HPE', '70:10:6F': 'Hewlett-Packard', '70:11:24': 'Apple',
    '70:19:2F': 'Huawei', '70:1A:04': 'Sony', '70:2D:84': 'Uniview',
    '70:2E:80': 'Hikvision', '70:4C:A5': 'Fortinet', '70:4F:57': 'TP-Link',
    '70:54:F5': 'Huawei', '70:56:81': 'Apple', '70:5A:0F': 'Hewlett-Packard',
    '70:72:3C': 'Huawei', '70:7B:E8': 'Huawei', '70:85:C4': 'Ruijie Networks',
    '70:A7:41': 'Ubiquiti', '70:A8:E3': 'Huawei', '70:B5:E8': 'Dell', '70:F9:27': 'Samsung',
    '74:0A:E1': 'Uniview', '74:23:44': 'Xiaomi', '74:3F:C2': 'Hikvision',
    '74:45:CE': 'Samsung', '74:46:A0': 'Hewlett-Packard', '74:4D:28': 'MikroTik',
    '74:51:BA': 'Xiaomi', '74:83:C2': 'Ubiquiti', '74:86:7A': 'Dell',
    '74:88:2A': 'Huawei', '74:91:1A': 'Ruckus', '74:99:75': 'IBM',
    '74:A5:28': 'Samsung', '74:D0:2B': 'ASUSTek', '74:DA:88': 'Hikvision',
    '74:E1:B6': 'Apple', '74:E6:E2': 'Dell', '78:07:54': 'Hikvision',
    '78:1C:3C': 'Espressif', '78:1D:BA': 'Huawei', '78:1F:DB': 'Samsung', '78:25:AD': 'Samsung',
    '78:2B:CB': 'Dell', '78:31:C1': 'Apple', '78:40:E4': 'Samsung',
    '78:44:76': 'TP-Link', '78:45:C4': 'Dell', '78:47:1D': 'Samsung',
    '78:48:59': 'Hewlett-Packard', '78:52:1A': 'Samsung', '78:54:2E': 'D-Link',
    '78:59:5E': 'Samsung', '78:6A:89': 'Huawei', '78:7B:8A': 'Apple',
    '78:84:3C': 'Sony', '78:8A:20': 'Ubiquiti', '78:9A:18': 'MikroTik', '78:A6:A0': 'Hikvision',
    '78:A8:73': 'Samsung', '78:AB:BB': 'Samsung', '78:AC:C0': 'Hewlett-Packard',
    '78:BD:BC': 'Samsung', '78:C1:AE': 'Hikvision', '78:D6:F0': 'Samsung',
    '78:D7:52': 'Huawei', '78:E3:B5': 'Hewlett-Packard', '78:E7:D1': 'Hewlett-Packard',
    '78:F5:57': 'Huawei', '7C:09:12': 'Hikvision', '7C:0B:C6': 'Samsung',
    '7C:11:CB': 'Samsung', '7C:1D:D9': 'Xiaomi', '7C:5A:1C': 'Sophos',
    '7C:60:97': 'Huawei', '7C:89:C1': 'Palo Alto Networks', '7C:8B:CA': 'TP-Link',
    '7C:A2:3E': 'Huawei', '7C:B2:7D': 'Dell', '7C:C2:55': 'Supermicro',
    '7C:D1:C3': 'Apple', '7C:DF:A1': 'Espressif', '7C:F3:4A': 'Hikvision',
    '7C:F8:54': 'Samsung', '80:00:0B': 'Dahua', '80:18:44': 'Dell',
    '80:18:A7': 'Samsung', '80:2A:A8': 'Ubiquiti', '80:48:9F': 'Hikvision',
    '80:65:6D': 'Samsung', '80:71:7A': 'Huawei', '80:7C:62': 'Hikvision',
    '80:86:F2': 'Intel', '80:96:21': 'Lenovo', '80:A2:35': 'Hikvision',
    '80:B6:86': 'Huawei', '80:BE:AF': 'Hikvision', '80:C1:6E': 'Hewlett-Packard',
    '80:D0:9B': 'Huawei', '80:EA:96': 'Apple', '80:F5:AE': 'Hikvision',
    '80:FB:06': 'Huawei', '84:00:EC': 'Shelly', '84:11:9E': 'Samsung',
    '84:1B:5E': 'Netgear', '84:25:DB': 'Samsung', '84:2B:2B': 'Dell',
    '84:2E:27': 'Samsung', '84:34:97': 'Hewlett-Packard', '84:38:35': 'Apple',
    '84:38:38': 'Samsung', '84:55:A5': 'Samsung', '84:78:8B': 'Apple',
    '84:7B:EB': 'Dell', '84:8F:69': 'Dell', '84:94:59': 'Hikvision',
    '84:9A:40': 'Hikvision', '84:A4:66': 'Samsung', '84:A8:E4': 'Huawei',
    '84:AD:58': 'Huawei', '84:B5:41': 'Samsung', '84:BA:3B': 'Canon',
    '84:C9:B2': 'D-Link', '84:CC:A8': 'Espressif', '84:DB:AC': 'Samsung',
    '84:E0:F4': 'Hikvision', '84:EB:18': 'Huawei', '84:F3:EB': 'Espressif',
    '88:15:44': 'Cisco Meraki', '88:25:93': 'TP-Link', '88:28:B3': 'Huawei',
    '88:32:9B': 'Samsung', '88:3F:D3': 'Huawei', '88:40:33': 'Hikvision',
    '88:51:FB': 'Hewlett-Packard', '88:53:D4': 'Huawei', '88:66:A5': 'Apple',
    '88:86:03': 'Huawei', '88:9B:39': 'Samsung', '88:A2:9E': 'Raspberry Pi',
    '88:A2:D7': 'Huawei', '88:AD:D2': 'Samsung', '88:AE:1D': 'Dell',
    '88:CE:FA': 'Huawei', '88:CF:98': 'Huawei', '88:D7:F6': 'ASUSTek',
    '88:DE:39': 'Hikvision', '88:E3:AB': 'Huawei', '8C:22:D2': 'Hikvision',
    '8C:34:FD': 'Huawei', '8C:3B:AD': 'Netgear', '8C:77:12': 'Samsung',
    '8C:85:90': 'Apple', '8C:BE:BE': 'Xiaomi', '8C:DC:D4': 'Hewlett-Packard',
    '8C:E7:48': 'Hikvision', '8C:EB:C6': 'Huawei', '8C:EC:4B': 'Intel',
    '8C:F5:A3': 'Samsung', '90:00:4E': 'Samsung', '90:02:A9': 'Hikvision',
    '90:09:D0': 'Synology', '90:17:AC': 'Huawei', '90:18:7C': 'Samsung',
    '90:1B:0E': 'Hewlett-Packard', '90:4E:2B': 'Huawei', '90:5A:08': 'Supermicro',
    '90:67:1C': 'Huawei', '90:6C:AC': 'Fortinet', '90:94:97': 'Huawei',
    '90:B1:1C': 'Dell', '90:E6:BA': 'ASUSTek', '90:E7:C4': 'Huawei',
    '90:F6:52': 'TP-Link', '94:01:C2': 'Samsung', '94:04:9C': 'Huawei',
    '94:10:3E': 'Belkin', '94:35:0A': 'Samsung', '94:51:03': 'Samsung',
    '94:57:A5': 'Hewlett-Packard', '94:63:D1': 'Samsung', '94:76:B7': 'Samsung',
    '94:77:2B': 'Huawei', '94:B4:0F': 'Aruba/HPE', '94:B8:6D': 'Samsung',
    '94:D7:71': 'Samsung', '94:DB:C9': 'Huawei', '94:DD:F8': 'Brother',
    '94:E1:AC': 'Hikvision', '94:E6:86': 'Espressif', '94:EC:13': 'Hikvision', '94:FE:22': 'Huawei',
    '94:FF:3C': 'Fortinet', '98:01:A7': 'Apple', '98:0C:82': 'Samsung',
    '98:0D:67': 'Hikvision', '98:18:88': 'Cisco Meraki', '98:25:4A': 'TP-Link', '98:39:8E': 'Samsung', '98:4B:E1': 'Hewlett-Packard',
    '98:52:B1': 'Samsung', '98:83:89': 'Samsung', '98:8B:0A': 'Hikvision',
    '98:90:96': 'Dell', '98:9D:E5': 'Hikvision', '98:DA:C4': 'TP-Link',
    '98:DF:82': 'Hikvision', '98:E7:43': 'Dell', '98:E7:F4': 'Hewlett-Packard',
    '98:E7:F5': 'Huawei', '98:F1:12': 'Hikvision', '98:F6:21': 'Hikvision',
    '98:FA:E3': 'Xiaomi', '98:FE:54': 'Raspberry Pi', '9C:02:98': 'Samsung', '9C:14:63': 'Dahua',
    '9C:28:EF': 'Huawei', '9C:37:F4': 'Huawei', '9C:3A:AF': 'Samsung',
    '9C:65:B0': 'Samsung', '9C:74:1A': 'Huawei', '9C:8E:99': 'Hewlett-Packard',
    '9C:99:A0': 'Xiaomi', '9C:B2:B2': 'Huawei', '9C:B6:54': 'Hewlett-Packard',
    '9C:C1:72': 'Huawei', '9C:D3:6D': 'Netgear', '9C:D6:43': 'D-Link',
    'A0:04:60': 'Netgear', 'A0:07:98': 'Samsung', 'A0:08:6F': 'Huawei',
    'A0:0B:BA': 'Samsung', 'A0:1D:48': 'Hewlett-Packard', 'A0:21:95': 'Samsung',
    'A0:21:B7': 'Netgear', 'A0:2B:B8': 'Hewlett-Packard', 'A0:36:9F': 'Intel',
    'A0:39:EE': 'Dahua', 'A0:40:A0': 'Netgear', 'A0:48:1C': 'Hewlett-Packard',
    'A0:57:E3': 'Huawei', 'A0:63:91': 'Netgear', 'A0:6D:09': 'Huawei',
    'A0:82:1F': 'Samsung', 'A0:86:C6': 'Xiaomi', 'A0:88:B4': 'Intel',
    'A0:A3:B3': 'Espressif', 'A0:B4:A5': 'Samsung', 'A0:BD:1D': 'Dahua', 'A0:CB:FD': 'Samsung',
    'A0:CC:2B': 'Hikvision', 'A0:D3:C1': 'Hewlett-Packard', 'A0:F3:C1': 'TP-Link',
    'A0:FF:0C': 'Hikvision', 'A4:07:B6': 'Samsung', 'A4:11:94': 'Lenovo',
    'A4:14:37': 'Hikvision', 'A4:1F:72': 'Dell', 'A4:25:71': 'IBM',
    'A4:29:02': 'Hikvision', 'A4:2B:8C': 'Netgear', 'A4:2B:B0': 'TP-Link',
    'A4:4B:D9': 'Hikvision', 'A4:4C:C8': 'Intel', 'A4:5D:36': 'Hewlett-Packard',
    'A4:5E:60': 'Samsung', 'A4:71:74': 'Huawei', 'A4:83:E7': 'Apple',
    'A4:8C:DB': 'Lenovo', 'A4:99:47': 'Huawei', 'A4:A4:59': 'Hikvision',
    'A4:BA:76': 'Huawei', 'A4:BA:DB': 'Dell', 'A4:BE:2B': 'Huawei',
    'A4:CF:12': 'Espressif', 'A4:D5:C2': 'Hikvision', 'A4:DC:BE': 'Huawei',
    'A8:06:00': 'Samsung', 'A8:16:B2': 'Samsung', 'A8:20:66': 'Apple',
    'A8:51:AB': 'Apple', 'A8:57:4E': 'TP-Link', 'A8:7C:01': 'Samsung', 'A8:B1:D4': 'Hewlett-Packard',
    'A8:C8:3A': 'Huawei', 'AC:0E:AB': 'Espressif',
    'AC:16:2D': 'Hewlett-Packard', 'AC:17:C8': 'Cisco Meraki', 'AC:18:26': 'Epson',
    'AC:1C:26': 'Hikvision', 'AC:1D:DF': 'Hikvision', 'AC:1F:6B': 'Supermicro',
    'AC:22:0B': 'ASUSTek', 'AC:36:13': 'Samsung', 'AC:4E:91': 'Huawei',
    'AC:5F:3E': 'Samsung', 'AC:61:EA': 'Huawei', 'AC:71:2E': 'Fortinet',
    'AC:84:C6': 'TP-Link', 'AC:8B:A9': 'Ubiquiti',
    'AC:9B:0A': 'Sony', 'AC:A3:1E': 'Aruba/HPE', 'AC:B9:2F': 'Hikvision',
    'AC:BC:32': 'Apple', 'AC:C1:EE': 'Xiaomi', 'AC:CB:51': 'Hikvision',
    'AC:CC:8E': 'Axis Communications', 'AC:CF:85': 'Huawei', 'AC:DE:48': 'Private (Docker)',
    'AC:E2:15': 'Huawei', 'AC:E8:7B': 'Huawei', 'AC:EE:9E': 'Samsung',
    'B0:3A:F2': 'Hikvision', 'B0:47:BF': 'Samsung', 'B0:4E:26': 'TP-Link',
    'B0:5A:DA': 'Hewlett-Packard', 'B0:5B:67': 'Huawei', 'B0:65:BD': 'Apple',
    'B0:6E:BF': 'ASUSTek', 'B0:75:0C': 'TP-Link', 'B0:7C:8E': 'Brother',
    'B0:7F:B9': 'Netgear', 'B0:83:FE': 'Dell', 'B0:95:75': 'TP-Link',
    'B0:A7:B9': 'Dahua', 'B0:AA:77': 'Cisco Meraki', 'B0:B2:DC': 'ZyXEL',
    'B0:B9:8A': 'Netgear', 'B0:C4:E7': 'Samsung', 'B0:D0:9C': 'Samsung',
    'B0:D6:16': 'Supermicro', 'B0:DF:3A': 'Samsung', 'B0:E2:35': 'Xiaomi',
    'B0:E5:ED': 'Huawei', 'B0:EC:71': 'Samsung', 'B4:07:F9': 'Samsung',
    'B4:0C:25': 'Palo Alto Networks', 'B4:15:13': 'Huawei', 'B4:22:00': 'Brother',
    'B4:30:52': 'Huawei', 'B4:39:D6': 'Hewlett-Packard', 'B4:3A:28': 'Samsung',
    'B4:47:5E': 'Huawei', 'B4:52:7E': 'Sony', 'B4:75:0E': 'Belkin',
    'B4:79:A7': 'Samsung', 'B4:8A:5F': 'Juniper Networks', 'B4:96:91': 'Intel', 'B4:99:BA': 'Hewlett-Packard',
    'B4:A3:82': 'Hikvision', 'B4:B0:24': 'TP-Link', 'B4:B5:2F': 'Hewlett-Packard',
    'B4:CD:27': 'Huawei', 'B4:E1:0F': 'Dell', 'B4:E6:2D': 'Espressif',
    'B4:EF:39': 'Samsung', 'B4:FB:E4': 'Ubiquiti', 'B8:08:D7': 'Huawei',
    'B8:27:EB': 'Raspberry Pi', 'B8:2A:72': 'Dell', 'B8:5A:73': 'Samsung',
    'B8:69:F4': 'MikroTik', 'B8:A3:86': 'D-Link', 'B8:A4:4F': 'Axis Communications',
    'B8:AC:6F': 'Dell', 'B8:AF:67': 'Hewlett-Packard', 'B8:BC:1B': 'Huawei',
    'B8:CA:3A': 'Dell', 'B8:D9:CE': 'Samsung', 'BC:14:01': 'Samsung',
    'BC:20:A4': 'Samsung', 'BC:24:11': 'Proxmox', 'BC:25:E0': 'Huawei',
    'BC:29:78': 'Hikvision', 'BC:30:5B': 'Dell', 'BC:32:5F': 'Dahua',
    'BC:3F:8F': 'Huawei', 'BC:44:86': 'Samsung', 'BC:46:99': 'TP-Link',
    'BC:5E:33': 'Hikvision', 'BC:60:A7': 'Sony', 'BC:72:B1': 'Samsung',
    'BC:75:74': 'Huawei', 'BC:76:70': 'Samsung', 'BC:85:1F': 'Samsung',
    'BC:9B:5E': 'Hikvision', 'BC:9C:31': 'Huawei', 'BC:AD:28': 'Hikvision',
    'BC:B1:F3': 'Samsung', 'BC:BA:C2': 'Hikvision', 'BC:D0:74': 'Apple', 'BC:D1:1F': 'Samsung',
    'BC:EE:7B': 'ASUSTek', 'C0:06:C3': 'TP-Link', 'C0:19:7C': 'Samsung',
    'C0:25:E9': 'TP-Link', 'C0:2C:5C': 'Hikvision', 'C0:3F:0E': 'Netgear',
    'C0:51:7E': 'Hikvision', 'C0:56:27': 'Belkin', 'C0:56:E3': 'Hikvision',
    'C0:6D:ED': 'Hikvision', 'C0:70:09': 'Huawei', 'C0:8C:71': 'Samsung',
    'C0:91:34': 'Hewlett-Packard', 'C0:97:27': 'Samsung', 'C0:BD:D1': 'Samsung',
    'C0:C1:C0': 'Cisco-Linksys', 'C0:FF:D4': 'Netgear', 'C4:04:15': 'Netgear',
    'C4:05:28': 'Huawei', 'C4:07:2F': 'Huawei', 'C4:10:8A': 'Ruckus',
    'C4:2C:03': 'Apple', 'C4:2F:90': 'Hikvision', 'C4:34:6B': 'Hewlett-Packard',
    'C4:3D:C7': 'Netgear', 'C4:41:1E': 'Belkin', 'C4:42:02': 'Samsung',
    'C4:47:3F': 'Huawei', 'C4:57:6E': 'Samsung', 'C4:6A:B7': 'Xiaomi',
    'C4:6E:1F': 'TP-Link', 'C4:73:1E': 'Samsung', 'C4:75:AB': 'Huawei',
    'C4:86:E9': 'Huawei', 'C4:A3:6E': 'Hikvision', 'C4:A8:1D': 'D-Link',
    'C4:AD:34': 'MikroTik', 'C8:14:79': 'Samsung', 'C8:19:F7': 'Samsung',
    'C8:1F:66': 'Dell', 'C8:38:70': 'Samsung', 'C8:51:95': 'Huawei',
    'C8:5B:76': 'Lenovo', 'C8:60:00': 'ASUSTek', 'C8:69:CD': 'Apple',
    'C8:A7:02': 'Hikvision', 'C8:B5:AD': 'Hewlett-Packard', 'C8:B6:D3': 'Dahua',
    'C8:BA:94': 'Samsung', 'C8:BE:19': 'D-Link', 'C8:CB:B8': 'Hewlett-Packard',
    'C8:D1:5E': 'Huawei', 'C8:D3:A3': 'D-Link', 'C8:D7:19': 'Cisco-Linksys',
    'CC:07:AB': 'Samsung', 'CC:08:E0': 'Apple', 'CC:13:F3': 'Hikvision',
    'CC:16:7E': 'Cisco Meraki', 'CC:2D:E0': 'MikroTik', 'CC:32:E5': 'TP-Link',
    'CC:3A:61': 'Samsung', 'CC:3E:5F': 'Hewlett-Packard', 'CC:40:D0': 'Netgear',
    'CC:50:E3': 'Espressif', 'CC:53:B5': 'Huawei', 'CC:5D:4E': 'ZyXEL',
    'CC:96:A0': 'Huawei', 'CC:A2:23': 'Huawei', 'CC:B2:55': 'D-Link',
    'CC:CC:81': 'Huawei', 'CC:D3:9D': 'Hikvision', 'CC:DF:02': 'Ruijie Networks',
    'D0:03:4B': 'Apple', 'D0:17:C2': 'Samsung', 'D0:22:BE': 'Samsung',
    'D0:25:98': 'Samsung', 'D0:3E:5C': 'Huawei', 'D0:43:1E': 'Dell',
    'D0:50:99': 'ASRock', 'D0:59:E4': 'Samsung', 'D0:66:7B': 'Samsung',
    'D0:67:26': 'Hikvision', 'D0:67:E5': 'Dell', 'D0:7A:B5': 'Huawei',
    'D0:7E:28': 'Hewlett-Packard', 'D0:87:E2': 'Samsung', 'D0:C1:B1': 'Samsung',
    'D0:D0:4B': 'Huawei', 'D0:DF:9A': 'Samsung', 'D0:FF:98': 'Huawei',
    'D4:01:C3': 'MikroTik', 'D4:40:F0': 'Huawei', 'D4:43:A8': 'Dahua',
    'D4:61:2E': 'Huawei', 'D4:61:9D': 'Apple', 'D4:6A:A8': 'Huawei',
    'D4:6D:6D': 'Hikvision', 'D4:6E:0E': 'TP-Link', 'D4:6E:5C': 'Huawei',
    'D4:76:A0': 'Fortinet', 'D4:81:D7': 'Dell', 'D4:85:64': 'Hewlett-Packard', 'D4:87:D8': 'Samsung',
    'D4:88:90': 'Samsung', 'D4:94:E8': 'Huawei', 'D4:97:0B': 'Xiaomi',
    'D4:A6:51': 'Tuya', 'D4:AE:52': 'Dell', 'D4:B1:10': 'Huawei',
    'D4:BE:D9': 'Dell', 'D4:C9:EF': 'Hewlett-Packard', 'D4:CA:6D': 'MikroTik',
    'D4:E8:53': 'Hikvision', 'D4:E8:B2': 'Samsung', 'D4:F4:BE': 'Palo Alto Networks',
    'D8:07:B6': 'TP-Link', 'D8:3A:DD': 'Raspberry Pi', 'D8:47:32': 'TP-Link',
    'D8:49:0B': 'Huawei', 'D8:49:2F': 'Canon', 'D8:50:E6': 'ASUSTek',
    'D8:57:EF': 'Samsung', 'D8:90:E8': 'Samsung', 'D8:9D:67': 'Hewlett-Packard',
    'D8:9E:F3': 'Dell', 'D8:B3:70': 'Ubiquiti', 'D8:C4:E9': 'Samsung', 'D8:C7:71': 'Huawei',
    'D8:C7:C8': 'Aruba/HPE', 'D8:D3:85': 'Hewlett-Packard', 'D8:E0:E1': 'Hikvision',
    'DC:07:F8': 'Hikvision', 'DC:09:4C': 'Huawei', 'DC:2B:61': 'Apple',
    'DC:2C:6E': 'MikroTik', 'DC:4A:3E': 'Hewlett-Packard', 'DC:4F:22': 'Espressif',
    'DC:71:44': 'Samsung', 'DC:9F:DB': 'Ubiquiti', 'DC:A6:32': 'Raspberry Pi',
    'DC:D2:6A': 'Hikvision', 'DC:D2:FC': 'Huawei', 'DC:E5:33': 'Hikvision',
    'DC:EF:09': 'Netgear', 'E0:07:1B': 'Hewlett-Packard', 'E0:19:1D': 'Huawei',
    'E0:23:FF': 'Fortinet', 'E0:24:7F': 'Huawei', 'E0:2B:96': 'Hikvision',
    'E0:3F:49': 'ASUSTek', 'E0:46:9A': 'Netgear', 'E0:50:8B': 'Hikvision',
    'E0:55:3D': 'Cisco Meraki', 'E0:63:DA': 'Ubiquiti', 'E0:91:F5': 'Netgear',
    'E0:97:96': 'Huawei', 'E0:99:71': 'Samsung', 'E0:B9:BA': 'Apple',
    'E0:BA:AD': 'Hikvision', 'E0:CA:3C': 'Hikvision', 'E0:CB:1D': 'Samsung',
    'E0:CB:BC': 'Cisco Meraki', 'E0:DB:10': 'Samsung', 'E0:DF:13': 'Hikvision', 'E4:11:5B': 'Hewlett-Packard',
    'E4:12:1D': 'Samsung', 'E4:24:6C': 'Dahua', 'E4:35:C8': 'Huawei',
    'E4:3E:D7': 'Hikvision', 'E4:40:E2': 'Samsung', 'E4:43:4B': 'Dell',
    'E4:4E:2D': 'Dahua', 'E4:58:B8': 'Samsung', 'E4:5F:01': 'Raspberry Pi',
    'E4:68:A3': 'Huawei', 'E4:7C:F9': 'Samsung', 'E4:7E:66': 'Huawei',
    'E4:8D:8C': 'MikroTik', 'E4:92:FB': 'Samsung', 'E4:C2:D1': 'Huawei',
    'E4:CE:8F': 'Apple', 'E4:D3:32': 'TP-Link', 'E4:D5:8B': 'Hikvision',
    'E4:E0:C5': 'Samsung', 'E4:F4:C6': 'Netgear', 'E8:03:9A': 'Samsung',
    'E8:04:62': 'Cisco-Linksys', 'E8:08:8B': 'Huawei', 'E8:39:35': 'Hewlett-Packard',
    'E8:50:8B': 'Samsung', 'E8:68:19': 'Huawei', 'E8:6A:64': 'Lenovo',
    'E8:8D:28': 'Cisco Meraki', 'E8:9F:80': 'Belkin', 'E8:A0:ED': 'Hikvision',
    'E8:CD:2D': 'Huawei', 'E8:CF:83': 'Dell', 'E8:DE:27': 'TP-Link',
    'E8:ED:FA': 'Fortinet', 'E8:FC:AF': 'Netgear', 'EC:08:6B': 'TP-Link',
    'EC:1A:59': 'Belkin', 'EC:1F:72': 'Samsung', 'EC:23:3D': 'Huawei',
    'EC:26:CA': 'TP-Link', 'EC:38:73': 'Juniper Networks', 'EC:38:8F': 'Huawei',
    'EC:3E:F7': 'Hikvision', 'EC:41:18': 'Samsung', 'EC:58:EA': 'Ruckus',
    'EC:71:DB': 'Reolink', 'EC:72:40': 'Hikvision', 'EC:8E:B5': 'Hewlett-Packard',
    'EC:97:E0': 'Hikvision', 'EC:A9:71': 'Hikvision', 'EC:B1:D7': 'Hewlett-Packard',
    'EC:B9:70': 'Ruijie Networks', 'EC:C8:9C': 'Hikvision', 'EC:CB:30': 'Huawei',
    'EC:E0:9B': 'Samsung', 'EC:F4:BB': 'Dell', 'EC:FA:BC': 'Espressif',
    'F0:08:F1': 'Samsung', 'F0:18:98': 'Apple', 'F0:1F:AF': 'Dell',
    'F0:25:B7': 'Samsung', 'F0:2F:4B': 'Apple', 'F0:2F:A7': 'Huawei', 'F0:43:47': 'Huawei',
    'F0:5A:09': 'Samsung', 'F0:62:81': 'Hewlett-Packard', 'F0:6B:CA': 'Samsung',
    'F0:72:8C': 'Samsung', 'F0:7D:68': 'D-Link', 'F0:92:1C': 'Hewlett-Packard',
    'F0:9F:C2': 'Ubiquiti', 'F0:A7:31': 'TP-Link', 'F0:B4:29': 'Xiaomi',
    'F0:C8:50': 'Huawei', 'F0:D4:F6': 'Huawei', 'F4:03:43': 'Hewlett-Packard',
    'F4:09:D8': 'Samsung', 'F4:0E:22': 'Samsung', 'F4:1E:57': 'MikroTik', 'F4:42:8F': 'Samsung',
    'F4:55:9C': 'Huawei', 'F4:5C:89': 'Apple', 'F4:63:49': 'Huawei',
    'F4:66:0E': 'Hikvision', 'F4:6B:EF': 'Netgear', 'F4:70:18': 'Hikvision',
    'F4:7B:5E': 'Samsung', 'F4:7D:EF': 'Samsung', 'F4:8B:32': 'Xiaomi',
    'F4:8E:38': 'Dell', 'F4:92:BF': 'Ubiquiti', 'F4:9F:54': 'Samsung', 'F4:C7:14': 'Huawei',
    'F4:CE:46': 'Hewlett-Packard', 'F4:DC:F9': 'Huawei', 'F4:E3:FB': 'Huawei',
    'F4:EC:38': 'TP-Link', 'F4:F2:6D': 'TP-Link', 'F8:01:13': 'Huawei',
    'F8:04:2E': 'Samsung', 'F8:1A:67': 'TP-Link', 'F8:25:51': 'Epson',
    'F8:32:E4': 'ASUSTek', 'F8:36:9B': 'Hikvision', 'F8:3D:FF': 'Huawei',
    'F8:4A:BF': 'Huawei', 'F8:4D:FC': 'Hikvision', 'F8:73:94': 'Netgear',
    'F8:75:A4': 'Intel', 'F8:98:B9': 'Huawei', 'F8:A4:5F': 'Xiaomi',
    'F8:B1:56': 'Dell', 'F8:BC:12': 'Dell', 'F8:CA:B8': 'Dell',
    'F8:D0:AC': 'Sony', 'F8:D0:BD': 'Samsung', 'F8:DB:88': 'Dell',
    'F8:E6:1A': 'Samsung', 'F8:E8:11': 'Huawei', 'FC:0F:E6': 'Sony',
    'FC:15:B4': 'Hewlett-Packard', 'FC:24:22': 'Hikvision', 'FC:3F:DB': 'Hewlett-Packard',
    'FC:48:EF': 'Huawei', 'FC:5A:1D': 'Dahua', 'FC:62:B9': 'Sony',
    'FC:64:BA': 'Xiaomi', 'FC:75:16': 'D-Link', 'FC:8B:97': 'Hikvision',
    'FC:9F:FD': 'Hikvision', 'FC:A1:3E': 'Samsung', 'FC:A8:41': 'Hewlett-Packard',
    'FC:D7:33': 'TP-Link', 'FC:DB:B3': 'Samsung', 'FC:E3:3C': 'Huawei',
    'FC:EC:DA': 'Ubiquiti', 'FC:F1:36': 'Samsung', 'FC:FB:FB': 'Cisco',
    'FC:FC:48': 'Apple',
}

# ─── IANA / RFC Special IPv4 & IPv6 Ranges ──────────────────────────
# (network, scope_label, rfc, description, is_bogon)
SPECIAL_IP_RANGES = [
    # IPv4
    (ipaddress.ip_network("0.0.0.0/8"), "This Network", "RFC 1122", "Current/unspecified host network", True),
    (ipaddress.ip_network("10.0.0.0/8"), "Private (RFC 1918)", "RFC 1918", "Private enterprise network (Class A)", True),
    (ipaddress.ip_network("100.64.0.0/10"), "CGNAT / Shared", "RFC 6598", "Carrier-Grade NAT / Tailscale mesh", True),
    (ipaddress.ip_network("127.0.0.0/8"), "Loopback", "RFC 1122", "Localhost loopback addresses", True),
    (ipaddress.ip_network("169.254.0.0/16"), "Link-Local (APIPA)", "RFC 3927", "Auto-configured link-local address", True),
    (ipaddress.ip_network("172.16.0.0/12"), "Private (RFC 1918)", "RFC 1918", "Private network (Class B)", True),
    (ipaddress.ip_network("192.0.0.0/24"), "IETF Protocol", "RFC 6890", "IETF protocol assignments", True),
    (ipaddress.ip_network("192.0.2.0/24"), "Documentation (TEST-NET-1)", "RFC 5737", "Reserved for documentation/examples", True),
    (ipaddress.ip_network("192.168.0.0/16"), "Private (RFC 1918)", "RFC 1918", "Private LAN network (Class C)", True),
    (ipaddress.ip_network("198.18.0.0/15"), "Benchmarking", "RFC 2544", "Inter-network device benchmarking", True),
    (ipaddress.ip_network("198.51.100.0/24"), "Documentation (TEST-NET-2)", "RFC 5737", "Reserved for documentation/examples", True),
    (ipaddress.ip_network("203.0.113.0/24"), "Documentation (TEST-NET-3)", "RFC 5737", "Reserved for documentation/examples", True),
    (ipaddress.ip_network("224.0.0.0/4"), "Multicast", "RFC 5771", "IPv4 multicast group addresses", True),
    (ipaddress.ip_network("255.255.255.255/32"), "Limited Broadcast", "RFC 919", "Local network broadcast address", True),
    (ipaddress.ip_network("240.0.0.0/4"), "Reserved (Future Use)", "RFC 1112", "Reserved for future use (Class E)", True),
    # IPv6
    (ipaddress.ip_network("::1/128"), "IPv6 Loopback", "RFC 4291", "Localhost IPv6 loopback", True),
    (ipaddress.ip_network("::/128"), "IPv6 Unspecified", "RFC 4291", "Unspecified IPv6 address", True),
    (ipaddress.ip_network("64:ff9b::/96"), "IPv6 NAT64", "RFC 6052", "IPv4/IPv6 translation prefix", False),
    (ipaddress.ip_network("2001:db8::/32"), "IPv6 Documentation", "RFC 3849", "Reserved for documentation/examples", True),
    (ipaddress.ip_network("3fff::/20"), "IPv6 Documentation", "RFC 9637", "Reserved for documentation/examples", True),
    (ipaddress.ip_network("fc00::/7"), "IPv6 Unique Local (ULA)", "RFC 4193", "Private IPv6 local network", True),
    (ipaddress.ip_network("fe80::/10"), "IPv6 Link-Local", "RFC 4291", "IPv6 link-local unicast", True),
    (ipaddress.ip_network("ff00::/8"), "IPv6 Multicast", "RFC 4291", "IPv6 multicast group addresses", True),
]

# ─── Well-known Public DNS, Multicast & Cloud/CDN Services ──────────
# (network, service_name, category)
KNOWN_IP_SERVICES = [
    # Public DNS
    (ipaddress.ip_network("1.1.1.1/32"), "Cloudflare DNS", "Public DNS"),
    (ipaddress.ip_network("1.0.0.1/32"), "Cloudflare DNS (Secondary)", "Public DNS"),
    (ipaddress.ip_network("1.1.1.2/32"), "Cloudflare DNS (Malware Block)", "Public DNS"),
    (ipaddress.ip_network("1.1.1.3/32"), "Cloudflare DNS (Family)", "Public DNS"),
    (ipaddress.ip_network("2606:4700:4700::1111/128"), "Cloudflare DNS (IPv6)", "Public DNS"),
    (ipaddress.ip_network("2606:4700:4700::1001/128"), "Cloudflare DNS (IPv6 Secondary)", "Public DNS"),
    (ipaddress.ip_network("8.8.8.8/32"), "Google Public DNS", "Public DNS"),
    (ipaddress.ip_network("8.8.4.4/32"), "Google Public DNS (Secondary)", "Public DNS"),
    (ipaddress.ip_network("2001:4860:4860::8888/128"), "Google Public DNS (IPv6)", "Public DNS"),
    (ipaddress.ip_network("2001:4860:4860::8844/128"), "Google Public DNS (IPv6 Secondary)", "Public DNS"),
    (ipaddress.ip_network("9.9.9.9/32"), "Quad9 DNS (Security)", "Public DNS"),
    (ipaddress.ip_network("149.112.112.112/32"), "Quad9 DNS (Secondary)", "Public DNS"),
    (ipaddress.ip_network("2620:fe::fe/128"), "Quad9 DNS (IPv6 Security)", "Public DNS"),
    (ipaddress.ip_network("2620:fe::9/128"), "Quad9 DNS (IPv6 Secondary)", "Public DNS"),
    (ipaddress.ip_network("208.67.222.222/32"), "OpenDNS (Cisco Umbrella)", "Public DNS"),
    (ipaddress.ip_network("208.67.220.220/32"), "OpenDNS (Secondary)", "Public DNS"),
    (ipaddress.ip_network("94.140.14.14/32"), "AdGuard DNS", "Public DNS"),
    (ipaddress.ip_network("94.140.15.15/32"), "AdGuard DNS (Secondary)", "Public DNS"),
    (ipaddress.ip_network("76.76.2.0/24"), "Control D DNS", "Public DNS"),
    (ipaddress.ip_network("45.90.28.0/24"), "NextDNS", "Public DNS"),
    (ipaddress.ip_network("2a07:a8c0::/29"), "NextDNS (IPv6)", "Public DNS"),
    # Multicast Protocols
    (ipaddress.ip_network("224.0.0.1/32"), "All Hosts (IGMP)", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.2/32"), "All Routers / HSRPv1", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.5/32"), "OSPF AllSPFRouters", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.6/32"), "OSPF DR/BDR", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.9/32"), "RIPv2", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.10/32"), "EIGRP", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.13/32"), "PIM Routers", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.18/32"), "VRRP", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.22/32"), "IGMPv3", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.102/32"), "HSRPv2 / GLBP", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.251/32"), "mDNS (Bonjour/Avahi)", "Multicast Protocol"),
    (ipaddress.ip_network("224.0.0.252/32"), "LLMNR", "Multicast Protocol"),
    (ipaddress.ip_network("239.255.255.250/32"), "SSDP / UPnP / WS-Discovery", "Multicast Protocol"),
    # Cloud / CDN / Container / Mesh
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare CDN", "Cloud/CDN"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare CDN", "Cloud/CDN"),
    (ipaddress.ip_network("173.245.48.0/20"), "Cloudflare CDN", "Cloud/CDN"),
    (ipaddress.ip_network("162.158.0.0/15"), "Cloudflare CDN", "Cloud/CDN"),
    (ipaddress.ip_network("142.250.0.0/15"), "Google Cloud / Services", "Cloud/CDN"),
    (ipaddress.ip_network("172.217.0.0/16"), "Google Services", "Cloud/CDN"),
    (ipaddress.ip_network("216.58.192.0/19"), "Google Services", "Cloud/CDN"),
    (ipaddress.ip_network("140.82.112.0/20"), "GitHub", "Cloud/CDN"),
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly CDN", "Cloud/CDN"),
    (ipaddress.ip_network("172.17.0.0/16"), "Docker Default Bridge", "Container/Mesh"),
    (ipaddress.ip_network("100.64.0.0/10"), "CGNAT / Tailscale Mesh", "Container/Mesh"),
    (ipaddress.ip_network("fd7a:115c:a1e0::/48"), "Tailscale IPv6 Mesh (ULA)", "Container/Mesh"),
]


# ─── MAC Address Helpers ────────────────────────────────────────────

def normalize_mac(mac_str):
    """ปรับรูปแบบ MAC เป็น XX:XX:XX:XX:XX:XX (รองรับ :, -, Cisco dot, bare 12-hex)"""
    if not mac_str:
        return "N/A"
    text = str(mac_str).strip()
    if text.upper() == "N/A":
        return "N/A"

    # Cisco dotted format: 0050.56ab.cdef
    m_cisco = re.fullmatch(r"([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})\.([0-9a-fA-F]{4})", text)
    if m_cisco:
        raw = "".join(m_cisco.groups()).upper()
        return ":".join(raw[i:i + 2] for i in range(0, 12, 2))

    # Bare 12 hex chars: 005056abcdef
    m_bare = re.fullmatch(r"([0-9a-fA-F]{12})", text)
    if m_bare:
        raw = m_bare.group(1).upper()
        return ":".join(raw[i:i + 2] for i in range(0, 12, 2))

    # Colon / hyphen separated (allows 1-2 hex digits per octet)
    m_sep = re.search(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", text)
    if m_sep:
        parts = re.split(r"[:-]", m_sep.group(0).upper())
        return ":".join(p.zfill(2) for p in parts)

    return "N/A"


def is_multicast_mac(mac_str):
    """คืน True หากเป็น Multicast / Broadcast MAC (bit 0 ของ octet แรก = 1)"""
    norm = normalize_mac(mac_str)
    if norm == "N/A":
        return False
    return (int(norm[:2], 16) & 0x01) == 1


def is_locally_administered(mac_str):
    """คืน True หากเป็น Unicast Locally Administered (Private/Randomized) MAC"""
    norm = normalize_mac(mac_str)
    if norm == "N/A":
        return False
    return (int(norm[:2], 16) & 0x03) == 0x02


def load_oui_cache(cache_path=None):
    """โหลดฐานข้อมูล OUI Cache จากไฟล์ JSON (คืน {} หากไม่มีไฟล์หรือไฟล์เสีย)"""
    global _OUI_CACHE_MEM, _OUI_CACHE_META
    target = cache_path or OUI_CACHE_PATH
    if not os.path.exists(target):
        if cache_path is None:
            _OUI_CACHE_MEM = {}
            _OUI_CACHE_META = (target, None)
        return {}

    try:
        mtime = os.path.getmtime(target)
        if cache_path is None and _OUI_CACHE_META == (target, mtime):
            return _OUI_CACHE_MEM
        with open(target, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return {}
        normalized = {str(k).strip().upper(): str(v).strip() for k, v in raw.items() if k and v}
        if cache_path is None:
            _OUI_CACHE_MEM = normalized
            _OUI_CACHE_META = (target, mtime)
        return normalized
    except Exception:
        return {}


def lookup_vendor(mac_address, db=None, include_laa=True):
    """ค้นหา Vendor จาก OUI (รองรับ 4, 3.5, 3, 2 octets + Cache + Private/Randomized MAC)"""
    norm = normalize_mac(mac_address)
    if norm == "N/A":
        return "Unknown"

    table = OUI_DATABASE if db is None else db
    for length in (11, 10, 8, 5):
        prefix = norm[:length]
        if prefix in table:
            return table[prefix]

    cached = load_oui_cache()
    if cached:
        prefix_3 = norm[:8]
        if prefix_3 in cached:
            return cached[prefix_3]

    if include_laa and is_locally_administered(norm):
        return "Private/Randomized MAC"

    return "Unknown"


def lookup_vendor_online(mac_address, timeout=2.0, save_cache=True):
    """ค้นหาผู้ผลิตจาก Online OUI API เมื่อไม่พบในฐานข้อมูลเครื่อง และเก็บลง cache"""
    global _OUI_CACHE_MEM, _OUI_CACHE_META
    norm = normalize_mac(mac_address)
    if norm == "N/A":
        return "Unknown"

    local_hit = lookup_vendor(norm)
    if local_hit != "Unknown":
        return local_hit
    if is_multicast_mac(norm):
        return "Unknown"

    prefix = norm[:8]
    url = ONLINE_OUI_API_URL.format(mac=urllib.parse.quote(norm))
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ne_tls.create_ssl_context()) as resp:
            text = resp.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return "Unknown"

    if (
        not text
        or len(text) > 120
        or text.startswith(("{", "<"))
        or "not found" in text.lower()
    ):
        return "Unknown"

    _OUI_CACHE_MEM = dict(load_oui_cache())
    _OUI_CACHE_MEM[prefix] = text
    if save_cache:
        try:
            parent = os.path.dirname(OUI_CACHE_PATH)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(OUI_CACHE_PATH, "w", encoding="utf-8") as fh:
                json.dump(_OUI_CACHE_MEM, fh, ensure_ascii=False, indent=2)
            _OUI_CACHE_META = (OUI_CACHE_PATH, os.path.getmtime(OUI_CACHE_PATH))
        except Exception:
            pass
    return text


def analyze_mac(mac_str, db=None):
    """วิเคราะห์รายละเอียดของ MAC Address แบบครบถ้วน"""
    norm = normalize_mac(mac_str)
    if norm == "N/A":
        return {
            "valid": False,
            "normalized": "N/A",
            "cisco_format": "N/A",
            "hyphen_format": "N/A",
            "oui": "N/A",
            "vendor": "Unknown",
            "is_multicast": False,
            "is_locally_administered": False,
            "address_type": "Invalid",
        }

    raw = norm.replace(":", "")
    cisco_fmt = f"{raw[0:4].lower()}.{raw[4:8].lower()}.{raw[8:12].lower()}"
    hyphen_fmt = norm.replace(":", "-")
    mcast = is_multicast_mac(norm)
    laa = is_locally_administered(norm)
    vendor = lookup_vendor(norm, db=db)

    if norm == "FF:FF:FF:FF:FF:FF":
        addr_type = "Broadcast"
    elif mcast:
        addr_type = "Multicast"
    elif laa:
        addr_type = "Unicast (Locally Administered / Private)"
    else:
        addr_type = "Unicast (Universally Administered / IEEE)"

    return {
        "valid": True,
        "normalized": norm,
        "cisco_format": cisco_fmt,
        "hyphen_format": hyphen_fmt,
        "oui": norm[:8],
        "vendor": vendor,
        "is_multicast": mcast,
        "is_locally_administered": laa,
        "address_type": addr_type,
    }


def search_oui_by_vendor(keyword, limit=25, db=None):
    """ค้นหา OUI prefix จากชื่อผู้ผลิต (ไม่สนตัวพิมพ์เล็ก/ใหญ่)"""
    kw = (keyword or "").strip().lower()
    if not kw:
        return [], 0

    table = OUI_DATABASE if db is None else db
    matches = sorted((prefix, vendor) for prefix, vendor in table.items() if kw in vendor.lower())
    total = len(matches)
    return matches[:limit], total


def update_oui_cache(url=IEEE_OUI_CSV_URL, cache_path=None, timeout=20):
    """ดาวน์โหลด IEEE OUI CSV แล้วบันทึกเป็น JSON cache (ต้องใช้อินเทอร์เน็ต)"""
    global _OUI_CACHE_MEM, _OUI_CACHE_META
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout, context=ne_tls.create_ssl_context()) as resp:
        raw_text = resp.read().decode("utf-8", errors="replace")

    reader = csv.DictReader(io.StringIO(raw_text))
    parsed = {}
    for row in reader:
        assignment = (row.get("Assignment") or "").strip().upper()
        org = (row.get("Organization Name") or "").strip()
        if len(assignment) == 6 and org and re.fullmatch(r"[0-9A-F]{6}", assignment):
            prefix = f"{assignment[0:2]}:{assignment[2:4]}:{assignment[4:6]}"
            parsed[prefix] = org

    target = cache_path or OUI_CACHE_PATH
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8") as f:
        json.dump(parsed, f, ensure_ascii=False, indent=2)

    if cache_path is None:
        _OUI_CACHE_MEM = parsed
        _OUI_CACHE_META = (target, os.path.getmtime(target))

    return len(parsed), target


# ─── IP & Subnet Intelligence ───────────────────────────────────────

def classify_ip(ip_str):
    """จำแนกประเภท IPv4 / IPv6 ตาม IANA/RFC พร้อมระบุบริการ DNS/Cloud/Multicast"""
    text = (ip_str or "").strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return {
            "valid": False,
            "ip": text,
            "version": None,
            "scope": "Invalid",
            "rfc": "-",
            "description": "Invalid IP address",
            "service": None,
            "service_category": None,
            "is_bogon": False,
            "is_private": False,
            "is_public": False,
            "legacy_class": "-",
        }

    scope = "Public / Global"
    rfc = "IANA Global"
    description = "Globally routable unicast address"
    is_bogon = False

    for net, label, net_rfc, desc, bogon in SPECIAL_IP_RANGES:
        if addr.version == net.version and addr in net:
            scope, rfc, description, is_bogon = label, net_rfc, desc, bogon
            break

    service = None
    service_category = None
    for net, svc_name, svc_cat in KNOWN_IP_SERVICES:
        if addr.version == net.version and addr in net:
            service, service_category = svc_name, svc_cat
            break

    legacy_class = "-"
    if addr.version == 4:
        first = int(addr.packed[0])
        if first < 128:
            legacy_class = "A"
        elif first < 192:
            legacy_class = "B"
        elif first < 224:
            legacy_class = "C"
        elif first < 240:
            legacy_class = "D (Multicast)"
        else:
            legacy_class = "E (Reserved)"

    is_private = bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    is_public = not is_bogon and not is_private and not addr.is_multicast and not addr.is_unspecified

    return {
        "valid": True,
        "ip": str(addr),
        "version": addr.version,
        "scope": scope,
        "rfc": rfc,
        "description": description,
        "service": service,
        "service_category": service_category,
        "is_bogon": is_bogon,
        "is_private": is_private,
        "is_public": is_public,
        "legacy_class": legacy_class,
    }


def _format_binary_addr(addr):
    """แปลง IPv4/IPv6 เป็นสตริงเลขฐานสอง"""
    val = int(addr)
    if addr.version == 4:
        b_str = f"{val:032b}"
        return ".".join(b_str[i : i + 8] for i in range(0, 32, 8))
    return f"0b{val:0128b}"


def _format_hex_addr(addr):
    """แปลง IPv4/IPv6 เป็นเลขฐานสิบหก"""
    val = int(addr)
    if addr.version == 4:
        h_str = f"{val:08x}"
        return ".".join(h_str[i : i + 2] for i in range(0, 8, 2)).upper()
    return f"0x{val:032X}"


def calculate_subnet(cidr_str, subnet_mask="", include_subnets=0, resolve_ptr=False):
    """คำนวณรายละเอียด Subnet IPv4/IPv6 พร้อม Binary/Hex, Wildcard Mask, PTR และ VLSM"""
    text = (cidr_str or "").strip()
    mask_str = (subnet_mask or "").strip()
    if mask_str and "/" not in text:
        clean_mask = mask_str.lstrip("/")
        text = f"{text}/{clean_mask}"
    try:
        iface = ipaddress.ip_interface(text)
    except ValueError:
        return {"valid": False, "input": text}

    net = iface.network
    total = net.num_addresses

    if net.version == 4:
        broadcast = str(net.broadcast_address)
        wildcard = str(net.hostmask)
        if net.prefixlen == 32:
            first_host = last_host = str(net.network_address)
            usable = 1
        elif net.prefixlen == 31:
            first_host = str(net.network_address)
            last_host = str(net.broadcast_address)
            usable = 2
        else:
            first_host = str(net.network_address + 1)
            last_host = str(net.broadcast_address - 1)
            usable = total - 2
        bcast_bin = _format_binary_addr(net.broadcast_address)
        bcast_hex = _format_hex_addr(net.broadcast_address)
        first_oct = int(str(net.network_address).split(".")[0])
        if first_oct < 128:
            ip_class = "Class A"
        elif first_oct < 192:
            ip_class = "Class B"
        elif first_oct < 224:
            ip_class = "Class C"
        elif first_oct < 240:
            ip_class = "Class D (Multicast)"
        else:
            ip_class = "Class E (Reserved)"
    else:
        broadcast = "-"
        wildcard = str(net.hostmask)
        first_host = str(net.network_address)
        last_host = str(net.broadcast_address)
        usable = total
        bcast_bin = "-"
        bcast_hex = "-"
        ip_class = "IPv6"

    host_range = f"{first_host} - {last_host}" if first_host == last_host else f"{first_host} - {last_host}"
    info = classify_ip(str(iface.ip))
    ptr_name = iface.ip.reverse_pointer
    ptr_hostname = ""
    if resolve_ptr:
        try:
            ptr_hostname, _aliases, _addrs = socket.gethostbyaddr(str(iface.ip))
        except OSError:
            ptr_hostname = ""

    vlsm_subnets = []
    req_sub = int(include_subnets or 0)
    if req_sub >= 2:
        bits_needed = math.ceil(math.log2(req_sub))
        target_prefix = net.prefixlen + bits_needed
        max_prefix = 32 if net.version == 4 else 128
        if target_prefix <= max_prefix:
            for idx, child in enumerate(net.subnets(new_prefix=target_prefix)):
                if idx >= 64:
                    break
                if child.version == 4 and child.prefixlen < 31:
                    c_first = str(child.network_address + 1)
                    c_last = str(child.broadcast_address - 1)
                    c_usable = child.num_addresses - 2
                else:
                    c_first = str(child.network_address)
                    c_last = str(child.broadcast_address)
                    c_usable = child.num_addresses
                vlsm_subnets.append(
                    {
                        "cidr": str(child),
                        "network": str(child.network_address),
                        "netmask": str(child.netmask),
                        "first_host": c_first,
                        "last_host": c_last,
                        "broadcast": str(child.broadcast_address) if child.version == 4 else "-",
                        "usable_hosts": c_usable,
                    }
                )

    return {
        "valid": True,
        "input": text,
        "version": net.version,
        "ip": str(iface.ip),
        "ip_binary": _format_binary_addr(iface.ip),
        "ip_hex": _format_hex_addr(iface.ip),
        "network": str(net),
        "network_binary": _format_binary_addr(net.network_address),
        "network_hex": _format_hex_addr(net.network_address),
        "prefixlen": net.prefixlen,
        "netmask": str(net.netmask),
        "netmask_binary": _format_binary_addr(net.netmask),
        "netmask_hex": _format_hex_addr(net.netmask),
        "wildcard_mask": wildcard,
        "wildcard_binary": _format_binary_addr(net.hostmask),
        "wildcard_hex": _format_hex_addr(net.hostmask),
        "broadcast": broadcast,
        "broadcast_binary": bcast_bin,
        "broadcast_hex": bcast_hex,
        "first_host": first_host,
        "last_host": last_host,
        "host_range": host_range,
        "ip_class": ip_class,
        "total_addresses": total,
        "usable_hosts": usable,
        "reverse_dns": ptr_name,
        "ptr_hostname": ptr_hostname,
        "vlsm_subnets": vlsm_subnets,
        "scope": info["scope"],
        "rfc": info["rfc"],
        "service": info["service"],
    }


def get_db_stats():
    """คืนสถิติฐานข้อมูล OUI และ IP Ranges"""
    cached = load_oui_cache()
    return {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "db_updated": DB_UPDATED,
        "builtin_oui_count": len(OUI_DATABASE),
        "cached_oui_count": len(cached),
        "unique_vendors": len(set(OUI_DATABASE.values())),
        "special_ip_ranges": len(SPECIAL_IP_RANGES),
        "known_ip_services": len(KNOWN_IP_SERVICES),
        "timestamp": datetime.now().strftime("%Y-%m-%d"),
    }
