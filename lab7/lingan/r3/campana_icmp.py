"""Repetición del barrido ICMP (P6): en la campaña principal el sensor solo vio 3 de los 4 destinos."""
import sys

import campana_r3 as c

c.CORRIDAS = [
    ("P6d", "positiva", "barrido_hosts", "h1", "ping", "192.168.10.2,192.168.10.3,192.168.10.10,192.168.10.101,192.168.10.102,192.168.10.254", 35),
] if "--h1" in sys.argv else [
    ("P6b", "positiva", "barrido_hosts", "h5", "ping", "192.168.10.1,192.168.10.2,192.168.10.3,192.168.10.254", 35),
    ("P6c", "positiva", "barrido_hosts", "h4", "ping", "192.168.10.1,192.168.10.2,192.168.10.3,192.168.10.254,192.168.10.101", 35),
]
sys.argv = [sys.argv[0], sys.argv[1]]
c.main()
