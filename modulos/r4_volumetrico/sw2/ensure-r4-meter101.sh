#!/bin/bash
set -euo pipefail
if ! ovs-ofctl -O OpenFlow13 dump-meters br-sdn 2>/dev/null | grep -q "meter=101 "; then
  ovs-ofctl -O OpenFlow13 add-meter br-sdn "meter=101,kbps,burst,bands=type=drop,rate=5000,burst_size=500"
fi
