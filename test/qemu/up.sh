#!/bin/bash
# starts the fake internet and the emulated board in the background
cd "$(dirname "$0")"; pkill -x qemu-system-xte; pgrep -f fake_net.py >/dev/null || (/usr/bin/python3 fake_net.py > state/net.log 2>&1 &)
sleep 1; (./run.sh boot >> state/serial.log 2>&1 < /dev/null &)
