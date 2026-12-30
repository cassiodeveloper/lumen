#!/bin/bash
# fresh board, every check, about 10 minutes (5 of them are the PIN wait)
cd "$(dirname "$0")"; pkill -x qemu-system-xte; pkill -f fake_net.py; mkdir -p state; rm -f state/*; ./run.sh wipe >/dev/null 2>&1; ./up.sh
until grep -q "list ready" state/serial.log; do sleep 1; done
/usr/bin/python3 check.py claim > state/r0 2>&1; /usr/bin/python3 check.py fallback > state/r5 2>&1; /usr/bin/python3 check.py main > state/r1 2>&1; /usr/bin/python3 check.py lock1 > state/r2 2>&1
sleep 20; ./up.sh; sleep 10; /usr/bin/python3 check.py lock2 > state/r3 2>&1; sleep 292; /usr/bin/python3 check.py lock3 > state/r4 2>&1
sleep 15; n=$(grep -c "listening on UDP" state/serial.log); pkill -x qemu-system-xte; sleep 2; ./run.sh hold; ./up.sh   # one start, 10 s of BOOT, then a second start
until [ $(grep -c "listening on UDP" state/serial.log) -ge $((n + 2)) ]; do sleep 1; done; sleep 5; /usr/bin/python3 check.py boot > state/r6 2>&1
grep -hE "FAIL|ALL PASSED|Error" state/r?; grep -cE "Guru|abort\(|assert" state/serial.log
