#!/bin/sh
# Shows what QEMU is doing after a test says it is done: the diagnostic for a run that finished but
# whose QEMU never exited (the POSIX pilot's "driver reported PASS", then 120 s with nothing).
#
#   tools/watch_qemu_exit.sh LOG [PATTERN] [SECONDS]
#
# Waits for PATTERN (default "driver reported PASS") in LOG, then every 5 s for SECONDS (default 150)
# prints each qemu-system process's state: its kernel wait channel, CPU time and the file
# descriptors it has open on disk images and the serial log. A QEMU that sits in the same wait
# channel the whole time is blocked there; one burning CPU is busy; one that is gone, exited.
set -u
log=${1:?usage: watch_qemu_exit.sh LOG [PATTERN] [SECONDS]}
pattern=${2:-driver reported PASS}
secs=${3:-150}

until grep -aqF "$pattern" "$log" 2>/dev/null; do sleep 2; done
echo "watch_qemu_exit: saw '$pattern' at $(date +%T)"
i=0
while [ $i -lt "$secs" ]; do
	pids=$(pgrep -x qemu-system-x86_64 2>/dev/null)
	if [ -z "$pids" ]; then
		echo "watch_qemu_exit: no QEMU left after ${i}s"
		exit 0
	fi
	for pid in $pids; do
		echo "watch_qemu_exit: +${i}s pid $pid $(ps -o stat=,wchan:24=,time= -p "$pid") fds: $(ls -l /proc/"$pid"/fd 2>/dev/null | grep -c .)"
	done
	sleep 5
	i=$((i + 5))
done
echo "watch_qemu_exit: QEMU still alive after ${secs}s"
