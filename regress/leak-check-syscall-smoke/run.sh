#!/sbin/init_sh
#
# The kernel leak check (OxideBSD-doc ROADMAP.md §3.11), installed as /usr/tests/leak/run.sh next
# to leak-smoke (regress/leak-smoke). Runs as root. Every workload runs in processes that exit,
# and the kernel's heap, free frames, vnodes, open files and process table must come back to
# where a warm-up left them. Exits 0 if no workload leaks, except those in KNOWN below.

PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH
D=/usr/tests/leak

# Leaks found and not yet fixed, each with the CLEANUP.md row or commit that tracks it. A name
# here still runs and still prints; it just doesn't fail the check. Empty is the goal. First
# found 2026-12-28; CLEANUP.md §3 has the rows.
# A process killed while asleep in the kernel never unwinds, so whatever its system call owned (a
# heap vector, a vnode reference, a lock) is lost: CLEANUP.md §3.
KNOWN="thread-exit-group kill-blocked locks m-kill-read m-kill-poll m-flock-wait-kill"

echo "leak: before: $($D/leak-smoke snap)"
fail=0
leaks=0
for t in $($D/leak-smoke list); do
	$D/leak-smoke $t
	case $? in
	0) ;;
	1)
		case " $KNOWN " in
		*" $t "*) echo "leak: known: $t" ;;
		*) leaks=$((leaks + 1)) ;;
		esac
		;;
	*) fail=$((fail + 1)) ;;
	esac
done
echo "leak: after: $($D/leak-smoke snap)"
echo "leak: $leaks leaking, $fail failed to run"
[ $leaks -eq 0 ] && [ $fail -eq 0 ]
