#!/sbin/init_sh
#
# On-target hostile-image check, seeded as /usr/tests/fsfuzz/run.sh. The test disk
# (scripts/mkfsfuzzimg.sh) has damaged FAT volumes /dev/gpt/fz00 ...: each is checked with
# fsck_msdosfs, mounted read-only and walked, mounted read-write and written to, and unmounted.
# What matters is that the kernel survives each one: a panic or a hang fails the test (the
# harness's panic patterns and stall guard), and so does a command that has to be killed. Whether a
# volume mounts, or what fsck says of it, isn't judged. Runs as root.

PATH=/sbin:/bin:/usr/sbin:/usr/bin
export PATH

fail=0
M=/tmp/fz
mkdir -p $M

# Runs a command with a time limit; a limit hit is a failure (the kernel or a utility wedged).
run() {
	_what=$1
	shift
	timeout -s KILL 60 "$@" > /dev/null 2>&1
	_rc=$?
	if [ $_rc -eq 137 ] || [ $_rc -eq 124 ]; then
		echo "fsfuzz: FAIL: $_what: timed out ($*)"
		fail=$((fail + 1))
	fi
	return $_rc
}

mounted=0
refused=0
for dev in /dev/gpt/fz*; do
	n=${dev#/dev/gpt/}
	echo "fsfuzz: $n"
	run "$n fsck" fsck_msdosfs -n $dev
	if run "$n mount ro" mount -t msdosfs -o ro $dev $M; then
		mounted=$((mounted + 1))
		run "$n find" find $M
		run "$n ls -lR" ls -lR $M
		run "$n read every file" find $M -type f -exec cat {} \;
		run "$n du" du -a $M
		run "$n umount ro" umount $M
	else
		refused=$((refused + 1))
		continue
	fi
	if run "$n mount rw" mount -t msdosfs -o rw $dev $M; then
		run "$n mkdir" mkdir $M/newdir $M/newdir/sub
		run "$n create" sh -c "seq 1 3000 > $M/newdir/sub/new.txt"
		run "$n append" sh -c "seq 1 500 >> $M/README.TXT"
		run "$n create long name" sh -c "echo x > '$M/a quite long new file name.text'"
		run "$n rename" mv $M/newdir/sub/new.txt $M/newdir/renamed.txt
		run "$n truncate" sh -c ": > $M/sub/big.bin"
		run "$n remove" rm -rf $M/newdir $M/many
		run "$n sync" sync
		run "$n find again" find $M
		run "$n umount rw" umount $M
		run "$n fsck after" fsck_msdosfs -n $dev
	fi
done
# oxfs (oz*) and ISO 9660 (iz*, read-only) images.
for dev in /dev/gpt/oz* /dev/gpt/iz*; do
	n=${dev#/dev/gpt/}
	echo "fsfuzz: $n"
	case $n in
	oz*) type=oxfs ;;
	*) type=cd9660 ;;
	esac
	[ $type = oxfs ] && run "$n fsck" fsck_oxfs -n $dev
	if run "$n mount ro" mount -t $type -o ro $dev $M; then
		mounted=$((mounted + 1))
		run "$n find" find $M
		run "$n ls -lR" ls -lR $M
		run "$n read every file" find $M -type f -exec cat {} \;
		run "$n du" du -a $M
		run "$n stat" find $M -exec stat {} \;
		run "$n df" df $M
		run "$n umount ro" umount $M
	else
		refused=$((refused + 1))
		continue
	fi
	if [ $type = oxfs ] && run "$n mount rw" mount -t oxfs -o rw $dev $M; then
		run "$n mkdir" mkdir $M/newdir $M/newdir/sub
		run "$n create" sh -c "seq 1 3000 > $M/newdir/sub/new.txt"
		run "$n append" sh -c "seq 1 500 >> $M/README.TXT"
		run "$n rename" mv $M/newdir/sub/new.txt $M/newdir/renamed.txt
		run "$n link" ln $M/newdir/renamed.txt $M/newdir/hard
		run "$n symlink" ln -s ../README.TXT $M/newdir/soft
		run "$n truncate" sh -c ": > $M/sub/big.bin"
		run "$n remove" rm -rf $M/newdir $M/many
		run "$n sync" sync
		run "$n find again" find $M
		run "$n umount rw" umount $M
	fi
done
echo "fsfuzz: $mounted mounted, $refused refused, $fail failed"
[ $fail -eq 0 ]
