package broker

import "golang.org/x/sys/unix"

// Harden turns off core dumps and reading this process's memory as the same user.
func Harden() {
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
