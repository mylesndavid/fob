package broker

import "golang.org/x/sys/unix"

// Harden turns off core dumps and debugger attachment.
func Harden() {
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
	unix.PtraceDenyAttach()
}
