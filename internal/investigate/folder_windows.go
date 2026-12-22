package investigate

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// mkdirPrivate creates a folder only SYSTEM, the administrators and the agent's own account can open, with nothing
// inherited from the folder above: what a tool collects (password hashes, event logs) is not for every user of the
// host. The folder is created with these rights, so there is no moment without them.
func mkdirPrivate(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(
		"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	return windows.CreateDirectory(p, &sa)
}

// changeableByOthers matters for UAC alone, which runs on Linux.
func changeableByOthers(string) string { return "" }
