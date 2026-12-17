//go:build !linux && !windows

package readings

const supported = false

func systemDrive() string { return "" }

type noHost struct{}

func newHost() host { return noHost{} }

func (noHost) own() []VolumeSpec                        { return nil }
func (noHost) ownPath(string) string                    { return "/" }
func (noHost) mounted(string) bool                      { return false }
func (noHost) local(string) bool                        { return false }
func (noHost) mountsBelow(string) map[string]bool       { return nil }
func (noHost) space(string) (size, free int64, ok bool) { return 0, 0, false }
