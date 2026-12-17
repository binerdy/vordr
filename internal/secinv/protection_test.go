package secinv

import "testing"

// Windows' own protected processes and those of an antivirus load no installed .NET. Everything else could: a process
// without protection, one whose protection was not readable (0), and one that takes any signed library.
func TestProtectedByWindows(t *testing.T) {
	for name, c := range map[string]struct {
		level byte
		want  bool
	}{
		"antivirus":                         {0x31, true},
		"LSA":                               {0x41, true},
		"Windows, light":                    {0x51, true},
		"WinTcb, light":                     {0x61, true},
		"WinTcb":                            {0x62, true},
		"kernel (Registry)":                 {0x72, true},
		"none, or not readable":             {0x00, false},
		"a signer without protection":       {0x30, false},
		"any Authenticode signature":        {0x11, false},
		"generated code":                    {0x21, false},
		"an app of the store":               {0x81, false},
		"a kind this agent does not know":   {0x63, false},
		"a signer this agent does not know": {0x91, false},
	} {
		if got := protectedByWindows(c.level); got != c.want {
			t.Errorf("%s (%#02x): %v", name, c.level, got)
		}
	}
}
