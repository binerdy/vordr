package secinv

// The PS_PROTECTION of a process: how Windows protects it (bits 0 to 2) and whose code it takes (bits 4 to 7).
const (
	protectedLight = 1 // PsProtectedTypeProtectedLight
	protectedFull  = 2 // PsProtectedTypeProtected

	signerAntimalware = 3 // PsProtectedSignerAntimalware
	signerWinSystem   = 7 // PsProtectedSignerWinSystem; between the two: Lsa, Windows, WinTcb
)

// protectedByWindows: a process of Windows itself or of an antivirus that Windows protects. It shows its modules to
// nobody, LocalSystem included, and it loads no installed .NET: Windows admits only libraries that are signed for
// Windows or by the antivirus vendor (ADR-0233). The other signers (Authenticode, CodeGen, App) say no such thing.
func protectedByWindows(level byte) bool {
	kind, signer := level&0x07, level>>4
	return (kind == protectedLight || kind == protectedFull) && signer >= signerAntimalware && signer <= signerWinSystem
}
