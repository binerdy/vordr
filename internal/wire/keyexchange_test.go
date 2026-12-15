package wire

import (
	"crypto/tls"
	"testing"
)

// Only the ML-KEM exchanges count as post-quantum; the elliptic curves alone, and an exchange the code does not know,
// do not (ADR-0226).
func TestPostQuantumKeyExchange(t *testing.T) {
	for id, want := range map[tls.CurveID]bool{
		tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true, tls.MLKEM1024: true,
		tls.X25519: false, tls.CurveP256: false, tls.CurveP384: false, tls.CurveP521: false, 0: false, 0xfe00: false,
	} {
		if got := PostQuantumKeyExchange(id); got != want {
			t.Errorf("%s: %v, want %v", id, got, want)
		}
	}
}
