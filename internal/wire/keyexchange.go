package wire

import "crypto/tls"

// The tunnel's TLS key exchange is post-quantum when both ends allow it (ADR-0226): Go negotiates X25519MLKEM768 by
// default since Go 1.24, so Vördr sets no CurvePreferences. Hub and agent report the exchange a connection settled on
// as a fact instead of assuming it.

// PostQuantumKeyExchange reports whether a negotiated TLS key exchange is one of the post-quantum ones (ML-KEM, alone or
// next to an elliptic curve). A recording of such a session cannot be read later with a quantum computer.
func PostQuantumKeyExchange(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}
