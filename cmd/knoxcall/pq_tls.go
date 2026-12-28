//go:build go1.24

// The CLI offers the hybrid post-quantum key exchange X25519MLKEM768 on every
// TLS connection it makes (pqc-readiness plan item Q12). It carries refresh
// tokens and access tokens, and a classical-only handshake recorded today can
// be decrypted once a quantum computer exists.
//
// The //go:debug line below is the whole mechanism. The CLI's HTTP client
// sets no tls.Config (see newApp), so the groups it offers are crypto/tls's
// default, and that default follows GODEBUG tlsmlkem. go.mod says go 1.23,
// which on its own compiles tlsmlkem=0 into the binary: classical X25519 only.
//
// Why a //go:debug line in package main, and not something else:
//   - A go.mod `godebug tlsmlkem=1` line does not reach users. It applies only
//     when this module is the main module, and `go install
//     github.com/knoxcall/sdk-go/cmd/knoxcall@latest`, the only way the CLI
//     is published, builds with no main module of its own. A go.mod line
//     would turn ML-KEM on for checkout builds and tests and leave every
//     installed CLI classical. A //go:debug line in package main is read on
//     both paths.
//   - Raising go.mod's go line to 1.24 would also work, but it changes every
//     GODEBUG default between 1.23 and 1.24 for the CLI and raises the
//     minimum go line of every module that imports this SDK. A //go:debug
//     line is valid only in package main, so library consumers' builds are
//     untouched: they keep their own main module's default.
//   - The go1.24 build constraint keeps the line away from older toolchains.
//     tlsmlkem first exists in Go 1.24, and the go command treats a //go:debug
//     line naming a setting it does not know as an invalid program, so without
//     the constraint a Go 1.23 toolchain could not build the CLI at all.
//     Go 1.23 cannot negotiate X25519MLKEM768 in any case.
//
// GODEBUG=tlsmlkem=0 in the environment still turns it off at run time, for a
// server or middlebox that mishandles the larger ClientHello.
//
// Pinned by pq_tls_test.go: a whole CLI session against a server that accepts
// only X25519MLKEM768, and the DefaultGODEBUG of the binary `go install
// ...@version` builds.

//go:debug tlsmlkem=1

package main
