package check

import (
	"math/rand"
	"testing"
)

// Parsers that read bytes from servers we don't control must never panic:
// a panic in a check goroutine used to take the whole API down. These inputs
// reproduce the crashes found in the December 2026 audit, followed by random
// input biased toward length and varint bytes.
func TestParsersNeverPanic(t *testing.T) {
	sk, _ := initialKeys([]byte{1, 2, 3, 4, 5, 6, 7, 8}, true)
	parsers := map[string]func([]byte){
		"openDatagram":        func(b []byte) { openDatagram(b, sk, &cryptoStream{}) },
		"serverHelloGroup":    func(b []byte) { serverHelloGroup(b) },
		"negotiatedGroup":     func(b []byte) { negotiatedGroup(b) },
		"parseFrames":         func(b []byte) { parseFrames(b, &cryptoStream{}) },
		"parseIKEReply":       func(b []byte) { parseIKEReply(b, []byte{1, 2, 3, 4, 5, 6, 7, 8}) },
		"parseAnswers":        func(b []byte) { parseAnswers(b, 0, typeDNSKEY) },
		"parseCAA":            func(b []byte) { parseCAA(b) },
		"txtJoin":             func(b []byte) { txtJoin(b) },
		"parseDKIM":           func(b []byte) { parseDKIM("s", string(b)) },
		"ParsePGP":            func(b []byte) { ParsePGP(b, "x") },
		"describePGPKey":      func(b []byte) { describePGPKey(b) },
		"pgpPacket":           func(b []byte) { pgpPacket(b) },
		"ParseAuthorizedKeys": func(b []byte) { ParseAuthorizedKeys(string(b), "x") },
		"dnskeyRSABits":       func(b []byte) { dnskeyRSABits(b) },
		"describeSSHKey":      func(b []byte) { describeSSHKey("ssh-rsa", b) },
		"issuerLabel":         func(b []byte) { issuerLabel(string(b)) },
		"CheckChain":          func(b []byte) { (&Checker{}).CheckChain(string(b)) },
	}
	known := map[string][][]byte{
		// token length claims far more than the packet holds
		"openDatagram": {
			{0xc0, 0, 0, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			// packet length 0: decrypt slice would run backwards
			append([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 0}, make([]byte, 40)...),
		},
		"ParseAuthorizedKeys": {[]byte("option1 option2\n"), []byte("ssh-rsa\n"), []byte("a b c d\n")},
		"dnskeyRSABits":       {{0x1b, 0x04, 0xbb, 0xff, 0x4b}, {0, 0xff, 0xff, 1}, {200}},
	}
	for name, fn := range parsers {
		try := func(b []byte) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s panicked on %x: %v", name, b, r)
				}
			}()
			fn(b)
		}
		for _, b := range known[name] {
			try(b)
		}
		rng := rand.New(rand.NewSource(7))
		n := 20000
		if name == "CheckChain" {
			n = 2000
		}
		for i := 0; i < n; i++ {
			b := make([]byte, rng.Intn(700))
			rng.Read(b)
			for j := range b {
				if rng.Intn(3) == 0 {
					b[j] = []byte{0, 1, 2, 3, 4, 6, 20, 0x40, 0x80, 0xc0, 0xff}[rng.Intn(11)]
				}
			}
			try(b)
		}
	}
}

func TestSafelyRecovers(t *testing.T) {
	if err := safely("test", func() { var m map[string]int; m["x"]++ }); err == nil {
		t.Fatal("expected an error from a recovered panic")
	}
	if err := safely("test", func() {}); err != nil {
		t.Fatal(err)
	}
}
