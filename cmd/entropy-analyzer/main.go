package main

import (
"fmt"
"log"

"github.com/CyberProjects341/zeroguard-mesh-security/internal/entropy"
)

func main() {
analyzer := entropy.New(7.2, ".")
blob := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xed\x9d\x41\x0e\xc2\x30\x10\x85\xef\x7e\xfa\x11\x5c\x89\x33\x12\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x12\x34\x56\x78\x90\xab\xcd\xef")
rec, err := analyzer.AnalyzePayload("192.168.1.105", blob)
if err != nil {
log.Fatal(err)
}
fmt.Printf("[*] Peer %s entropy=%.2f action=%s\n", rec.SourcePeer, rec.ShannonEntropy, rec.ActionTaken)
}