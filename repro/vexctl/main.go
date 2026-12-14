// Prints the effective statement for one product and vulnerability, and
// optionally the document after a parse and re-serialise round trip.
package main

import (
	"bytes"
	"fmt"
	"os"

	"github.com/openvex/go-vex/pkg/vex"
)

func effective(doc *vex.Document) string {
	s := doc.EffectiveStatement("pkg:generic/app@1.0", "CVE-2024-0001")
	if s == nil {
		return "none"
	}
	return string(s.Status)
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	doc, err := vex.Parse(data)
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s effective status: %s\n", os.Args[1], effective(doc))
	if len(os.Args) > 2 && os.Args[2] == "roundtrip" {
		var b bytes.Buffer
		if err := doc.ToJSON(&b); err != nil {
			panic(err)
		}
		doc2, err := vex.Parse(b.Bytes())
		if err != nil {
			panic(err)
		}
		fmt.Printf("document timestamp after round trip: %s\n", doc2.Timestamp.Format("2006-01-02T15:04:05.999999999Z07:00"))
		fmt.Printf("%s effective status after round trip: %s\n", os.Args[1], effective(doc2))
	}
}
