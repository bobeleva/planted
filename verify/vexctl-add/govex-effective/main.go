// Command govex-effective asks the go-vex library (the one vexctl is built
// with) which statement it considers effective for one product and one
// vulnerability in an OpenVEX document.
//
// It is built in CI against the exact go-vex version embedded in each vexctl
// binary under test (see build.sh). It does not depend on vexctl itself.
//
// Usage: govex-effective <document.json> <product> <vulnerability>
//
// Output lines (parsed by scenario.sh):
//
//	GOVEX_EXTRACT idx=<n> vuln=<id> status=<s> timestamp=<t>
//	    one line per statement, from Document.ExtractStatements(), which
//	    fills a missing statement timestamp from the document
//	GOVEX_EFFECTIVE status=<s> timestamp=<t|inherited> vuln=<id>
//	    from Document.EffectiveStatement(product, vulnerability)
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/openvex/go-vex/pkg/vex"
)

func fmtTime(t *time.Time) string {
	if t == nil {
		return "none"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: govex-effective <document.json> <product> <vulnerability>")
		os.Exit(2)
	}
	path, product, vuln := os.Args[1], os.Args[2], os.Args[3]

	doc, err := vex.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "opening %s: %v\n", path, err)
		os.Exit(1)
	}

	fmt.Printf("GOVEX_DOC timestamp=%s last_updated=%s statements=%d\n",
		fmtTime(doc.Timestamp), fmtTime(doc.LastUpdated), len(doc.Statements))

	// ExtractStatements returns deep copies with the document dates carried
	// over, so it does not disturb the order used below.
	for i, s := range doc.ExtractStatements() {
		fmt.Printf("GOVEX_EXTRACT idx=%d vuln=%s status=%s timestamp=%s\n",
			i, s.Vulnerability.Name, s.Status, fmtTime(s.Timestamp))
	}

	// EffectiveStatement sorts doc.Statements in place and returns the
	// latest matching statement.
	st := doc.EffectiveStatement(product, vuln)
	if st == nil {
		fmt.Println("GOVEX_EFFECTIVE status=none timestamp=none vuln=none")
		return
	}
	ts := "inherited"
	if st.Timestamp != nil {
		ts = fmtTime(st.Timestamp)
	}
	fmt.Printf("GOVEX_EFFECTIVE status=%s timestamp=%s vuln=%s\n", st.Status, ts, st.Vulnerability.Name)
}
