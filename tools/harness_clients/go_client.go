// Capture-harness driver for Go's net/http, default client, default settings.
//
// Usage: go run go_client.go URL OUTDIR N
// Writes each response body to OUTDIR/<i>.json and prints
// {"version": ..., "runtime": ...} on stdout.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

func main() {
	url, outdir := os.Args[1], os.Args[2]
	n, _ := strconv.Atoi(os.Args[3])
	for i := 1; i <= n; i++ {
		resp, err := http.Get(url)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		os.WriteFile(filepath.Join(outdir, fmt.Sprintf("%d.json", i)), body, 0o600)
	}
	v := runtime.Version()
	out, _ := json.Marshal(map[string]string{"version": v, "runtime": v})
	fmt.Println(string(out))
}
