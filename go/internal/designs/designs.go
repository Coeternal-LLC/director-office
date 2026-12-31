// Package designs holds the company's own artwork, built into the office: the only images any
// print-on-demand toolset will print. The office serves them at /designs/<name>.png, so a printer
// that fetches files by URL gets exactly these bytes; each is named in the log by its SHA-256.
package designs

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

//go:embed *.png
var files embed.FS

// Names lists the designs, sorted.
func Names() []string {
	ents, _ := files.ReadDir(".")
	var out []string
	for _, e := range ents {
		out = append(out, strings.TrimSuffix(e.Name(), ".png"))
	}
	sort.Strings(out)
	return out
}

// PNG returns a design's bytes, refusing any name that is not one of Names.
func PNG(name string) ([]byte, error) {
	if name == "" || strings.ContainsAny(name, "/.\\") {
		return nil, fmt.Errorf("design %q is not one of %v", name, Names())
	}
	b, err := files.ReadFile(name + ".png")
	if err != nil {
		return nil, fmt.Errorf("design %q is not one of %v", name, Names())
	}
	return b, nil
}

// SHA256 is the hex digest of a design's bytes.
func SHA256(name string) (string, error) {
	b, err := PNG(name)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// DataURL is a design as a data: URL, for services that take the image inline.
func DataURL(name string) (string, error) {
	b, err := PNG(name)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(b), nil
}
