package manifest

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// PyMetadata is the part of a dist-info METADATA file that matters here.
type PyMetadata struct {
	Name              string
	Version           string
	License           string
	LicenseExpression string
	LicenseFiles      []string
	Classifiers       []string
	Requires          []string // names of unconditional Requires-Dist entries
}

// ParseMetadata reads the header block of a core metadata file. Requires-
// Dist entries that only apply to an extra are left out.
func ParseMetadata(r io.Reader) (*PyMetadata, error) {
	m := &PyMetadata{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	key, val := "", ""
	flush := func() {
		if key == "" {
			return
		}
		v := strings.TrimSpace(val)
		switch strings.ToLower(key) {
		case "name":
			m.Name = v
		case "version":
			m.Version = v
		case "license":
			m.License = v
		case "license-expression":
			m.LicenseExpression = v
		case "license-file":
			m.LicenseFiles = append(m.LicenseFiles, v)
		case "classifier":
			m.Classifiers = append(m.Classifiers, v)
		case "requires-dist":
			spec, marker, _ := strings.Cut(v, ";")
			if strings.Contains(marker, "extra") {
				break
			}
			if mm := reqName.FindStringSubmatch(strings.TrimSpace(spec)); mm != nil {
				m.Requires = append(m.Requires, mm[1])
			}
		}
		key, val = "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // the body (long description) follows
		}
		if line[0] == ' ' || line[0] == '\t' {
			val += "\n" + strings.TrimSpace(line)
			continue
		}
		flush()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("METADATA: cannot read line %q", line)
		}
		key, val = k, v
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return m, nil
}
