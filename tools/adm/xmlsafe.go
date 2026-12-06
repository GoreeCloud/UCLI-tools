package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
)

const xmlMax = 1 << 20

// Bound bytes, depth and tokens before unmarshalling untrusted metadata.
// Go's standard XML parser does not resolve external entities.
func boundedXML(r io.Reader, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, xmlMax+1))
	if err != nil || len(b) > xmlMax {
		return errors.New("XML input exceeds limit or cannot be read")
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	depth, tokens, roots := 0, 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("invalid XML")
		}
		tokens++
		if tokens > 50000 {
			return errors.New("XML token limit exceeded")
		}
		switch x := t.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			if depth > 32 || len(x.Attr) > 64 {
				return errors.New("XML nesting or attribute limit exceeded")
			}
		case xml.EndElement:
			depth--
		case xml.Directive:
			return errors.New("XML directives are not supported")
		case xml.ProcInst:
			if x.Target != "xml" || tokens != 1 {
				return errors.New("XML processing instruction refused")
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(x)) != 0 {
				return errors.New("unexpected XML text")
			}
		}
	}
	if depth != 0 || roots != 1 {
		return errors.New("XML must contain one root")
	}
	if err := xml.Unmarshal(b, v); err != nil {
		return errors.New("invalid XML document")
	}
	return nil
}
