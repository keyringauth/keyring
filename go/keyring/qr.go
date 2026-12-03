package keyring

import (
	"strconv"
	"strings"

	"rsc.io/qr"
)

// qrSize is how many pixels across a QR code is drawn, as the PHP package
// draws an authenticator app's with BaconQrCode's RendererStyle(192, 0).
const qrSize = 192

// qrCode is text as a QR code in SVG, 192 pixels across with no margin
// and a white background, without an XML declaration, as the PHP
// package's Totp::qr() gives it to a page to put inline. It's rsc.io/qr's
// code at the lowest error correction, as BaconQrCode's writeString()
// makes it, drawn as one path of a square for each run of dark modules in
// a row, not BaconQrCode's markup.
func qrCode(text string) (string, error) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}

	var path strings.Builder
	for y := range code.Size {
		for x := 0; x < code.Size; {
			if !code.Black(x, y) {
				x++

				continue
			}
			start := x
			for x < code.Size && code.Black(x, y) {
				x++
			}
			path.WriteString("M" + strconv.Itoa(start) + " " + strconv.Itoa(y) +
				"L" + strconv.Itoa(x) + " " + strconv.Itoa(y) +
				"L" + strconv.Itoa(x) + " " + strconv.Itoa(y+1) +
				"L" + strconv.Itoa(start) + " " + strconv.Itoa(y+1) + "Z")
		}
	}

	size := strconv.Itoa(qrSize)
	scale := strconv.FormatFloat(float64(qrSize)/float64(code.Size), 'f', -1, 64)

	return `<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="` + size + `" height="` + size + `" viewBox="0 0 ` + size + ` ` + size + `">` +
		`<rect x="0" y="0" width="` + size + `" height="` + size + `" fill="#ffffff"/>` +
		`<g transform="scale(` + scale + `)"><g transform="translate(0,0)"><path fill-rule="evenodd" d="` + path.String() + `" fill="#000000"/></g></g></svg>`, nil
}

// rawURLEncode is PHP's rawurlencode(): every byte but letters, digits and
// -_.~ percent-encoded, in capitals.
func rawURLEncode(value string) string {
	const hex = "0123456789ABCDEF"

	var encoded strings.Builder
	for i := range len(value) {
		b := value[i]
		switch {
		case 'A' <= b && b <= 'Z', 'a' <= b && b <= 'z', '0' <= b && b <= '9', b == '-', b == '_', b == '.', b == '~':
			encoded.WriteByte(b)
		default:
			encoded.WriteByte('%')
			encoded.WriteByte(hex[b>>4])
			encoded.WriteByte(hex[b&15])
		}
	}

	return encoded.String()
}
