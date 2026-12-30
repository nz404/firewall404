package web

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"

	"firewall404/internal/firewall"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

func (s *Server) wireGuard(op string, req firewall.WGRequest) (any, error) {
	r, err := s.fw.Call(firewall.Request{Op: op, WG: &req})
	if err != nil {
		return nil, unavailable(err)
	}
	switch op {
	case "wg/new":
		return object{"key": r.WGPublic}, nil
	case "wg/status":
		return object{"stats": r.WGStats}, nil
	case "wg/client":
		if r.WGClient == "" {
			return nil, errors.New("missing client profile")
		}
		code, err := qr.Encode(r.WGClient, qr.M, qr.Auto)
		if err != nil {
			return nil, errors.New("cannot encode client profile")
		}
		const scale = 6
		size := code.Bounds().Dx() * scale
		symbol, err := barcode.Scale(code, size, size)
		if err != nil {
			return nil, errors.New("cannot scale QR")
		}
		const pad = 4 * scale
		pic := image.NewGray(image.Rect(0, 0, size+2*pad, size+2*pad))
		draw.Draw(pic, pic.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
		draw.Draw(pic, pic.Bounds().Inset(pad), symbol, image.Point{}, draw.Src)
		var buf bytes.Buffer
		if err = png.Encode(&buf, pic); err != nil {
			return nil, err
		}
		return object{"profile": r.WGClient, "qr": base64.StdEncoding.EncodeToString(buf.Bytes())}, nil
	}
	return nil, denied
}
