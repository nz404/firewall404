package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"time"

	"firewall404/internal/firewall"
)

const MaxRequest = 4 << 20
const MaxResponse = 36 << 20

func frame(r io.Reader, limit int) ([]byte, error) {
	data, err := bufio.NewReader(io.LimitReader(r, int64(limit)+1)).ReadBytes('\n')
	if err != nil || len(data) > limit {
		return nil, errors.New("frame tidak lengkap atau terlalu besar")
	}
	return data, nil
}

// encoding/json normally accepts duplicate keys, null scalars and case-insensitive
// field aliases. Reject them before decoding the privileged request.
func check(dec *json.Decoder, typ reflect.Type) error {
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	token, err := dec.Token()
	if err != nil || token == nil {
		return errors.New("nilai JSON tidak valid")
	}
	switch token {
	case json.Delim('{'):
		if typ.Kind() != reflect.Struct {
			return errors.New("objek tidak diizinkan")
		}
		seen := map[string]bool{}
		for dec.More() {
			raw, err := dec.Token()
			key, ok := raw.(string)
			if err != nil || !ok || seen[key] {
				return errors.New("kunci JSON duplikat")
			}
			seen[key] = true
			var field reflect.Type
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				if strings.SplitN(f.Tag.Get("json"), ",", 2)[0] == key {
					field = f.Type
					break
				}
			}
			if field == nil {
				return errors.New("kolom tidak dikenal")
			}
			if err := check(dec, field); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	case json.Delim('['):
		if typ.Kind() != reflect.Slice {
			return errors.New("array tidak diizinkan")
		}
		for i := 0; dec.More(); i++ {
			if i >= 500 {
				return errors.New("maksimum 500 rule")
			}
			if err := check(dec, typ.Elem()); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	}
	return err
}
func Decode(b []byte) (firewall.Request, error) {
	var q firewall.Request
	if len(b) > MaxRequest || !json.Valid(b) {
		return q, errors.New("JSON tidak valid")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if err := check(d, reflect.TypeOf(q)); err != nil {
		return q, err
	}
	if err := json.Unmarshal(b, &q); err != nil {
		return q, errors.New("tipe data tidak valid")
	}
	return q, nil
}

type Handler interface {
	Handle(firewall.Request) (firewall.Reply, error)
}

func serveOne(conn net.Conn, h Handler) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	data, err := frame(conn, MaxRequest)
	var res firewall.Reply
	if err == nil {
		var q firewall.Request
		if q, err = Decode(data); err == nil {
			res, err = h.Handle(q)
		}
	}
	if err != nil {
		res = firewall.Reply{Error: err.Error()}
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = json.NewEncoder(conn).Encode(res)
}

func exchange(c net.Conn, q firewall.Request) (firewall.Reply, error) {
	defer c.Close()
	var reply firewall.Reply
	timeout := 90 * time.Second
	if q.Op == "diagnostic" {
		timeout = 20 * time.Second
	}
	c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return reply, err
	}
	data, err := frame(c, MaxResponse)
	if err != nil {
		return reply, err
	}
	if err = json.Unmarshal(data, &reply); err != nil {
		return reply, err
	}
	if reply.Error != "" {
		return reply, fmt.Errorf("daemon: %s", reply.Error)
	}
	return reply, nil
}
