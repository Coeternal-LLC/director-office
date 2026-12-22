package scitt

// The part of CBOR (RFC 8949) that COSE needs: integers, byte and text strings, arrays, maps with
// integer keys, tag 18, null. Encoding is deterministic (section 4.2.1). Decoding accepts only
// that encoding, so one statement has one form and its hash names it.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
)

// Values: int64, []byte, string, []any, map[int64]any, nil, Tagged, Raw (already encoded).
type (
	Tagged struct {
		Tag   uint64
		Value any
	}
	Raw []byte
)

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= math.MaxUint8:
		return []byte{major<<5 | 24, byte(n)}
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func encodeInt(v int64) []byte {
	if v < 0 {
		return head(1, uint64(-(v + 1)))
	}
	return head(0, uint64(v))
}

// Encode panics on a type it does not know: callers pass only the types above.
func Encode(v any) []byte {
	switch x := v.(type) {
	case nil:
		return []byte{0xf6}
	case int:
		return encodeInt(int64(x))
	case int64:
		return encodeInt(x)
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case Raw:
		return x
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, Encode(e)...)
		}
		return out
	case map[int64]any:
		type pair struct{ k, v []byte }
		ps := make([]pair, 0, len(x))
		for k, e := range x {
			ps = append(ps, pair{encodeInt(k), Encode(e)})
		}
		sort.Slice(ps, func(i, j int) bool { return bytes.Compare(ps[i].k, ps[j].k) < 0 })
		out := head(5, uint64(len(x)))
		for _, p := range ps {
			out = append(append(out, p.k...), p.v...)
		}
		return out
	case Tagged:
		return append(head(6, x.Tag), Encode(x.Value)...)
	}
	panic(fmt.Sprintf("scitt: cannot encode %T", v))
}

const maxDepth = 16

// Decode reads exactly one value and refuses anything Encode would have written differently.
func Decode(b []byte) (any, error) {
	v, rest, err := decode(b, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("cbor: trailing bytes")
	}
	if !bytes.Equal(Encode(v), b) {
		return nil, errors.New("cbor: not in deterministic form")
	}
	return v, nil
}

func decode(b []byte, depth int) (any, []byte, error) {
	short := errors.New("cbor: cut short")
	if len(b) == 0 {
		return nil, nil, short
	}
	if depth > maxDepth {
		return nil, nil, errors.New("cbor: nested too deeply")
	}
	major, info := b[0]>>5, b[0]&31
	if b[0] == 0xf6 {
		return nil, b[1:], nil
	}
	b = b[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if len(b) < size {
			return nil, nil, short
		}
		for _, c := range b[:size] {
			n = n<<8 | uint64(c)
		}
		b = b[size:]
	default:
		return nil, nil, errors.New("cbor: indefinite lengths are not deterministic")
	}
	switch major {
	case 0, 1:
		if n > math.MaxInt64 {
			return nil, nil, errors.New("cbor: integer out of range")
		}
		if major == 1 {
			return -int64(n) - 1, b, nil
		}
		return int64(n), b, nil
	case 2, 3:
		if n > uint64(len(b)) {
			return nil, nil, short
		}
		if major == 3 {
			return string(b[:n]), b[n:], nil
		}
		return bytes.Clone(b[:n]), b[n:], nil
	case 4:
		if n > uint64(len(b)) {
			return nil, nil, short
		}
		out := make([]any, 0, n)
		for range n {
			v, rest, err := decode(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			out, b = append(out, v), rest
		}
		return out, b, nil
	case 5:
		if n > uint64(len(b)) {
			return nil, nil, short
		}
		out := make(map[int64]any, n)
		for range n {
			k, rest, err := decode(b, depth+1)
			if err != nil {
				return nil, nil, err
			}
			ki, ok := k.(int64)
			if !ok {
				return nil, nil, errors.New("cbor: map key is not an integer")
			}
			v, rest, err := decode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			if _, dup := out[ki]; dup {
				return nil, nil, errors.New("cbor: duplicate map key")
			}
			out[ki], b = v, rest
		}
		return out, b, nil
	case 6:
		v, rest, err := decode(b, depth+1)
		return Tagged{n, v}, rest, err
	}
	return nil, nil, errors.New("cbor: unsupported value")
}
