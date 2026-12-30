package bencode

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

// Encode encodes a Go value into canonical Bencode format.
// Supported types:
//   - int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64
//   - []byte, string
//   - []interface{}, [][]byte, []string, []map[string]interface{}
//   - map[string]interface{}
func Encode(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MustEncode encodes v or panics on error.
func MustEncode(v interface{}) []byte {
	b, err := Encode(v)
	if err != nil {
		panic(err)
	}
	return b
}

func encodeValue(buf *bytes.Buffer, v interface{}) error {
	switch val := v.(type) {
	case nil:
		return errors.New("bencode: cannot encode nil")
	case int:
		writeInt(buf, int64(val))
	case int8:
		writeInt(buf, int64(val))
	case int16:
		writeInt(buf, int64(val))
	case int32:
		writeInt(buf, int64(val))
	case int64:
		writeInt(buf, val)
	case uint:
		writeUint(buf, uint64(val))
	case uint8:
		writeUint(buf, uint64(val))
	case uint16:
		writeUint(buf, uint64(val))
	case uint32:
		writeUint(buf, uint64(val))
	case uint64:
		writeUint(buf, val)
	case bool:
		if val {
			writeInt(buf, 1)
		} else {
			writeInt(buf, 0)
		}
	case string:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.WriteString(val)
	case []byte:
		buf.WriteString(strconv.Itoa(len(val)))
		buf.WriteByte(':')
		buf.Write(val)
	case []interface{}:
		buf.WriteByte('l')
		for _, elem := range val {
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case [][]byte:
		buf.WriteByte('l')
		for _, elem := range val {
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case []string:
		buf.WriteByte('l')
		for _, elem := range val {
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case []map[string]interface{}:
		buf.WriteByte('l')
		for _, elem := range val {
			if err := encodeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	case map[string]interface{}:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		// Canonical lexicographical byte order.
		sort.Strings(keys)
		buf.WriteByte('d')
		for _, k := range keys {
			buf.WriteString(strconv.Itoa(len(k)))
			buf.WriteByte(':')
			buf.WriteString(k)
			if err := encodeValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('e')
	default:
		return fmt.Errorf("bencode: unsupported type %T", v)
	}
	return nil
}

func writeInt(buf *bytes.Buffer, n int64) {
	buf.WriteByte('i')
	buf.WriteString(strconv.FormatInt(n, 10))
	buf.WriteByte('e')
}

func writeUint(buf *bytes.Buffer, n uint64) {
	buf.WriteByte('i')
	buf.WriteString(strconv.FormatUint(n, 10))
	buf.WriteByte('e')
}

// Decode decodes a single Bencoded value from data.
// Integers decode to int64, byte strings to []byte, lists to []interface{},
// and dictionaries to map[string]interface{}.
func Decode(data []byte) (interface{}, error) {
	if len(data) == 0 {
		return nil, errors.New("bencode: empty input")
	}
	val, _, err := decodeAt(data, 0)
	if err != nil {
		return nil, err
	}
	return val, nil
}

// DecodeExact decodes a Bencoded value and returns an error if trailing bytes remain.
func DecodeExact(data []byte) (interface{}, error) {
	if len(data) == 0 {
		return nil, errors.New("bencode: empty input")
	}
	val, next, err := decodeAt(data, 0)
	if err != nil {
		return nil, err
	}
	if next != len(data) {
		return nil, fmt.Errorf("bencode: trailing %d bytes", len(data)-next)
	}
	return val, nil
}

// DecodeDict decodes data as a Bencoded dictionary.
func DecodeDict(data []byte) (map[string]interface{}, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("bencode: expected dict, got %T", v)
	}
	return m, nil
}

func decodeAt(data []byte, pos int) (interface{}, int, error) {
	if pos >= len(data) {
		return nil, pos, errors.New("bencode: unexpected EOF")
	}
	switch data[pos] {
	case 'i':
		end := bytes.IndexByte(data[pos+1:], 'e')
		if end < 0 {
			return nil, pos, errors.New("bencode: unterminated integer")
		}
		numStr := string(data[pos+1 : pos+1+end])
		if len(numStr) == 0 {
			return nil, pos, errors.New("bencode: empty integer")
		}
		if numStr == "-0" || (len(numStr) > 1 && numStr[0] == '0') || (len(numStr) > 2 && numStr[0] == '-' && numStr[1] == '0') {
			return nil, pos, fmt.Errorf("bencode: invalid integer encoding %q", numStr)
		}
		n, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return nil, pos, fmt.Errorf("bencode: invalid integer %q: %w", numStr, err)
		}
		return n, pos + 1 + end + 1, nil
	case 'l':
		pos++
		var list []interface{}
		for {
			if pos >= len(data) {
				return nil, pos, errors.New("bencode: unterminated list")
			}
			if data[pos] == 'e' {
				return list, pos + 1, nil
			}
			elem, next, err := decodeAt(data, pos)
			if err != nil {
				return nil, pos, err
			}
			list = append(list, elem)
			pos = next
		}
	case 'd':
		pos++
		dict := make(map[string]interface{})
		for {
			if pos >= len(data) {
				return nil, pos, errors.New("bencode: unterminated dict")
			}
			if data[pos] == 'e' {
				return dict, pos + 1, nil
			}
			keyBytes, next, err := decodeBytes(data, pos)
			if err != nil {
				return nil, pos, err
			}
			val, next2, err := decodeAt(data, next)
			if err != nil {
				return nil, next, err
			}
			dict[string(keyBytes)] = val
			pos = next2
		}
	default:
		if data[pos] >= '0' && data[pos] <= '9' {
			return decodeBytes(data, pos)
		}
		return nil, pos, fmt.Errorf("bencode: unexpected token %q at %d", data[pos], pos)
	}
}

func decodeBytes(data []byte, pos int) ([]byte, int, error) {
	colon := bytes.IndexByte(data[pos:], ':')
	if colon < 0 {
		return nil, pos, errors.New("bencode: missing colon in byte string")
	}
	lenStr := string(data[pos : pos+colon])
	if len(lenStr) == 0 || (len(lenStr) > 1 && lenStr[0] == '0') {
		return nil, pos, fmt.Errorf("bencode: invalid string length %q", lenStr)
	}
	n, err := strconv.Atoi(lenStr)
	if err != nil || n < 0 {
		return nil, pos, fmt.Errorf("bencode: invalid string length %q", lenStr)
	}
	start := pos + colon + 1
	end := start + n
	if end > len(data) {
		return nil, pos, errors.New("bencode: byte string truncated")
	}
	out := make([]byte, n)
	copy(out, data[start:end])
	return out, end, nil
}

// Helper getters for decoded bencode dicts.

func GetBytes(d map[string]interface{}, key string) ([]byte, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	b, ok := v.([]byte)
	return b, ok
}

func GetString(d map[string]interface{}, key string) (string, bool) {
	b, ok := GetBytes(d, key)
	if !ok {
		return "", false
	}
	return string(b), true
}

func GetInt(d map[string]interface{}, key string) (int64, bool) {
	v, ok := d[key]
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	return n, ok
}

func GetDict(d map[string]interface{}, key string) (map[string]interface{}, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	m, ok := v.(map[string]interface{})
	return m, ok
}

func GetList(d map[string]interface{}, key string) ([]interface{}, bool) {
	v, ok := d[key]
	if !ok {
		return nil, false
	}
	l, ok := v.([]interface{})
	return l, ok
}
