package scanner

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunMongoEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 27017) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] mongodb: %s:27017\n", sr.IP)
		}
		sr.MongoDB = enumerateMongo(sr.IP, verbose)
	}
	return nil
}

func enumerateMongo(ip string, verbose bool) *output.MongoResult {
	mr := &output.MongoResult{
		BuildInfo: make(map[string]interface{}),
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "27017"), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] mongodb connect error for %s: %v\n", ip, err)
		}
		return mr
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	result := sendMongoQuery(conn, "admin", "isMaster")
	if result != nil {
		if isMaster, ok := result["ismaster"].(bool); ok && isMaster || result["ismaster"] == nil {
			mr.AuthEnabled = !isMaster
		}
	}

	result = sendMongoQuery(conn, "admin", "buildInfo")
	if result != nil {
		if v, ok := result["version"].(string); ok {
			mr.Version = v
		}
		mr.BuildInfo = result
	}

	return mr
}

func sendMongoQuery(conn net.Conn, db, cmd string) map[string]interface{} {
	doc := buildMongoQuery(db, cmd)
	if _, err := conn.Write(doc); err != nil {
		return nil
	}

	rd := bufio.NewReader(conn)
	respHeader := make([]byte, 16)
	if _, err := rd.Read(respHeader); err != nil {
		return nil
	}

	respLen := int(binary.LittleEndian.Uint32(respHeader[0:4]))
	if respLen < 36 || respLen > 16*1024*1024 {
		return nil
	}

	body := make([]byte, respLen-16)
	if _, err := rd.Read(body); err != nil {
		return nil
	}

	return parseMongoBSON(body)
}

func buildMongoQuery(db, cmd string) []byte {
	q := buildBSONDoc(map[string]interface{}{cmd: 1})
	namespace := db + ".$cmd"

	header := make([]byte, 16)
	msgLen := 16 + len(namespace) + 1 + len(q)
	binary.LittleEndian.PutUint32(header[0:4], uint32(msgLen))
	binary.LittleEndian.PutUint32(header[4:8], 1)
	binary.LittleEndian.PutUint32(header[8:12], 0)
	binary.LittleEndian.PutUint32(header[12:16], 2004)

	msg := header
	msg = append(msg, []byte(namespace)...)
	msg = append(msg, 0x00)
	msg = append(msg, q...)
	return msg
}

func buildBSONDoc(doc map[string]interface{}) []byte {
	var buf []byte
	for k, v := range doc {
		buf = append(buf, bsonType(v))
		buf = append(buf, []byte(k)...)
		buf = append(buf, 0x00)
		buf = append(buf, bsonValue(v)...)
	}
	buf = append(buf, 0x00)

	result := make([]byte, 4)
	binary.LittleEndian.PutUint32(result, uint32(4+len(buf)))
	result = append(result, buf...)
	return result
}

func bsonType(v interface{}) byte {
	switch v.(type) {
	case int:
		return 0x10
	case float64:
		return 0x01
	case string:
		return 0x02
	default:
		return 0x01
	}
}

func bsonValue(v interface{}) []byte {
	switch val := v.(type) {
	case int:
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(val))
		return b
	case float64:
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(val))
		return b
	case string:
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(len(val)+1))
		b = append(b, []byte(val)...)
		b = append(b, 0x00)
		return b
	}
	return nil
}

func parseMongoBSON(data []byte) map[string]interface{} {
	result := make(map[string]interface{})
	if len(data) < 4 {
		return result
	}
	pos := 0
	for pos < len(data)-1 {
		if data[pos] == 0x00 {
			break
		}
		typ := data[pos]
		pos++
		end := pos
		for end < len(data) && data[end] != 0x00 {
			end++
		}
		key := string(data[pos:end])
		pos = end + 1

		switch typ {
		case 0x01:
			if pos+8 <= len(data) {
				bits := binary.LittleEndian.Uint64(data[pos : pos+8])
				result[key] = float64(bits)
				pos += 8
			}
		case 0x02:
			if pos+4 <= len(data) {
				slen := int(binary.LittleEndian.Uint32(data[pos : pos+4]))
				pos += 4
				if pos+slen-1 <= len(data) {
					result[key] = string(data[pos : pos+slen-1])
					pos += slen
				}
			}
		case 0x10:
			if pos+4 <= len(data) {
				result[key] = int(binary.LittleEndian.Uint32(data[pos : pos+4]))
				pos += 4
			}
		case 0x08:
			if pos+1 <= len(data) {
				result[key] = data[pos] != 0x00
				pos++
			}
		default:
			pos++
		}
	}
	return result
}
