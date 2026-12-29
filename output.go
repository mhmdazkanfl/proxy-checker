package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

type outputWriter struct {
	format string
	bw     *bufio.Writer
	cw     *csv.Writer
	je     *json.Encoder
	buf    []byte
	rec    []string
}

func newOutputWriter(format string, w io.Writer) *outputWriter {
	o := &outputWriter{format: format, bw: bufio.NewWriterSize(w, 64*1024)}
	switch format {
	case "jsonl":
		o.je = json.NewEncoder(o.bw)
	case "csv":
		o.cw = csv.NewWriter(o.bw)
		o.rec = make([]string, 18)
		_ = o.cw.Write([]string{
			"line", "alive", "condition", "proxy", "scheme", "host", "port",
			"latency_ms", "exit_ip", "target", "error",
			"country", "country_code", "city", "asn", "org", "ip_type", "geo_error",
		})
	}
	return o
}

func (o *outputWriter) write(r Result) error {
	switch o.format {
	case "jsonl":
		return o.je.Encode(r)
	case "csv":
		rec := o.rec
		rec[0] = strconv.Itoa(r.Line)
		rec[1] = strconv.FormatBool(r.Alive)
		rec[2] = r.Condition
		rec[3] = r.Proxy
		rec[4] = r.Scheme
		rec[5] = r.Host
		rec[6] = itoaNonZero(r.Port)
		rec[7] = strconv.FormatInt(r.LatencyMS, 10)
		rec[8] = r.ExitIP
		rec[9] = r.Target
		rec[10] = r.Error
		rec[11] = r.Country
		rec[12] = r.CountryCode
		rec[13] = r.City
		rec[14] = itoaNonZero(r.ASN)
		rec[15] = r.Org
		rec[16] = r.IPType
		rec[17] = r.GeoError
		if err := o.cw.Write(rec); err != nil {
			return err
		}
		return o.cw.Error()
	default:
		return o.writeText(r)
	}
}

func itoaNonZero(n int) string {
	if n > 0 {
		return strconv.Itoa(n)
	}
	return ""
}

func (o *outputWriter) writeText(r Result) error {
	b := o.buf[:0]
	switch {
	case r.Condition == cInvalid:
		b = append(b, "INVALID line="...)
		b = strconv.AppendInt(b, int64(r.Line), 10)
		b = append(b, " error="...)
		b = strconv.AppendQuote(b, singleLine(r.Error))
	case r.Alive:
		b = append(b, "ALIVE proxy="...)
		b = append(b, r.Proxy...)
		b = append(b, " latency="...)
		b = strconv.AppendInt(b, r.LatencyMS, 10)
		b = append(b, "ms"...)
		b = appendKV(b, "exit_ip", r.ExitIP, false)
		b = appendKV(b, "country", r.Country, true)
		b = appendKV(b, "country_code", r.CountryCode, false)
		b = appendKV(b, "city", r.City, true)
		b = appendKV(b, "ip_type", r.IPType, false)
		if r.ASN > 0 {
			b = append(b, " asn=AS"...)
			b = strconv.AppendInt(b, int64(r.ASN), 10)
		}
		b = appendKV(b, "org", r.Org, true)
		if r.GeoError != "" {
			b = append(b, " geo_error="...)
			b = strconv.AppendQuote(b, singleLine(r.GeoError))
		}
		b = appendKV(b, "target", r.Target, false)
	default:
		b = append(b, "DEAD proxy="...)
		b = append(b, r.Proxy...)
		b = append(b, " condition="...)
		b = append(b, r.Condition...)
		b = append(b, " latency="...)
		b = strconv.AppendInt(b, r.LatencyMS, 10)
		b = append(b, "ms"...)
		b = appendKV(b, "target", r.Target, false)
		if r.Error != "" {
			b = append(b, " error="...)
			b = strconv.AppendQuote(b, singleLine(r.Error))
		}
	}
	b = append(b, '\n')
	o.buf = b
	_, err := o.bw.Write(b)
	return err
}

func appendKV(b []byte, key, val string, text bool) []byte {
	if val == "" {
		return b
	}
	b = append(b, ' ')
	b = append(b, key...)
	b = append(b, '=')
	if !text {
		return append(b, val...)
	}
	s := singleLine(val)
	if s == "" || strings.ContainsAny(s, " \t\"\\=") {
		return strconv.AppendQuote(b, s)
	}
	return append(b, s...)
}

func (o *outputWriter) flush() error {
	if o.cw != nil {
		o.cw.Flush()
		if err := o.cw.Error(); err != nil {
			return err
		}
	}
	return o.bw.Flush()
}

var lineReplacer = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ")

func singleLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\t") {
		return s
	}
	return lineReplacer.Replace(s)
}
