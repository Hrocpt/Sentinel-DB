package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
)

var rd *bufio.Reader
var conn *tls.Conn

func reply() string {
	h, err := rd.ReadString('\n')
	if err != nil {
		log.Fatal("mất kết nối: ", err)
	}
	h = strings.TrimRight(h, "\r\n")
	if strings.HasPrefix(h, "$") {
		n, _ := strconv.Atoi(h[1:])
		if n < 0 {
			return "(nil)"
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(rd, b); err != nil {
			log.Fatal(err)
		}
		return string(b[:n])
	}
	if strings.HasPrefix(h, "*") {
		n, _ := strconv.Atoi(h[1:])
		out := []string{}
		for i := 0; i < n; i++ {
			out = append(out, reply())
		}
		return strings.Join(out, "\n")
	}
	return h
}

func send(args ...string) string {
	s := fmt.Sprintf("*%d\r\n", len(args))
	for _, a := range args {
		s += fmt.Sprintf("$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := conn.Write([]byte(s)); err != nil {
		log.Fatal(err)
	}
	return reply()
}

func main() {
	if len(os.Args) != 5 {
		log.Fatal("dùng: client <máy> <cổng> <cert.pem> <người-dùng>")
	}
	pem, err := os.ReadFile(os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	conn, err = tls.Dial("tcp", net.JoinHostPort(os.Args[1], os.Args[2]), &tls.Config{RootCAs: pool})
	if err != nil {
		log.Fatal(err)
	}
	rd = bufio.NewReader(conn)
	if r := send("AUTH", os.Args[4], os.Getenv("SENTINEL_LOGIN_PASSWORD")); r != "+OK" {
		log.Fatal(r)
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if f := strings.Fields(in.Text()); len(f) > 0 {
			fmt.Println(send(f...))
		}
	}
}
