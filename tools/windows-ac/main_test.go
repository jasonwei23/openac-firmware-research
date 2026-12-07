package main

import (
	"bytes"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryToWeb(t *testing.T) {
	request := []byte{0,16,0,0,0,0,0,0,0,0,0,1,22,0,8,0,0,20,0,1,1}
	for _, bad := range [][]byte{request[:20], append(bytes.Clone(request),0), {1,0,0,0}} {
		if discovery(bad) { t.Fatal("invalid request accepted") }
	}
	i := &inventory{rows:make(map[string]device)}
	listener,err := net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	go i.listen(listener)
	client,err := net.DialUDP("udp4",nil,listener.LocalAddr().(*net.UDPAddr))
	if err != nil { t.Fatal(err) }
	defer client.Close()
	if _,err := client.Write(request); err != nil { t.Fatal(err) }
	for deadline := time.Now().Add(3*time.Second); time.Now().Before(deadline); {
		w := httptest.NewRecorder()
		i.ServeHTTP(w,httptest.NewRequest("GET","/",nil))
		if w.Code == 200 && strings.Contains(w.Body.String(),"<td>127.0.0.1</td>") { return }
		time.Sleep(10*time.Millisecond)
	}
	t.Fatal("received request missing from Web inventory")
}
