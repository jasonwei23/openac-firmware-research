package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"sync"
	"time"
)

//go:embed devices.html
var page string

var devicesPage = template.Must(template.New("devices").Parse(page))

// Accept complete, unfragmented IPv4 CAPWAP Discovery Request control messages.
func discovery(data []byte) bool {
	if len(data) < 16 || data[0] != 0 || data[3]&0xc0 != 0 {
		return false
	}
	header := int(data[1] >> 3) * 4
	if header < 8 || header+8 > len(data) {
		return false
	}
	control := data[header:]
	if binary.BigEndian.Uint32(control) != 1 || int(binary.BigEndian.Uint16(control[5:7])) != len(control)-5 {
		return false
	}
	hasDiscoveryType := false
	for fields := control[8:]; len(fields) > 0; {
		if len(fields) < 4 {
			return false
		}
		size := int(binary.BigEndian.Uint16(fields[2:4]))
		if size > len(fields)-4 {
			return false
		}
		if binary.BigEndian.Uint16(fields) == 20 && size == 1 {
			hasDiscoveryType = true
		}
		fields = fields[4+size:]
	}
	return hasDiscoveryType
}

type device struct {
	Address string
	Last time.Time
	Requests uint64
}

type inventory struct {
	sync.Mutex
	rows map[string]device
}

func (i *inventory) record(address string, now time.Time) {
	i.Lock()
	defer i.Unlock()
	row, known := i.rows[address]
	if !known && len(i.rows) >= 1024 {
		oldest := ""
		for key, entry := range i.rows {
			if oldest == "" || entry.Last.Before(i.rows[oldest].Last) {
				oldest = key
			}
		}
		delete(i.rows, oldest)
	}
	row.Address, row.Last = address, now
	row.Requests++
	i.rows[address] = row
}

func (i *inventory) listen(conn *net.UDPConn) error {
	buf := make([]byte, 65535)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if discovery(buf[:n]) {
			i.record(peer.IP.String(), time.Now())
		}
	}
}

func (i *inventory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w,r)
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow","GET, HEAD")
		http.Error(w,"Method not allowed",405)
		return
	}
	i.Lock()
	rows := make([]device,0,len(i.rows))
	for _, row := range i.rows {
		rows = append(rows,row)
	}
	i.Unlock()
	sort.Slice(rows,func(a,b int) bool { return rows[a].Last.After(rows[b].Last) })
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	w.Header().Set("Cache-Control","no-store")
	if err := devicesPage.Execute(w,rows); err != nil {
		log.Print(err)
	}
}

func run() error {
	udp, err := net.ListenUDP("udp4",&net.UDPAddr{Port:5246})
	if err != nil { return fmt.Errorf("UDP 5246: %w",err) }
	defer udp.Close()
	web, err := net.Listen("tcp4","127.0.0.1:0")
	if err != nil { return err }
	defer web.Close()
	url := "http://"+web.Addr().String()+"/"
	fmt.Println("OpenAC Web:",url)
	fmt.Println("Listening for AP Discovery on UDP 5246. Keep this window open.")
	list := &inventory{rows:make(map[string]device)}
	errs := make(chan error,2)
	go func(){ errs <- list.listen(udp) }()
	server := &http.Server{Handler:list, ReadHeaderTimeout:5*time.Second, WriteTimeout:10*time.Second}
	go func(){ errs <- server.Serve(web) }()
	if runtime.GOOS == "windows" {
		go func(){ if err := exec.Command("rundll32.exe","url.dll,FileProtocolHandler",url).Run(); err != nil { log.Print(err) } }()
	}
	return <-errs
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr,err)
		fmt.Println("Press Enter to exit.")
		fmt.Scanln()
		os.Exit(1)
	}
}
