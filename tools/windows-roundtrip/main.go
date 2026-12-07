// Windows loopback check for the 32-byte TCP echo used in the firmware lab.
package main

import (
    "bytes"
    "crypto/rand"
    "crypto/sha256"
    "flag"
    "fmt"
    "io"
    "net"
    "os"
    "time"
)

func echo(listener *net.TCPListener, deadline time.Time) error {
    conn, err := listener.AcceptTCP()
    if err != nil { return err }
    defer conn.Close()
    if err := conn.SetDeadline(deadline); err != nil { return err }
    var received [32]byte
    if _, err := io.ReadFull(conn, received[:]); err != nil { return err }
    fmt.Printf("AC received %d bytes   SHA-256 %x\n", len(received), sha256.Sum256(received[:]))
    _, err = conn.Write(received[:])
    return err
}

func check() error {
    listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { return err }
    defer listener.Close()
    fmt.Println("Local TCP test:", listener.Addr(), "(simulated AC/AP)")
    deadline := time.Now().Add(5 * time.Second)
    if err := listener.SetDeadline(deadline); err != nil { return err }
    done := make(chan error, 1)
    go func(){ done <- echo(listener, deadline) }()
    dialer := net.Dialer{Deadline: deadline}
    conn, err := dialer.Dial("tcp4", listener.Addr().String())
    if err != nil { return err }
    defer conn.Close()
    if err := conn.SetDeadline(deadline); err != nil { return err }
    var challenge, reply [32]byte
    if _, err := rand.Read(challenge[:]); err != nil { return err }
    if _, err := conn.Write(challenge[:]); err != nil { return err }
    if _, err := io.ReadFull(conn, reply[:]); err != nil { return err }
    if err := <-done; err != nil { return err }
    fmt.Printf("AP received %d bytes   SHA-256 %x\n", len(reply), sha256.Sum256(reply[:]))
    if !bytes.Equal(challenge[:], reply[:]) { return fmt.Errorf("echo mismatch") }
    return nil
}

func main() {
    batch := flag.Bool("batch", false, "exit immediately after the test")
    flag.Parse()
    code := 0
    if err := check(); err != nil {
        fmt.Fprintln(os.Stderr, "FAIL:", err)
        code = 1
    } else {
        fmt.Println("PASS: AP -> AC -> AP (32 bytes verified)")
    }
    if !*batch {
        fmt.Print("Press Enter to exit.")
        fmt.Scanln()
    }
    os.Exit(code)
}
