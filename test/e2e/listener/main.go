// Comando listener aceita conexões TCP na porta dada e responde "alcancado".
package main

import (
	"fmt"
	"log"
	"net"
	"os"
)

func main() {
	server, err := net.Listen("tcp", ":"+os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	for {
		connection, err := server.Accept()
		if err != nil {
			log.Fatal(err)
		}
		_, _ = fmt.Fprintln(connection, "alcancado")
		_ = connection.Close()
	}
}
