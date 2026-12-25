package main

import (
	"os"

	"riglink/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
