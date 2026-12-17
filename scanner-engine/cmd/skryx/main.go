package main

import (
	"os"

	"skryx/scanner/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args))
}
