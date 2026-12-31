package main

import (
	"os"

	"goporttunnel/internal/app"
)

func main() {
	os.Exit(app.MainClient(os.Args[1:], os.Stdout, os.Stderr))
}
