package main

import (
	"os"

	"github.com/eliminyro/secretctl/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
