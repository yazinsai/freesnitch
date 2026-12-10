package main

import (
	"os"

	"github.com/isaaclins/freesnitch/linux/internal/cli"
)

func main() {
	runner := cli.NewRunner()
	code := runner.Run(os.Args[1:])
	os.Exit(int(code))
}
