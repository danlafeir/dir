package main

import (
	"github.com/danlafeir/cli-go/pkg/secrets"
	"github.com/danlafeir/dir/cmd"
)

func main() {
	secrets.SetDefaultProvider("dir")
	cmd.Execute()
}
