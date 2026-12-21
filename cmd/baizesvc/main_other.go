//go:build !windows

// Command baizesvc 是 Windows 服务包装器，仅支持 Windows。
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "baizesvc 仅支持 Windows。")
	os.Exit(2)
}
