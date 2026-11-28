//go:build !windows

package main

import "os"
func syncDirectory(f *os.File)error{return f.Sync()}
