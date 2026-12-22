//go:build !unix

package main

import "os"

func keepOwner(*os.File, string) error { return nil }
