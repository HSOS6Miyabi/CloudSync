//go:build !windows

package mount

import "errors"

func directoryNotEmptyError() error { return errors.New("directory not empty") }
