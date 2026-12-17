//go:build !windows

package agent

import (
	"context"
	"errors"
)

// openFile: only Windows keeps a file that is in use from being opened for writing (ADR-0228).
func openFile(context.Context, string) (string, error) { return "", errors.ErrUnsupported }

func openFileOf(context.Context, []string) (string, error) { return "", errors.ErrUnsupported }
