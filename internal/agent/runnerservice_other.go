//go:build !windows

package agent

import (
	"context"
	"errors"
)

func serviceProgram(string) (string, error) { return "", errors.ErrUnsupported }

func jobProcess(string) (string, error) { return "", errors.ErrUnsupported }

func restartService(context.Context, string) error { return errors.ErrUnsupported }
