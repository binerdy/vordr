// Package winsvc starts, stops and restarts a Windows service and waits for the state.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	stopWait  = 3 * time.Minute
	startWait = time.Minute
	starts    = 3
	startGap  = 5 * time.Second
	poll      = 500 * time.Millisecond
)

// The rights asked for: no more than each call needs, so that reading works without an administrator's.
const (
	AccessQuery   = windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS
	AccessControl = AccessQuery | windows.SERVICE_START | windows.SERVICE_STOP | windows.SERVICE_ENUMERATE_DEPENDENTS
)

// Open opens a service with these rights; done closes it.
func Open(name string, access uint32) (s *mgr.Service, done func(), err error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	h, err := windows.OpenService(m, n, access)
	if err != nil {
		return nil, nil, errors.Join(err, windows.CloseServiceHandle(m))
	}
	return &mgr.Service{Name: name, Handle: h}, func() {
		_ = windows.CloseServiceHandle(h)
		_ = windows.CloseServiceHandle(m)
	}, nil
}

// Stop stops a service and waits until it has; a stopped one needs nothing.
func Stop(ctx context.Context, s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	switch st.State {
	case svc.Stopped:
		return nil
	case svc.StopPending:
	default:
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("its stop was refused: %w", err)
		}
	}
	return Wait(ctx, s, svc.Stopped, stopWait)
}

// SetStart sets when a service starts; everything else of its configuration stays. A handle for it needs
// SERVICE_CHANGE_CONFIG.
func SetStart(s *mgr.Service, startType uint32) error {
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, startType, windows.SERVICE_NO_CHANGE,
		nil, nil, nil, nil, nil, nil, nil)
}

// Start starts a service, up to three times, and waits until it runs. It has its own time limits: whoever stopped the
// service for a restart must not leave it stopped because its own time is up.
func Start(s *mgr.Service) error {
	var err error
	for try := range starts {
		if try > 0 {
			time.Sleep(startGap)
		}
		if err = s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			continue
		}
		if err = Wait(context.Background(), s, svc.Running, startWait); err == nil {
			return nil
		}
	}
	return fmt.Errorf("it does not run: %w", err)
}

// Restart stops a service and starts it again. Once it asked for the stop it always tries to start the service.
func Restart(ctx context.Context, s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	var stopped error
	if st.State != svc.Stopped {
		if st.State != svc.StopPending {
			if _, err := s.Control(svc.Stop); err != nil {
				return fmt.Errorf("its stop was refused: %w", err)
			}
		}
		stopped = Wait(ctx, s, svc.Stopped, stopWait)
	}
	if err := Start(s); err != nil {
		return errors.Join(err, stopped)
	}
	return stopped
}

// Wait waits until the service is in this state.
func Wait(ctx context.Context, s *mgr.Service, want svc.State, most time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	for {
		st, err := s.Query()
		if err == nil && st.State == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(fmt.Errorf("in state %d after the wait", st.State), err)
		case <-time.After(poll):
		}
	}
}
