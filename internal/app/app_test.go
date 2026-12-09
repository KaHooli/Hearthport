package app

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestListenErrorExplainsPrivilegedPorts(t *testing.T) {
	denied := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EACCES)}
	err := listenError(":80", denied)
	if !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), "HEARTHPORT_LISTEN_ADDR=:8080") {
		t.Errorf("permission error = %v", err)
	}
	other := listenError(":80", fmt.Errorf("address already in use"))
	if strings.Contains(other.Error(), "HEARTHPORT_LISTEN_ADDR") {
		t.Errorf("other error got the privileged-port hint: %v", other)
	}
}
