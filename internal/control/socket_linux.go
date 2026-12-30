//go:build linux

package control

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"firewall404/internal/firewall"
	"firewall404/internal/identity"
)

func credentials(c *net.UnixConn) (*syscall.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var peer *syscall.Ucred
	var inner error
	if err = raw.Control(func(fd uintptr) {
		peer, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return peer, inner
}

type Server struct {
	ln       *net.UnixListener
	uid, gid uint32
}

func Listen(path string, uid, gid uint32) (*Server, error) {
	if uid == 0 || gid == 0 {
		return nil, errors.New("akun web tidak boleh root")
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errors.New("path socket ditempati objek asing")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err = os.Chown(path, 0, int(gid)); err == nil {
		err = os.Chmod(path, 0660)
	}
	if err != nil {
		ln.Close()
		return nil, err
	}
	return &Server{ln, uid, gid}, nil
}
func (s *Server) Close() error { return s.ln.Close() }
func (s *Server) Serve(h Handler) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 16)
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		peer, err := credentials(conn)
		handler := h
		if err == nil && peer.Uid == 0 && peer.Pid > 0 {
			// Root gets only the fixed recovery operations, never the web protocol.
			engine, ok := h.(interface {
				Console(firewall.Request) (firewall.Reply, error)
			})
			if !ok {
				conn.Close()
				continue
			}
			handler = consoleHandler(engine.Console)
		} else if err != nil || peer.Uid != s.uid || peer.Gid != s.gid || peer.Pid <= 0 {
			conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				serveOne(conn, handler)
			}()
		default:
			conn.Close()
		}
	}
}

type consoleHandler func(firewall.Request) (firewall.Reply, error)

func (f consoleHandler) Handle(q firewall.Request) (firewall.Reply, error) { return f(q) }

type Client struct{}

func (Client) Call(q firewall.Request) (firewall.Reply, error) {
	var res firewall.Reply
	c, err := net.DialTimeout("unix", identity.Socket, 3*time.Second)
	if err != nil {
		return res, err
	}
	peer, err := credentials(c.(*net.UnixConn))
	if err != nil || peer.Uid != 0 {
		c.Close()
		return res, errors.New("daemon bukan root")
	}
	return exchange(c, q)
}
