package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/credential"
	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
)

func cmdAuth(args []string, d deps) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case slices.Equal(args, []string{"models", "--auth", "chatgpt"}):
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		source, e := credential.Bind(ctx)
		if e != nil {
			fmt.Fprintln(d.stderr, e)
			return 1
		}
		models, e := modelgateway.ChatGPTModels(ctx, source)
		if e != nil {
			fmt.Fprintln(d.stderr, e)
			return 1
		}
		if json.NewEncoder(d.stdout).Encode(models) != nil {
			return 1
		}
		return 0
	case len(args) == 1 && args[0] == "logout":
		err = credential.Logout(ctx)
	case args[0] == "login" && (len(args) == 1 || len(args) == 2 && args[1] == "--manual"):
		fmt.Fprintln(d.stderr, "Continue with ChatGPT in your browser.")
		err = credential.Login(ctx, func(link string) error {
			if len(args) == 2 {
				// The authorization URL contains transient state. Keep it out
				// of redirected console output and audit streams.
				tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
				if err != nil {
					return err
				}
				defer tty.Close()
				_, err = fmt.Fprintln(tty, link)
				return err
			}
			cmd := exec.Command("/usr/bin/xdg-open", link)
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			for _, k := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY"} {
				if v := d.getenv(k); v != "" {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
			if err := cmd.Start(); err != nil {
				return err
			}
			go cmd.Wait()
			return nil
		})
	default:
		fmt.Fprintln(d.stderr, usage)
		return exitUsage
	}
	if err != nil {
		fmt.Fprintln(d.stderr, err)
		return 1
	}
	fmt.Fprintf(d.stdout, "ChatGPT %s complete.\n", args[0])
	return 0
}
