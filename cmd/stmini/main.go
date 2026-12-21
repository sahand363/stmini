package main

import (
	"bufio"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The frontend is built by GitHub Actions before Go compilation.
//
//go:embed web/dist
var webAssets embed.FS

const (
	AppName        = "stmini"
	defaultPort    = 24100
	passwordRounds = 310000
	sessionTTL     = 12 * time.Hour
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var AppVersion = "0.1.7"

func main() {
	if len(os.Args) < 2 {
		// Plain `stmini` in an SSH session opens the menu, like `sahand`.
		if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			runMenu()
			return
		}
		printUsage()
		return
	}

	switch os.Args[1] {
	case "version":
		fmt.Printf("%s %s\n", AppName, AppVersion)
	case "init":
		if err := runInit(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "serve":
		if err := runServer(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case "join":
		if err := runJoin(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "menu":
		runMenu()
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("STmini")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  stmini init [options]")
	fmt.Println("  stmini serve")
	fmt.Println("  stmini join <master-ip> <fingerprint> <stm1.token>")
	fmt.Println("  stmini menu        (or just: stmini)")
	fmt.Println("  stmini version")
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	role := fs.String("role", "", "master or agent")
	listen := fs.String("listen", "", "application listen address")
	panelPort := fs.Int("panel-port", 0, "panel port")
	panelURL := fs.String("panel-url", "", "optional public HTTPS panel URL")
	publicIP := fs.String("public-ip", "", "public IP or host of this server (used in the node install command)")
	adminUser := fs.String("admin-user", "", "administrator username")
	passwordStdin := fs.Bool("admin-password-stdin", false, "read password from stdin")

	if err := fs.Parse(args); err != nil {
		return err
	}

	path := configPath()
	cfg, exists, err := loadExistingConfig(path)
	if err != nil {
		return err
	}

	if !exists {
		cfg.CreatedAt = time.Now().UTC()
		cfg.NodeID, err = randomHex(16)
		if err != nil {
			return err
		}
	}

	if *role != "" {
		if *role != "master" && *role != "agent" {
			return errors.New("role must be master or agent")
		}
		cfg.Role = *role
	}
	if cfg.Role != "master" && cfg.Role != "agent" {
		return errors.New("role is required: use --role master or --role agent")
	}

	if *panelPort != 0 {
		if *panelPort < 1024 || *panelPort > 65535 {
			return errors.New("panel port must be between 1024 and 65535")
		}
		cfg.PanelPort = *panelPort
	}
	if cfg.PanelPort == 0 {
		cfg.PanelPort = defaultPort
	}

	if *listen != "" {
		cfg.ListenAddr = *listen
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = fmt.Sprintf(":%d", cfg.PanelPort)
	}

	if *panelURL != "" {
		cfg.PanelURL = strings.TrimRight(*panelURL, "/")
	}

	if *publicIP != "" {
		cfg.PublicIP = strings.TrimSpace(*publicIP)
	}

	if *adminUser != "" {
		cfg.AdminUsername = strings.TrimSpace(*adminUser)
	}
	if cfg.AdminUsername == "" {
		return errors.New("administrator username is required")
	}

	if *passwordStdin {
		password, err := readPasswordFromStdin()
		if err != nil {
			return err
		}
		cfg.AdminSalt, cfg.AdminHash, err = hashPassword(password)
		if err != nil {
			return err
		}
	}
	if cfg.AdminSalt == "" || cfg.AdminHash == "" {
		return errors.New("administrator password is required; use --admin-password-stdin")
	}

	if cfg.NodeID == "" {
		cfg.NodeID, err = randomHex(16)
		if err != nil {
			return err
		}
	}
	if cfg.CreatedAt.IsZero() {
		cfg.CreatedAt = time.Now().UTC()
	}

	if _, err := ensureCryptoMaterial(&cfg); err != nil {
		return err
	}

	if err := saveConfig(path, cfg); err != nil {
		return err
	}

	fmt.Println("Installation configured successfully.")
	fmt.Printf("Role: %s\n", cfg.Role)
	fmt.Printf("Node ID: %s\n", cfg.NodeID)
	fmt.Printf("Panel port: %d\n", cfg.PanelPort)
	if cfg.PanelURL != "" {
		fmt.Printf("Panel URL: %s\n", cfg.PanelURL)
	} else {
		fmt.Println("Panel URL: not configured (HTTP/IP mode)")
	}
	fmt.Printf("Config: %s\n", path)
	return nil
}

func runMenu() {
	reader := bufio.NewReader(os.Stdin)
	st := newMenuStyle()
	info := loadMenuInfo()
	for {
		drawMenu(st, info)

		choice, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			fmt.Println("Input error:", err)
			return
		}
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			fmt.Println(st.yellow("  Domain & SSL is not part of STmini yet. Use the panel over http://<ip>:<port>."))
		case "2":
			runSystemctl("enable", "--now", "stmini")
		case "3":
			runSystemctl("restart", "stmini")
		case "4":
			runSystemctl("stop", "stmini")
		case "5":
			runSystemctl("status", "stmini", "--no-pager")
		case "6":
			cmd := exec.Command("journalctl", "-u", "stmini", "-n", "50", "--no-pager")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			_ = cmd.Run()
		case "7":
			cmd := exec.Command("stmini-update")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				fmt.Println("Update failed:", err)
			}
		case "8":
			if runUninstall(reader) {
				return
			}
		case "0":
			return
		case "":
			if errors.Is(err, io.EOF) {
				return
			}
		default:
			fmt.Println(st.red("  Invalid option."))
		}

		if errors.Is(err, io.EOF) {
			return
		}
		fmt.Print(st.dim("\n  Press Enter to go back to the menu..."))
		_, _ = reader.ReadString('\n')
	}
}

func runUninstall(reader *bufio.Reader) bool {
	fmt.Println()
	fmt.Print("Are you sure you want to completely uninstall STmini? [y/N]: ")
	confirm, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Println("Input error:", err)
		return false
	}
	confirm = strings.TrimSpace(strings.ToLower(confirm))
	if confirm != "y" && confirm != "yes" {
		fmt.Println("Uninstall cancelled.")
		return false
	}

	fmt.Println("\nStopping and disabling STmini service...")
	_ = exec.Command("systemctl", "stop", "stmini").Run()
	_ = exec.Command("systemctl", "disable", "stmini").Run()

	pathsToRemove := []string{
		"/etc/systemd/system/stmini.service",
		"/usr/local/bin/stmini-domain",
		"/usr/local/bin/stmini-update",
		"/usr/local/bin/stmini",
		"/etc/stmini",
		"/var/lib/stmini",
		"/opt/stmini",
	}

	for _, p := range pathsToRemove {
		_ = os.RemoveAll(p)
	}

	_ = exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("STmini has been completely uninstalled.")
	return true
}

func runSystemctl(args ...string) {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("Command failed:", err)
	}
}
