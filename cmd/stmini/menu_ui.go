package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// menuShortcut is the short command install.sh creates for the SSH menu.
const menuShortcut = "stmini"

const menuWidth = 58 // inner width of the header box

type menuStyle struct{ on bool }

func newMenuStyle() menuStyle {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return menuStyle{}
	}
	fi, err := os.Stdout.Stat()
	return menuStyle{on: err == nil && fi.Mode()&os.ModeCharDevice != 0}
}

func (s menuStyle) c(code, text string) string {
	if !s.on {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}
func (s menuStyle) bold(t string) string   { return s.c("1", t) }
func (s menuStyle) dim(t string) string    { return s.c("2", t) }
func (s menuStyle) cyan(t string) string   { return s.c("1;36", t) }
func (s menuStyle) green(t string) string  { return s.c("1;32", t) }
func (s menuStyle) red(t string) string    { return s.c("1;31", t) }
func (s menuStyle) yellow(t string) string { return s.c("1;33", t) }

// visibleLen counts runes, ignoring ANSI colour sequences.
func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := strings.IndexByte(s[i:], 'm')
			if j < 0 {
				break
			}
			i += j + 1
			continue
		}
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
		n++
	}
	return n
}

func boxLine(st menuStyle, content string) string {
	pad := menuWidth - visibleLen(content)
	if pad < 0 {
		pad = 0
	}
	return st.cyan("║") + content + strings.Repeat(" ", pad) + st.cyan("║")
}

// menuInfo is what the header shows. The public IP is looked up once per
// menu session; service status is refreshed on every redraw.
type menuInfo struct {
	role      string
	panelURL  string // configured HTTPS URL (domain), if any
	panelPort int
	publicIP  string
	masterIP  string // agent only: the master this node is paired with
	ports     string // agent only: forwarded ports it serves
	carriers  string // agent only: carrier ports the master dials here
	nodes     int    // master only: number of remote nodes
}

func loadMenuInfo() menuInfo {
	info := menuInfo{panelPort: defaultPort}
	if cfg, ok, err := loadExistingConfig(configPath()); err == nil && ok {
		info.role = cfg.Role
		info.panelURL = strings.TrimRight(cfg.PanelURL, "/")
		if cfg.PanelPort != 0 {
			info.panelPort = cfg.PanelPort
		}
		if cfg.Role == "agent" && len(cfg.Servers) > 0 {
			info.masterIP = cfg.Servers[0].IP
			info.ports = portsCSV(nodePorts(cfg.Servers[0]))
			var cp []string
			for _, t := range cfg.Servers[0].Tunnels {
				if t.ListenPort > 0 {
					cp = append(cp, strconv.Itoa(t.ListenPort))
				}
			}
			info.carriers = strings.Join(cp, " ")
		}
		if cfg.Role == "master" {
			info.nodes = len(cfg.Servers)
			if cfg.PublicIP != "" {
				info.publicIP = cfg.PublicIP
			}
		}
	}
	if info.role == "agent" {
		return info
	}
	if info.panelURL == "" && info.publicIP == "" {
		info.publicIP = detectPublicIP(2500 * time.Millisecond)
	}
	return info
}

// panelAddress is the address the operator should open: the domain URL when
// Domain & SSL is configured, otherwise http://<public-ip>:<port>.
func (m menuInfo) panelAddress() string {
	if m.panelURL != "" {
		return m.panelURL
	}
	host := m.publicIP
	if host == "" {
		host = "SERVER-IP"
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(m.panelPort))
}

// detectPublicIP asks a few plain-text IP echo services in parallel and takes
// the first valid answer. If none answers (filtered networks), it falls back
// to the address of the default outbound interface, which is the public IP on
// most VPSes and a private one behind NAT.
func detectPublicIP(timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	urls := []string{
		"https://api.ipify.org",
		"https://ipv4.icanhazip.com",
		"https://checkip.amazonaws.com",
	}
	out := make(chan string, len(urls))
	client := &http.Client{Timeout: timeout}
	for _, u := range urls {
		go func(u string) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				out <- ""
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				out <- ""
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			ip := net.ParseIP(strings.TrimSpace(string(b)))
			if resp.StatusCode != http.StatusOK || ip == nil {
				out <- ""
				return
			}
			out <- ip.String()
		}(u)
	}
	for range urls {
		select {
		case ip := <-out:
			if ip != "" {
				return ip
			}
		case <-ctx.Done():
			return outboundIP()
		}
	}
	return outboundIP()
}

func outboundIP() string {
	c, err := net.Dial("udp", "8.8.8.8:53") // no packet is sent
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

func serviceState() string {
	out, _ := exec.Command("systemctl", "is-active", "stmini").Output()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "unknown"
	}
	return s
}

func clearScreen(st menuStyle) {
	if st.on {
		fmt.Print("\033[H\033[2J")
	}
}

func drawMenu(st menuStyle, info menuInfo) {
	clearScreen(st)
	top := st.cyan("╔" + strings.Repeat("═", menuWidth) + "╗")
	mid := st.cyan("╟" + strings.Repeat("─", menuWidth) + "╢")
	bot := st.cyan("╚" + strings.Repeat("═", menuWidth) + "╝")

	title := "S T M I N I"
	ver := "v" + AppVersion
	gap := menuWidth - 2 - len(title) - len(ver)
	if gap < 1 {
		gap = 1
	}

	role := "not configured"
	switch info.role {
	case "master":
		role = "Master (Iran side)"
	case "agent":
		role = "Remote node (abroad)"
	}

	state := serviceState()
	var svc string
	switch state {
	case "active":
		svc = st.green("● running")
	case "activating", "reloading":
		svc = st.yellow("● " + state)
	default:
		svc = st.red("● " + state)
	}

	fmt.Println(top)
	fmt.Println(boxLine(st, " "+st.bold(title)+strings.Repeat(" ", gap)+st.dim(ver)+" "))
	fmt.Println(mid)
	if info.role == "agent" {
		master := info.masterIP
		if master == "" {
			master = "not paired"
		}
		fmt.Println(boxLine(st, "  Master   "+st.green(master)))
		ports := info.ports
		if ports == "" {
			ports = "-"
		}
		if visibleLen(ports) > menuWidth-12 {
			ports = string([]rune(ports)[:menuWidth-15]) + "..."
		}
		fmt.Println(boxLine(st, "  Ports    "+ports))
		if info.carriers != "" {
			fmt.Println(boxLine(st, "  Carriers "+info.carriers+st.dim(" tcp+udp")))
		}
		fmt.Println(boxLine(st, "           "+st.dim("settings are edited on the master panel")))
	} else {
		fmt.Println(boxLine(st, "  Panel    "+st.green(info.panelAddress())))
		fmt.Println(boxLine(st, "           "+st.dim("IP mode, no HTTPS")))
		if info.role == "master" {
			fmt.Println(boxLine(st, "  Nodes    "+strconv.Itoa(info.nodes)))
		}
	}
	fmt.Println(boxLine(st, "  Role     "+role))
	fmt.Println(boxLine(st, "  Service  "+svc))
	fmt.Println(boxLine(st, "  Menu     "+st.yellow(menuShortcut)+st.dim("   or   stmini menu")))
	fmt.Println(bot)

	item := func(key, label string) string {
		return "  " + st.cyan("["+key+"]") + " " + label
	}
	col := func(a, b string) {
		pad := 30 - visibleLen(a)
		if pad < 1 {
			pad = 1
		}
		fmt.Println(a + strings.Repeat(" ", pad) + b)
	}
	fmt.Println()
	fmt.Println(st.dim("  SERVICE"))
	col(item("2", "Start"), item("3", "Restart"))
	col(item("4", "Stop"), item("5", "Status"))
	col(item("6", "Logs (last 50)"), "")
	fmt.Println()
	fmt.Println(st.dim("  SETUP"))
	col(item("7", "Update"), st.dim("  [1] Domain & SSL (not in STmini)"))
	fmt.Println()
	col("  "+st.red("[8]")+" Uninstall", item("0", "Exit"))
	fmt.Println()
	fmt.Print(st.bold("  Select ▸ "))
}
