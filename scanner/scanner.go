package scanner

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Port represents a listening port with process info.
type Port struct {
	Port    int
	Proto   string
	Address string
	Process string
	PID     int
}

// Scan reads /proc/net/tcp and /proc/net/tcp6 to find listening ports.
func Scan(ignoreEphemeral bool) (map[int]Port, error) {
	ports := make(map[int]Port)

	for _, proto := range []string{"tcp", "tcp6"} {
		path := filepath.Join("/proc/net", proto)
		entries, err := parseProcNet(path, proto)
		if err != nil {
			continue
		}
		for _, p := range entries {
			if ignoreEphemeral && p.Port >= 32768 && p.Port <= 60999 {
				continue
			}
			if _, exists := ports[p.Port]; !exists {
				ports[p.Port] = p
			}
		}
	}

	return ports, nil
}

func parseProcNet(path, proto string) ([]Port, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var ports []Port
	s := bufio.NewScanner(f)
	s.Scan() // skip header

	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 {
			continue
		}

		// state 0A = LISTEN
		if fields[3] != "0A" {
			continue
		}

		addr := fields[1]
		port, ip, err := parseAddr(addr)
		if err != nil {
			continue
		}

		inode := 0
		if len(fields) >= 10 {
			inode, _ = strconv.Atoi(fields[9])
		}

		proc, pid := findProcessByInode(inode)

		p := proto
		if proto == "tcp6" {
			p = "tcp6"
		}

		ports = append(ports, Port{
			Port:    port,
			Proto:   p,
			Address: ip,
			Process: proc,
			PID:     pid,
		})
	}

	return ports, nil
}

func parseAddr(addr string) (int, string, error) {
	parts := strings.Split(addr, ":")
	if len(parts) != 2 {
		return 0, "", fmt.Errorf("invalid addr: %s", addr)
	}

	portHex := parts[1]
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return 0, "", err
	}

	ip := decodeIP(parts[0])

	return int(port), ip, nil
}

func decodeIP(hexIP string) string {
	if len(hexIP) == 8 {
		// IPv4
		b, err := hex.DecodeString(hexIP)
		if err != nil {
			return hexIP
		}
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	if len(hexIP) == 32 {
		// IPv6 — stored as 4 little-endian 32-bit words
		b, err := hex.DecodeString(hexIP)
		if err != nil {
			return hexIP
		}
		// Check for all zeros (::)
		allZero := true
		for _, v := range b {
			if v != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return "::"
		}
		// Check for ::1 (loopback)
		isLoopback := b[15] == 1
		if isLoopback {
			for i := 0; i < 15; i++ {
				if b[i] != 0 {
					isLoopback = false
					break
				}
			}
		}
		if isLoopback {
			return "::1"
		}
		// Reverse byte order within each 4-byte group
		for i := 0; i < 16; i += 4 {
			b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
		}
		// Format as IPv6
		parts := make([]string, 8)
		for i := 0; i < 8; i++ {
			parts[i] = fmt.Sprintf("%x", int(b[i*2])<<8|int(b[i*2+1]))
		}
		return strings.Join(parts, ":")
	}
	return hexIP
}

func findProcessByInode(inode int) (string, int) {
	if inode == 0 {
		return "-", 0
	}

	inodeStr := fmt.Sprintf("socket:[%d]", inode)

	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return "-", 0
	}

	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}

		fdPath := filepath.Join("/proc", d.Name(), "fd")
		fds, err := os.ReadDir(fdPath)
		if err != nil {
			continue
		}

		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdPath, fd.Name()))
			if err != nil {
				continue
			}
			if link == inodeStr {
				name := readCommName(pid)
				return name, pid
			}
		}
	}

	return "-", 0
}

func readCommName(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return "-"
	}
	return strings.TrimSpace(string(data))
}

// Diff compares two snapshots and returns added and removed ports.
func Diff(old, new map[int]Port) (added, removed []Port) {
	for port, p := range new {
		if _, exists := old[port]; !exists {
			added = append(added, p)
		}
	}
	for port, p := range old {
		if _, exists := new[port]; !exists {
			removed = append(removed, p)
		}
	}

	sort.Slice(added, func(i, j int) bool { return added[i].Port < added[j].Port })
	sort.Slice(removed, func(i, j int) bool { return removed[i].Port < removed[j].Port })

	return
}

// PrintPorts displays a sorted table of listening ports.
func PrintPorts(ports map[int]Port) {
	sorted := make([]Port, 0, len(ports))
	for _, p := range ports {
		sorted = append(sorted, p)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Port < sorted[j].Port })

	fmt.Printf("%-8s %-22s %-20s %s\n", "PORT", "ADDRESS", "PROCESS", "PID")
	fmt.Println(strings.Repeat("─", 65))
	for _, p := range sorted {
		fmt.Printf("%-8d %-22s %-20s %d\n", p.Port, p.Address, p.Process, p.PID)
	}
	fmt.Printf("\n📊 %d listening ports\n", len(sorted))
}
