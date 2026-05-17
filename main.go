package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Endpoint string `json:"endpoint"`
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ListeningPort struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Process string `json:"process"`
}

type SecurityInfo struct {
	SSHPort                  int             `json:"ssh_port"`
	HasAuthorizedKeys        bool            `json:"has_authorized_keys"`
	HasSudoUser              bool            `json:"has_sudo_user"`
	UFWEnabled               bool            `json:"ufw_enabled"`
	Fail2banActive           bool            `json:"fail2ban_active"`
	UnattendedUpgradesActive bool            `json:"unattended_upgrades_active"`
	ListeningPorts           []ListeningPort `json:"listening_ports"`
	DockerPublicPorts        []string        `json:"docker_public_ports"`
}

type LogEvent struct {
	Severity   string `json:"severity"`    // critical, high, medium, low, info
	Category   string `json:"category"`    // ssh, disk, service, firewall, system
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	SourceLog  string `json:"source_log"`
	OccurredAt string `json:"occurred_at"` // RFC3339
	RawLine    string `json:"raw_line"`
}

type LogSource struct {
	Path      string   `json:"path"`
	Readable  bool     `json:"readable"`
	LineCount int      `json:"line_count"`
	TailLines []string `json:"tail_lines"`
}

type Payload struct {
	OSName     string      `json:"os_name"`
	OSVersion  string      `json:"os_version"`
	Packages   []Package   `json:"packages"`
	Security   SecurityInfo `json:"security"`
	LogEvents  []LogEvent  `json:"log_events"`
	LogSources []LogSource `json:"log_sources"`
}

func getOSInfo() (string, string) {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "unknown", "unknown"
	}

	lines := strings.Split(string(data), "\n")
	osName := "unknown"
	osVersion := "unknown"

	for _, line := range lines {
		if strings.HasPrefix(line, "ID=") {
			osName = strings.Trim(strings.TrimPrefix(line, "ID="), "\"")
		} else if strings.HasPrefix(line, "VERSION_CODENAME=") {
			osVersion = strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), "\"")
		}
	}
	return osName, osVersion
}

func getPackages(osName string) []Package {
	var packages []Package
	if osName == "ubuntu" || osName == "debian" {
		cmd := exec.Command("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n")
		out, err := cmd.Output()
		if err != nil {
			fmt.Println("Erro ao ler pacotes:", err)
			return packages
		}

		lines := strings.Split(string(out), "\n")
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.SplitN(line, "\t", 2)
			if len(parts) == 2 {
				packages = append(packages, Package{
					Name:    parts[0],
					Version: parts[1],
				})
			}
		}
	} else if osName == "alpine" {
		cmd := exec.Command("apk", "info", "-v")
		out, err := cmd.Output()
		if err == nil {
			lines := strings.Split(string(out), "\n")
			for _, line := range lines {
				if strings.TrimSpace(line) != "" {
					lastDash := strings.LastIndex(line, "-")
					if lastDash > 0 {
						packages = append(packages, Package{
							Name:    line[:lastDash],
							Version: line[lastDash+1:],
						})
					}
				}
			}
		}
	}
	return packages
}

// getSSHPort lê a porta real do SSH em /etc/ssh/sshd_config.
// Retorna 22 como padrão se não encontrar ou não conseguir ler.
func getSSHPort() int {
	f, err := os.Open("/etc/ssh/sshd_config")
	if err != nil {
		return 22
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Port") {
			if port, err := strconv.Atoi(parts[1]); err == nil && port > 0 {
				return port
			}
		}
	}
	return 22
}

// hasAuthorizedKeys verifica se algum usuário não-root possui chaves SSH configuradas.
func hasAuthorizedKeys() bool {
	entries, err := os.ReadDir("/home")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := "/home/" + entry.Name() + "/.ssh/authorized_keys"
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.Size() > 0 {
			return true
		}
	}
	// Verifica também root
	info, err := os.Stat("/root/.ssh/authorized_keys")
	if err == nil && info.Size() > 0 {
		return true
	}
	return false
}

// hasSudoUser verifica se existe algum usuário não-root no grupo sudo ou wheel.
func hasSudoUser() bool {
	f, err := os.Open("/etc/group")
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		groupName := parts[0]
		if groupName != "sudo" && groupName != "wheel" && groupName != "admin" {
			continue
		}
		members := strings.Split(parts[3], ",")
		for _, m := range members {
			m = strings.TrimSpace(m)
			if m != "" && m != "root" {
				return true
			}
		}
	}
	return false
}

// findBin retorna o primeiro caminho existente dentre os candidatos.
func findBin(candidates ...string) string {
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// getUFWStatus verifica se o UFW está ativo usando `ufw status`.
func getUFWStatus() bool {
	ufw := findBin("/usr/sbin/ufw", "/sbin/ufw", "ufw")
	out, err := exec.Command(ufw, "status").Output()
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(string(out)), "status: active")
}

// normalizeAddr converte endereços IPv6 com colchetes para forma canônica.
func normalizeAddr(addr string) string {
	// [::] → ::   [::1] → ::1   [2001:db8::1] → 2001:db8::1
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		return addr[1 : len(addr)-1]
	}
	return addr
}

// getListeningPorts coleta portas em escuta usando ss (com fallback para netstat).
func getListeningPorts() []ListeningPort {
	ports := make([]ListeningPort, 0)

	ssBin := findBin("/usr/sbin/ss", "/bin/ss", "/usr/bin/ss", "ss")
	out, err := exec.Command(ssBin, "-tulpn").Output()
	if err != nil {
		// Fallback: netstat
		netstat := findBin("/usr/bin/netstat", "/bin/netstat", "/usr/sbin/netstat", "netstat")
		out, err = exec.Command(netstat, "-tulpn").Output()
		if err != nil {
			return ports
		}
	}

	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" && proto != "tcp6" && proto != "udp6" {
			continue
		}
		// Normaliza proto: tcp6 → tcp, udp6 → udp
		baseProto := strings.TrimSuffix(proto, "6")

		localAddr := fields[4]
		lastColon := strings.LastIndex(localAddr, ":")
		if lastColon < 0 {
			continue
		}
		portStr := localAddr[lastColon+1:]
		addr := normalizeAddr(localAddr[:lastColon])
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		process := ""
		if len(fields) > 6 {
			process = fields[6]
		}
		ports = append(ports, ListeningPort{
			Port:    port,
			Proto:   baseProto,
			Address: addr,
			Process: process,
		})
	}
	return ports
}

// getDockerPublicPorts verifica containers Docker com portas expostas publicamente.
func getDockerPublicPorts() []string {
	out, err := exec.Command("docker", "ps", "--format", "{{.Names}}\t{{.Ports}}").Output()
	if err != nil {
		return nil
	}

	var public []string
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 || parts[1] == "" {
			continue
		}
		portsStr := parts[1]
		if strings.Contains(portsStr, "0.0.0.0") || strings.Contains(portsStr, ":::") {
			public = append(public, parts[0]+": "+portsStr)
		}
	}
	return public
}

// getFail2banStatus verifica se o fail2ban está instalado e ativo.
func getFail2banStatus() bool {
	out, err := exec.Command("systemctl", "is-active", "fail2ban").Output()
	if err == nil && strings.TrimSpace(string(out)) == "active" {
		return true
	}
	// Fallback: verifica se o pacote está instalado via dpkg
	out, err = exec.Command("dpkg-query", "-W", "-f=${Status}", "fail2ban").Output()
	if err == nil && strings.Contains(string(out), "install ok installed") {
		return true
	}
	return false
}

// getUnattendedUpgradesStatus verifica se unattended-upgrades está instalado e configurado.
func getUnattendedUpgradesStatus() bool {
	// 1. Pacote precisa estar instalado
	out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", "unattended-upgrades").Output()
	if err != nil || !strings.Contains(string(out), "install ok installed") {
		return false
	}
	// 2. A atualização automática precisa estar habilitada no config
	configFiles := []string{
		"/etc/apt/apt.conf.d/20auto-upgrades",
		"/etc/apt/apt.conf.d/10periodic",
	}
	for _, path := range configFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.Contains(line, "Unattended-Upgrade") && strings.Contains(line, "\"1\"") {
				return true
			}
		}
	}
	return false
}

func getSecurityInfo() SecurityInfo {
	return SecurityInfo{
		SSHPort:                  getSSHPort(),
		HasAuthorizedKeys:        hasAuthorizedKeys(),
		HasSudoUser:              hasSudoUser(),
		UFWEnabled:               getUFWStatus(),
		Fail2banActive:           getFail2banStatus(),
		UnattendedUpgradesActive: getUnattendedUpgradesStatus(),
		ListeningPorts:           getListeningPorts(),
		DockerPublicPorts:        getDockerPublicPorts(),
	}
}

// parseSyslogTime parses syslog timestamp format "Jan  2 15:04:05"
func parseSyslogTime(s string) time.Time {
	now := time.Now()
	t, err := time.ParseInLocation("Jan  2 15:04:05", s, time.Local)
	if err != nil {
		t, err = time.ParseInLocation("Jan 2 15:04:05", s, time.Local)
		if err != nil {
			return now
		}
	}
	t = t.AddDate(now.Year(), 0, 0)
	// Handle year rollover (Dec→Jan)
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}

// tailLines reads the last maxLines lines of a file.
func tailLines(path string, maxLines int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

// eventKey returns a short hash for deduplication.
func eventKey(sourcLog, rawLine string) string {
	h := sha256.Sum256([]byte(sourcLog + "|" + rawLine))
	return fmt.Sprintf("%x", h[:8])
}

// getLogEvents parses known log files and returns structured events from the last 20 minutes.
func getLogEvents() []LogEvent {
	cutoff := time.Now().Add(-20 * time.Minute)
	seen := map[string]bool{}
	var events []LogEvent

	addEvent := func(e LogEvent) {
		key := eventKey(e.SourceLog, e.RawLine)
		if seen[key] {
			return
		}
		seen[key] = true
		events = append(events, e)
	}

	// ── auth.log ──────────────────────────────────────────────────────────
	authLog := "/var/log/auth.log"
	reAuthTime := regexp.MustCompile(`^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})`)
	reSSHFail := regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from ([\d\.a-f:]+)`)
	reSSHAcceptPass := regexp.MustCompile(`Accepted password for (\S+)`)
	reSSHAcceptKey := regexp.MustCompile(`Accepted publickey for (\S+)`)
	reInvalidUser := regexp.MustCompile(`Invalid user (\S+) from ([\d\.a-f:]+)`)
	reNewUser := regexp.MustCompile(`useradd\[|adduser\[|new user: name=(\S+)`)
	reSudoCmd := regexp.MustCompile(`sudo:\s+(\S+)\s+:.*COMMAND=(.+)`)

	// Aggregate SSH failures by IP
	sshFailCounts := map[string]int{}
	sshFailLines := map[string]string{}

	for _, line := range tailLines(authLog, 2000) {
		m := reAuthTime.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t := parseSyslogTime(m[1])
		if t.Before(cutoff) {
			continue
		}
		ts := t.Format(time.RFC3339)

		if mm := reSSHFail.FindStringSubmatch(line); mm != nil {
			ip := mm[2]
			sshFailCounts[ip]++
			sshFailLines[ip] = line
			continue
		}
		if mm := reInvalidUser.FindStringSubmatch(line); mm != nil {
			ip := mm[2]
			sshFailCounts[ip]++
			sshFailLines[ip] = line
			continue
		}
		if mm := reSSHAcceptPass.FindStringSubmatch(line); mm != nil {
			user := mm[1]
			sev := "medium"
			title := fmt.Sprintf("Login SSH via senha: usuário %s", user)
			if user == "root" {
				sev = "high"
				title = "Login SSH do root via senha detectado"
			}
			addEvent(LogEvent{
				Severity:   sev,
				Category:   "ssh",
				Title:      title,
				Detail:     "Login por senha ainda está habilitado. Considere usar apenas chaves SSH.",
				SourceLog:  authLog,
				OccurredAt: ts,
				RawLine:    line,
			})
		}
		if mm := reSSHAcceptKey.FindStringSubmatch(line); mm != nil {
			user := mm[1]
			if user == "root" {
				addEvent(LogEvent{
					Severity:   "info",
					Category:   "ssh",
					Title:      "Login SSH do root via chave",
					Detail:     "Acesso root via chave SSH. Considere usar um usuário sudo.",
					SourceLog:  authLog,
					OccurredAt: ts,
					RawLine:    line,
				})
			}
		}
		if reNewUser.MatchString(line) {
			addEvent(LogEvent{
				Severity:   "medium",
				Category:   "auth",
				Title:      "Novo usuário criado no sistema",
				Detail:     line,
				SourceLog:  authLog,
				OccurredAt: ts,
				RawLine:    line,
			})
		}
		if mm := reSudoCmd.FindStringSubmatch(line); mm != nil {
			user := mm[1]
			if user != "root" {
				addEvent(LogEvent{
					Severity:   "info",
					Category:   "auth",
					Title:      fmt.Sprintf("Comando sudo executado por %s", user),
					Detail:     strings.TrimSpace(mm[2]),
					SourceLog:  authLog,
					OccurredAt: ts,
					RawLine:    line,
				})
			}
		}
	}

	// Emit aggregated SSH failures
	type ipCount struct{ ip string; count int }
	var sorted []ipCount
	for ip, c := range sshFailCounts {
		sorted = append(sorted, ipCount{ip, c})
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })
	for _, ic := range sorted {
		sev := "medium"
		if ic.count >= 20 {
			sev = "high"
		}
		if ic.count >= 100 {
			sev = "critical"
		}
		t := parseSyslogTime(reAuthTime.FindStringSubmatch(sshFailLines[ic.ip])[1])
		addEvent(LogEvent{
			Severity:   sev,
			Category:   "ssh",
			Title:      fmt.Sprintf("%d tentativas de login SSH falhas do IP %s", ic.count, ic.ip),
			Detail:     "Possível ataque de força bruta. Verifique se o fail2ban está ativo.",
			SourceLog:  authLog,
			OccurredAt: t.Format(time.RFC3339),
			RawLine:    sshFailLines[ic.ip],
		})
	}

	// ── syslog ────────────────────────────────────────────────────────────
	sysLog := "/var/log/syslog"
	reOOM := regexp.MustCompile(`Out of memory: Kill process \d+ \((\S+)\)`)
	reSegfault := regexp.MustCompile(`(\S+)\[\d+\]: segfault at`)
	reServiceFail := regexp.MustCompile(`(\S+)\.service: (Failed|failed|Main process exited)`)
	reKernelBug := regexp.MustCompile(`kernel: BUG:|kernel: WARNING:`)

	for _, line := range tailLines(sysLog, 2000) {
		m := reAuthTime.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t := parseSyslogTime(m[1])
		if t.Before(cutoff) {
			continue
		}
		ts := t.Format(time.RFC3339)

		if mm := reOOM.FindStringSubmatch(line); mm != nil {
			addEvent(LogEvent{
				Severity:   "critical",
				Category:   "system",
				Title:      fmt.Sprintf("Processo '%s' morto por falta de memória (OOM Kill)", mm[1]),
				Detail:     "O servidor ficou sem RAM. Considere aumentar a memória ou reduzir o número de processos.",
				SourceLog:  sysLog,
				OccurredAt: ts,
				RawLine:    line,
			})
		} else if mm := reSegfault.FindStringSubmatch(line); mm != nil {
			addEvent(LogEvent{
				Severity:   "high",
				Category:   "service",
				Title:      fmt.Sprintf("Processo '%s' travou (segfault)", mm[1]),
				Detail:     "Um processo encontrou um erro de memória e foi encerrado pelo sistema.",
				SourceLog:  sysLog,
				OccurredAt: ts,
				RawLine:    line,
			})
		} else if mm := reServiceFail.FindStringSubmatch(line); mm != nil {
			svc := mm[1]
			if svc != "vulnalerts" {
				addEvent(LogEvent{
					Severity:   "high",
					Category:   "service",
					Title:      fmt.Sprintf("Serviço '%s' falhou", svc),
					Detail:     "Um serviço systemd parou inesperadamente. Verifique com: journalctl -u " + svc,
					SourceLog:  sysLog,
					OccurredAt: ts,
					RawLine:    line,
				})
			}
		} else if reKernelBug.MatchString(line) {
			addEvent(LogEvent{
				Severity:   "critical",
				Category:   "system",
				Title:      "Erro crítico de kernel detectado",
				Detail:     line,
				SourceLog:  sysLog,
				OccurredAt: ts,
				RawLine:    line,
			})
		}
	}

	// ── ufw.log ───────────────────────────────────────────────────────────
	ufwLog := "/var/log/ufw.log"
	reUFWBlock := regexp.MustCompile(`UFW BLOCK.*DPT=(\d+)`)
	reUFWTime := regexp.MustCompile(`^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})`)
	ufwBlockPorts := map[string]int{}
	ufwLastLine := map[string]string{}
	ufwLastTime := map[string]time.Time{}

	for _, line := range tailLines(ufwLog, 1000) {
		m := reUFWTime.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t := parseSyslogTime(m[1])
		if t.Before(cutoff) {
			continue
		}
		if mm := reUFWBlock.FindStringSubmatch(line); mm != nil {
			port := mm[1]
			ufwBlockPorts[port]++
			ufwLastLine[port] = line
			ufwLastTime[port] = t
		}
	}
	for port, count := range ufwBlockPorts {
		if count < 5 {
			continue // skip noise
		}
		sev := "low"
		if count >= 50 {
			sev = "medium"
		}
		addEvent(LogEvent{
			Severity:   sev,
			Category:   "firewall",
			Title:      fmt.Sprintf("Firewall bloqueou %d conexões na porta %s", count, port),
			Detail:     "O UFW está funcionando e bloqueando tentativas de acesso.",
			SourceLog:  ufwLog,
			OccurredAt: ufwLastTime[port].Format(time.RFC3339),
			RawLine:    ufwLastLine[port],
		})
	}

	// ── fail2ban.log ─────────────────────────────────────────────────────
	// Format: "2026-05-17 19:15:57,739 fail2ban.actions [39696]: NOTICE  [sshd] Ban 1.2.3.4"
	//         "2026-05-17 19:15:57,739 fail2ban.filter  [39696]: INFO    [sshd] Found 1.2.3.4 - 2026-05-17 19:15:57"
	f2bLog := "/var/log/fail2ban.log"
	reF2bTime := regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)
	reF2bAction := regexp.MustCompile(`\[([\w-]+)\] (Ban|Unban|Found) ([\d\.a-f:]+)`)

	// Aggregate Found events per jail to avoid flooding
	f2bFound := map[string]int{}       // jail → count
	f2bFoundLine := map[string]string{} // jail → last line
	f2bFoundTime := map[string]time.Time{}

	for _, line := range tailLines(f2bLog, 1000) {
		m := reF2bTime.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local)
		if err != nil || t.Before(cutoff) {
			continue
		}
		mm := reF2bAction.FindStringSubmatch(line)
		if mm == nil {
			continue
		}
		jail, action, ip := mm[1], mm[2], mm[3]
		switch action {
		case "Ban":
			addEvent(LogEvent{
				Severity:   "high",
				Category:   "firewall",
				Title:      fmt.Sprintf("fail2ban bloqueou IP %s (jail: %s)", ip, jail),
				Detail:     fmt.Sprintf("O IP acumulou tentativas suficientes para ser banido pelo fail2ban na jail '%s'.", jail),
				SourceLog:  f2bLog,
				OccurredAt: t.Format(time.RFC3339),
				RawLine:    line,
			})
		case "Unban":
			addEvent(LogEvent{
				Severity:   "info",
				Category:   "firewall",
				Title:      fmt.Sprintf("fail2ban desbloqueou IP %s (jail: %s)", ip, jail),
				Detail:     "O período de banimento expirou e o IP foi removido da lista de bloqueio.",
				SourceLog:  f2bLog,
				OccurredAt: t.Format(time.RFC3339),
				RawLine:    line,
			})
		case "Found":
			f2bFound[jail]++
			f2bFoundLine[jail] = line
			f2bFoundTime[jail] = t
		}
	}
	// Emit aggregated Found events per jail
	for jail, count := range f2bFound {
		sev := "medium"
		if count >= 50 {
			sev = "high"
		}
		addEvent(LogEvent{
			Severity:   sev,
			Category:   "firewall",
			Title:      fmt.Sprintf("fail2ban detectou %d tentativas na jail '%s'", count, jail),
			Detail:     fmt.Sprintf("O fail2ban está monitorando e contabilizando tentativas. Quando atingir o limite configurado, o IP será banido automaticamente."),
			SourceLog:  f2bLog,
			OccurredAt: f2bFoundTime[jail].Format(time.RFC3339),
			RawLine:    f2bFoundLine[jail],
		})
	}

	// ── Disk usage (direct check, not from log) ───────────────────────────
	dfOut, err := exec.Command("df", "-h", "--output=target,pcent").Output()
	if err == nil {
		reDisk := regexp.MustCompile(`^(\S+)\s+(\d+)%`)
		for _, line := range strings.Split(string(dfOut), "\n") {
			mm := reDisk.FindStringSubmatch(strings.TrimSpace(line))
			if mm == nil {
				continue
			}
			mount := mm[1]
			pct, _ := strconv.Atoi(mm[2])
			if pct < 75 {
				continue
			}
			sev := "medium"
			if pct >= 90 {
				sev = "critical"
			} else if pct >= 85 {
				sev = "high"
			}
			addEvent(LogEvent{
				Severity:   sev,
				Category:   "disk",
				Title:      fmt.Sprintf("Disco %s com %d%% de uso", mount, pct),
				Detail:     fmt.Sprintf("Espaço em disco crítico em '%s'. Limpe logs antigos ou expanda o volume.", mount),
				SourceLog:  "df",
				OccurredAt: time.Now().Format(time.RFC3339),
				RawLine:    line,
			})
		}
	}

	// Limit total events sent per run
	if len(events) > 60 {
		events = events[:60]
	}
	return events
}

// getLogSources reports which log files are readable and shows their last few lines.
func getLogSources() []LogSource {
	paths := []string{
		"/var/log/auth.log",
		"/var/log/syslog",
		"/var/log/fail2ban.log",
		"/var/log/ufw.log",
		"/var/log/kern.log",
	}
	var sources []LogSource
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			sources = append(sources, LogSource{Path: path, Readable: false})
			continue
		}

		// Count lines and collect all for tail
		var allLines []string
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
		for scanner.Scan() {
			allLines = append(allLines, scanner.Text())
		}
		f.Close()

		total := len(allLines)
		tail := allLines
		if len(tail) > 5 {
			tail = tail[len(tail)-5:]
		}

		// Truncate long lines for display
		var trimmed []string
		for _, l := range tail {
			if len(l) > 160 {
				l = l[:160] + "…"
			}
			trimmed = append(trimmed, l)
		}

		sources = append(sources, LogSource{
			Path:      path,
			Readable:  true,
			LineCount: total,
			TailLines: trimmed,
		})
	}
	return sources
}

func main() {
	configData, err := os.ReadFile("/etc/vulnalerts/config.json")
	if err != nil {
		fmt.Println("Arquivo de configuracao não encontrado em /etc/vulnalerts/config.json")
		os.Exit(1)
	}

	var config Config
	if err := json.Unmarshal(configData, &config); err != nil {
		fmt.Println("Erro ao ler configuracao:", err)
		os.Exit(1)
	}

	if config.Endpoint == "" {
		fmt.Println("Endpoint não definido no config.json")
		os.Exit(1)
	}

	osName, osVersion := getOSInfo()
	packages := getPackages(osName)
	security := getSecurityInfo()
	logEvents := getLogEvents()
	logSources := getLogSources()

	payload := Payload{
		OSName:     osName,
		OSVersion:  osVersion,
		Packages:   packages,
		Security:   security,
		LogEvents:  logEvents,
		LogSources: logSources,
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		fmt.Println("Erro ao serializar payload:", err)
		os.Exit(1)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("POST", config.Endpoint, bytes.NewBuffer(payloadBytes))
	if err != nil {
		fmt.Println("Erro ao criar request:", err)
		os.Exit(1)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VulnAlerts-Go-Agent/1.0")

	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("Erro ao enviar dados:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		fmt.Println("Inventario enviado com sucesso.")
	} else {
		body, _ := io.ReadAll(resp.Body)
		fmt.Printf("Falha ao enviar inventario. Status: %d, Resposta: %s\n", resp.StatusCode, string(body))
		os.Exit(1)
	}
}
