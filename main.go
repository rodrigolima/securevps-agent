package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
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

type Payload struct {
	OSName    string       `json:"os_name"`
	OSVersion string       `json:"os_version"`
	Packages  []Package    `json:"packages"`
	Security  SecurityInfo `json:"security"`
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

	payload := Payload{
		OSName:    osName,
		OSVersion: osVersion,
		Packages:  packages,
		Security:  security,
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
