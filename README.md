# Secure VPS Agent

Agente open source do [Secure VPS](https://securevps.dev) — um serviço de hardening e monitoramento de CVEs para servidores Ubuntu e Debian.

Este repositório contém **todo o código** que é instalado e executado na sua VPS. Nada oculto.

---

## O que o agente faz

A cada 10 minutos, o agente coleta informações do seu servidor e envia para o painel do Secure VPS via HTTPS:

| Dado coletado | Como coleta | Por quê |
|---|---|---|
| Pacotes instalados | `dpkg --get-selections` | Cruzar com CVEs conhecidos |
| Portas abertas | `ss -tulpn` | Detectar exposição desnecessária |
| Status do UFW | `ufw status` | Verificar se o firewall está ativo |
| Status do fail2ban | `systemctl is-active fail2ban` | Verificar proteção contra brute force |
| Status do unattended-upgrades | `systemctl is-active unattended-upgrades` | Verificar updates automáticos |
| Chaves SSH autorizadas | Verifica `~/.ssh/authorized_keys` do root | Detectar autenticação por chave |
| SO e versão | `/etc/os-release` | Cruzar CVEs com a release correta |

**O agente nunca:**
- Executa comandos remotos
- Abre portas ou escuta conexões
- Armazena dados localmente além do `config.json`
- Envia senhas, chaves privadas SSH ou variáveis de ambiente
- Lê arquivos fora do escopo acima

---

## Dados enviados

O payload enviado é um JSON para o endpoint configurado em `/etc/vulnalerts/config.json`. Exemplo:

```json
{
  "os_name": "debian",
  "os_version": "bookworm",
  "packages": [
    {"name": "openssh-server", "version": "1:9.2p1-2+deb12u3"},
    {"name": "nginx", "version": "1.22.1-9"}
  ],
  "listening_ports": [
    {"port": 22, "proto": "tcp", "addr": "0.0.0.0"},
    {"port": 80, "proto": "tcp", "addr": "0.0.0.0"}
  ],
  "security": {
    "ufw_active": true,
    "fail2ban_active": true,
    "unattended_upgrades_active": true,
    "has_authorized_keys": true
  }
}
```

---

## Verificar o código você mesmo

O agente é um binário Go compilado a partir de um único arquivo: [`main.go`](./main.go).

Para compilar e auditar:

```bash
# Clone o repo
git clone https://github.com/rodrigolima/securevps-agent
cd securevps-agent

# Leia o código
cat main.go

# Compile você mesmo (requer Go 1.21+)
GOOS=linux GOARCH=amd64 go build -o vulnalerts-agent main.go

# Verifique que o binário gerado é idêntico ao distribuído
sha256sum vulnalerts-agent
```

---

## Arquivos instalados

O script de instalação cria apenas:

| Arquivo | Conteúdo |
|---|---|
| `/usr/local/bin/vulnalerts-agent` | Binário compilado |
| `/etc/vulnalerts/config.json` | Endpoint do painel (URL + token) |
| `/etc/systemd/system/vulnalerts.service` | Serviço oneshot (executa e sai) |
| `/etc/systemd/system/vulnalerts.timer` | Timer que aciona a cada 10 minutos |

Para remover tudo: use o script de desinstalação no painel, ou rode manualmente:

```bash
systemctl stop vulnalerts.timer vulnalerts.service
systemctl disable vulnalerts.timer
rm -f /usr/local/bin/vulnalerts-agent
rm -rf /etc/vulnalerts
rm -f /etc/systemd/system/vulnalerts.{service,timer}
systemctl daemon-reload
```

---

## Token de autenticação

O token em `/etc/vulnalerts/config.json` é gerado no momento do cadastro do servidor no painel. Ele identifica **qual servidor** está enviando dados — sem ele, o payload é rejeitado. Se quiser revogar o acesso, basta deletar o servidor no painel.

---

## Licença

MIT — veja [LICENSE](./LICENSE).

O código do painel (backend Django, banco de dados, alertas) é proprietário. Apenas o agente é open source.
