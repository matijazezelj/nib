GREEN  := $(shell printf '\033[32m')
YELLOW := $(shell printf '\033[33m')
RED    := $(shell printf '\033[31m')
CYAN   := $(shell printf '\033[36m')
RESET  := $(shell printf '\033[0m')
BOLD   := $(shell printf '\033[1m')

DOCKER_COMPOSE := docker compose --env-file $(CURDIR)/.env

.DEFAULT_GOAL := help

# ==================== Help ====================

help: ## Show this help message
	@echo ""
	@echo "$(BOLD)🌐 NIDS in a Box (NIB)$(RESET)"
	@echo "$(CYAN)One-command network security monitoring with Suricata IDS and CrowdSec$(RESET)"
	@echo ""
	@echo "$(BOLD)Usage:$(RESET)  make <target>"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-24s$(RESET) %s\n", $$1, $$2}'
	@echo ""

# ==================== Network ====================

network: ## Create shared Docker network
	@docker network inspect nib-network >/dev/null 2>&1 || \
		(docker network create nib-network && \
		echo "$(GREEN)✓ Created nib-network$(RESET)")

# ==================== Installation ====================

install: network ## Install all stacks (Suricata + CrowdSec + Storage + Grafana)
	@if [ ! -f .env ]; then \
		echo "$(YELLOW)! No .env file found. Creating from .env.example...$(RESET)"; \
		cp .env.example .env; \
	fi
	@# Auto-generate Grafana password if needed
	@if grep -qE 'GRAFANA_ADMIN_PASSWORD=(CHANGE_ME)?$$' .env 2>/dev/null; then \
		NEW_PASS=$$(openssl rand -base64 18 | tr -d '/+=' | head -c 24); \
		if [ "$$(uname)" = "Darwin" ]; then \
			sed -i '' "s|GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=$$NEW_PASS|" .env; \
		else \
			sed -i "s|GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=$$NEW_PASS|" .env; \
		fi; \
		echo "$(GREEN)✓ Generated Grafana admin password$(RESET)"; \
		echo "  Password: $$NEW_PASS"; \
		echo "  (saved in .env)"; \
	fi
	@$(MAKE) --no-print-directory install-suricata
	@$(MAKE) --no-print-directory install-storage
	@$(MAKE) --no-print-directory install-crowdsec
	@$(MAKE) --no-print-directory install-grafana
	@echo ""
	@echo "$(GREEN)$(BOLD)✓ NIB installed successfully!$(RESET)"
	@echo ""
	@$(MAKE) --no-print-directory info

install-suricata: network ## Install Suricata IDS
	@echo "$(CYAN)Installing Suricata IDS...$(RESET)"
	@cp suricata/config/suricata.yaml suricata/config/active-suricata.yaml
	@$(MAKE) --no-print-directory update-rules
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml up -d
	@echo "$(GREEN)✓ Suricata installed$(RESET)"

install-crowdsec: network ## Install CrowdSec (local bouncer or sensor mode via BOUNCER_MODE)
	@echo "$(CYAN)Installing CrowdSec...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	BMODE=$${BOUNCER_MODE:-local}; \
	wait_for_crowdsec() { \
		echo "$(YELLOW)  Waiting for CrowdSec to initialize...$(RESET)"; \
		for i in $$(seq 1 30); do \
			if docker exec nib-crowdsec cscli version >/dev/null 2>&1; then return 0; fi; \
			sleep 2; \
		done; \
		echo "$(RED)  CrowdSec did not become ready within 60s$(RESET)"; \
		return 1; \
	}; \
	if [ "$$BMODE" = "sensor" ]; then \
		echo "$(YELLOW)  Sensor mode: no local bouncer, LAPI exposed for remote bouncers$(RESET)"; \
		$(DOCKER_COMPOSE) -f crowdsec/compose-sensor.yaml up -d; \
		docker cp crowdsec/config/acquis.yaml nib-crowdsec:/etc/crowdsec/acquis.yaml; \
		docker cp crowdsec/config/profiles.yaml nib-crowdsec:/etc/crowdsec/profiles.yaml; \
		wait_for_crowdsec; \
		echo "$(CYAN)  Generate a bouncer key for your router:$(RESET)"; \
		echo "    docker exec nib-crowdsec cscli bouncers add my-router -o raw"; \
		echo "  Then configure ROUTER_* variables in .env and run:"; \
		echo "    make router-sync"; \
	else \
		if grep -q '^CROWDSEC_BOUNCER_KEY=$$' .env 2>/dev/null || ! grep -q '^CROWDSEC_BOUNCER_KEY=' .env 2>/dev/null; then \
			BOUNCER_KEY=$$(openssl rand -hex 32); \
			if grep -q '^CROWDSEC_BOUNCER_KEY=' .env 2>/dev/null; then \
				if [ "$$(uname)" = "Darwin" ]; then \
					sed -i '' "s|^CROWDSEC_BOUNCER_KEY=.*|CROWDSEC_BOUNCER_KEY=$$BOUNCER_KEY|" .env; \
				else \
					sed -i "s|^CROWDSEC_BOUNCER_KEY=.*|CROWDSEC_BOUNCER_KEY=$$BOUNCER_KEY|" .env; \
				fi; \
			else echo "CROWDSEC_BOUNCER_KEY=$$BOUNCER_KEY" >> .env; fi; \
			echo "$(GREEN)  ✓ Generated bouncer API key$(RESET) (CrowdSec registers it as bouncer 'firewall' on start)"; \
		fi; \
		set -a; . ./.env 2>/dev/null || true; set +a; \
		$(DOCKER_COMPOSE) -f crowdsec/compose.yaml up -d nib-crowdsec; \
		docker cp crowdsec/config/acquis.yaml nib-crowdsec:/etc/crowdsec/acquis.yaml; \
		docker cp crowdsec/config/profiles.yaml nib-crowdsec:/etc/crowdsec/profiles.yaml; \
		wait_for_crowdsec; \
		CROWDSEC_LAPI_URL="http://$${CROWDSEC_API_BIND:-127.0.0.1}:$${CROWDSEC_API_PORT:-8080}"; \
		export CROWDSEC_LAPI_URL CROWDSEC_BOUNCER_KEY; \
		envsubst '$$CROWDSEC_LAPI_URL $$CROWDSEC_BOUNCER_KEY' < crowdsec/config/bouncer.yaml > crowdsec/config/active-bouncer.yaml; \
		$(DOCKER_COMPOSE) -f crowdsec/compose.yaml up -d --build; \
	fi
	@echo "$(GREEN)✓ CrowdSec installed$(RESET)"

install-storage: network ## Install VictoriaLogs + Vector log shipper
	@echo "$(CYAN)Installing storage stack...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	PMODE=$${PRIVACY_MODE:-full}; \
	if [ "$$PMODE" = "alerts-only" ]; then \
		echo "$(YELLOW)  Privacy mode: alerts-only$(RESET)"; \
		echo "  Only IDS alerts + stats shipped to storage (DNS/HTTP/TLS/flow dropped)"; \
		echo "  App-layer fields stripped from alert events"; \
		echo "  $(YELLOW)Dashboards affected: DNS Analysis and TLS & Fingerprints (empty), Overview DNS/TLS/HTTP tiles (empty)$(RESET)"; \
		cp storage/vector-privacy.yaml storage/active-vector.yaml; \
	else \
		cp storage/vector.yaml storage/active-vector.yaml; \
	fi
	@$(DOCKER_COMPOSE) -f storage/compose.yaml up -d
	@echo "$(GREEN)✓ Storage installed$(RESET)"

install-grafana: network ## Install Grafana dashboards
	@echo "$(CYAN)Installing Grafana...$(RESET)"
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml up -d
	@echo "$(GREEN)✓ Grafana installed$(RESET)"

# ==================== Start / Stop / Restart ====================

start: ## Start all stacks
	@echo "$(CYAN)Starting NIB...$(RESET)"
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml up -d
	@$(DOCKER_COMPOSE) -f storage/compose.yaml up -d
	@$(MAKE) --no-print-directory start-crowdsec
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml up -d
	@echo "$(GREEN)✓ All stacks started$(RESET)"

stop: ## Stop all stacks
	@echo "$(CYAN)Stopping NIB...$(RESET)"
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml down 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f crowdsec/compose.yaml down 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f crowdsec/compose-sensor.yaml down 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f storage/compose.yaml down 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml down 2>/dev/null || true
	@echo "$(GREEN)✓ All stacks stopped$(RESET)"

restart: stop start ## Restart all stacks

start-suricata: ## Start Suricata
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml up -d

stop-suricata: ## Stop Suricata
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml down

start-crowdsec: ## Start CrowdSec
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	if [ "$${BOUNCER_MODE:-local}" = "sensor" ]; then \
		$(DOCKER_COMPOSE) -f crowdsec/compose-sensor.yaml up -d; \
	else \
		$(DOCKER_COMPOSE) -f crowdsec/compose.yaml up -d; \
	fi

stop-crowdsec: ## Stop CrowdSec
	@$(DOCKER_COMPOSE) -f crowdsec/compose.yaml down 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f crowdsec/compose-sensor.yaml down 2>/dev/null || true

start-storage: ## Start storage (VictoriaLogs + Vector)
	@$(DOCKER_COMPOSE) -f storage/compose.yaml up -d

stop-storage: ## Stop storage
	@$(DOCKER_COMPOSE) -f storage/compose.yaml down

start-grafana: ## Start Grafana
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml up -d

stop-grafana: ## Stop Grafana
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml down

# ==================== Uninstall ====================

uninstall: ## Uninstall all stacks and remove volumes
	@echo "$(RED)This will remove all NIB containers and data volumes.$(RESET)"
	@read -p "Are you sure? [y/N] " confirm && \
		[ "$$confirm" = "y" ] || [ "$$confirm" = "Y" ] || (echo "Cancelled." && exit 1)
	@$(DOCKER_COMPOSE) -f mcp/compose.yaml down -v 2>/dev/null || true
	@rm -f mcp/secrets/mcp.env mcp/secrets/crowdsec.env
	@$(DOCKER_COMPOSE) -f grafana/compose.yaml down -v 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f crowdsec/compose.yaml down -v 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f crowdsec/compose-sensor.yaml down -v 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f storage/compose.yaml down -v 2>/dev/null || true
	@$(DOCKER_COMPOSE) -f suricata/compose.yaml down -v 2>/dev/null || true
	@docker network rm nib-network 2>/dev/null || true
	@echo "$(GREEN)✓ NIB uninstalled$(RESET)"

# ==================== Status & Health ====================

status: ## Show status of all services
	@echo ""
	@echo "$(BOLD)🌐 NIB Status$(RESET)"
	@echo "$(CYAN)─────────────────────────────────────────$(RESET)"
	@printf "  $(BOLD)%-22s %-12s %s$(RESET)\n" "Service" "Status" "Health"
	@echo "$(CYAN)─────────────────────────────────────────$(RESET)"
	@for svc in nib-suricata nib-crowdsec nib-bouncer-firewall nib-victorialogs nib-vector nib-grafana nib-mcp; do \
		STATUS=$$(docker inspect --format='{{.State.Status}}' $$svc 2>/dev/null || echo "not found"); \
		HEALTH=$$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' $$svc 2>/dev/null || echo "n/a"); \
		if [ "$$STATUS" = "running" ]; then \
			if [ "$$HEALTH" = "healthy" ]; then \
				printf "  %-22s $(GREEN)%-12s$(RESET) $(GREEN)✓ %s$(RESET)\n" "$$svc" "$$STATUS" "$$HEALTH"; \
			elif [ "$$HEALTH" = "unhealthy" ]; then \
				printf "  %-22s $(GREEN)%-12s$(RESET) $(RED)✗ %s$(RESET)\n" "$$svc" "$$STATUS" "$$HEALTH"; \
			else \
				printf "  %-22s $(GREEN)%-12s$(RESET) $(YELLOW)- %s$(RESET)\n" "$$svc" "$$STATUS" "$$HEALTH"; \
			fi; \
		elif [ "$$STATUS" = "not found" ]; then \
			printf "  %-22s $(YELLOW)%-12s$(RESET) -\n" "$$svc" "not installed"; \
		else \
			printf "  %-22s $(RED)%-12s$(RESET) -\n" "$$svc" "$$STATUS"; \
		fi; \
	done
	@echo ""

health: ## Quick health check
	@echo "$(CYAN)Checking health...$(RESET)"
	@docker exec nib-suricata sh -c 'test -d /proc/$$(cat /var/run/suricata/suricata.pid)' 2>/dev/null && \
		echo "  $(GREEN)✓$(RESET) Suricata running" || echo "  $(RED)✗$(RESET) Suricata not running"
	@docker exec nib-crowdsec cscli version >/dev/null 2>&1 && \
		echo "  $(GREEN)✓$(RESET) CrowdSec running" || echo "  $(RED)✗$(RESET) CrowdSec not running"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	curl -sf http://localhost:$${VICTORIALOGS_PORT:-9428}/health >/dev/null 2>&1 && \
		echo "  $(GREEN)✓$(RESET) VictoriaLogs healthy" || echo "  $(RED)✗$(RESET) VictoriaLogs not healthy"; \
	curl -sf http://localhost:$${GRAFANA_PORT:-3001}/api/health >/dev/null 2>&1 && \
		echo "  $(GREEN)✓$(RESET) Grafana healthy" || echo "  $(RED)✗$(RESET) Grafana not healthy"; \
	if docker inspect nib-mcp >/dev/null 2>&1; then \
		curl -sf http://localhost:$${NIB_MCP_PORT:-3031}/healthz >/dev/null 2>&1 && \
		echo "  $(GREEN)✓$(RESET) MCP endpoint healthy" || echo "  $(RED)✗$(RESET) MCP endpoint not healthy"; \
	fi

info: ## Show endpoints and access info
	@echo ""
	@echo "$(BOLD)🌐 NIB Endpoints$(RESET)"
	@echo "$(CYAN)─────────────────────────────────────────$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	echo "  Grafana:        http://localhost:$${GRAFANA_PORT:-3001}"; \
	echo "  VictoriaLogs:   http://localhost:$${VICTORIALOGS_PORT:-9428}"; \
	echo "  CrowdSec API:   http://localhost:$${CROWDSEC_API_PORT:-8080}"; \
	if docker inspect nib-mcp >/dev/null 2>&1; then echo "  MCP (agents):   http://127.0.0.1:$${NIB_MCP_PORT:-3031}/mcp  (make mcp-config)"; fi; \
	echo ""; \
	echo "  Grafana user:   admin"; \
	echo "  Grafana pass:   $${GRAFANA_ADMIN_PASSWORD:-check .env}"; \
	echo ""

# ==================== Logs ====================

logs: ## Tail logs from all services
	@echo "$(CYAN)Tailing all logs (Ctrl+C to stop)...$(RESET)"
	@trap 'kill $$(jobs -p) 2>/dev/null' EXIT; \
	docker logs -f nib-suricata --tail 20 2>/dev/null & \
	docker logs -f nib-crowdsec --tail 20 2>/dev/null & \
	docker logs -f nib-vector --tail 20 2>/dev/null & \
	docker logs -f nib-grafana --tail 20 2>/dev/null & \
	wait

logs-suricata: ## Tail Suricata logs
	@docker logs -f nib-suricata --tail 50

logs-crowdsec: ## Tail CrowdSec logs
	@docker logs -f nib-crowdsec --tail 50

logs-vector: ## Tail Vector logs
	@docker logs -f nib-vector --tail 50

logs-grafana: ## Tail Grafana logs
	@docker logs -f nib-grafana --tail 50

logs-alerts: ## Tail Suricata alert log (fast.log)
	@docker exec nib-suricata tail -f /var/log/suricata/fast.log

# ==================== Shell Access ====================

shell-suricata: ## Shell into Suricata container
	@docker exec -it nib-suricata /bin/bash

shell-crowdsec: ## Shell into CrowdSec container
	@docker exec -it nib-crowdsec /bin/bash

shell-grafana: ## Shell into Grafana container
	@docker exec -it nib-grafana /bin/sh

# ==================== Suricata Rule Management ====================

update-rules: ## Download/update Suricata ET Open rules
	@echo "$(CYAN)Updating Suricata rules...$(RESET)"
	@TMPDIR=$$(mktemp -d); \
	if curl -sSL https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz | \
		tar xz -C "$$TMPDIR"; then \
		cat "$$TMPDIR"/rules/*.rules > "$$TMPDIR/combined.rules" && \
		[ -s "$$TMPDIR/combined.rules" ] && \
		mv "$$TMPDIR/combined.rules" suricata/rules/suricata.rules && \
		echo "$(GREEN)✓ Rules updated$(RESET)" && \
		wc -l suricata/rules/suricata.rules | awk '{printf "  %s rules loaded\n", $$1}'; \
	else \
		echo "$(RED)✗ Failed to download rules. Existing rules preserved.$(RESET)"; \
	fi; \
	rm -rf "$$TMPDIR"

reload-rules: ## Reload Suricata rules without restart
	@echo "$(CYAN)Reloading Suricata rules...$(RESET)"
	@docker exec nib-suricata suricatasc -c "reload-rules" /var/run/suricata/suricata-command.socket
	@echo "$(GREEN)✓ Rules reloaded$(RESET)"

capture-stats: ## Packet capture counters and drop rate for SURICATA_INTERFACE
	@set -a; . ./.env 2>/dev/null || true; set +a; IF=$${SURICATA_INTERFACE:-eth0}; \
	OUT=$$(docker exec nib-suricata suricatasc -c "iface-stat $$IF" /var/run/suricata/suricata-command.socket 2>&1) || { echo "$(RED)✗ $$OUT$(RESET)"; exit 1; }; \
	echo "$$OUT" | python3 -c 'import json,sys; r=json.load(sys.stdin); m=r.get("message"); \
	sys.exit("suricatasc: %s" % m) if r.get("return")!="OK" else None; \
	p,d=m.get("pkts",0),m.get("drop",0); t=p+d; pct=100.0*d/t if t else 0.0; \
	print("  interface %s: %d packets, %d dropped (%.3f%%), %d invalid checksums" % (sys.argv[1],p,d,pct,m.get("invalid-checksums",0))); \
	print("  " + ("OK" if pct<1 else "Suricata is missing traffic: see docs/10g-tuning.md"))' "$$IF"

test-rules: ## Validate Suricata rule syntax
	@echo "$(CYAN)Testing rule syntax...$(RESET)"
	@OUTPUT=$$(docker exec nib-suricata suricata -T -c /etc/suricata/suricata.yaml 2>&1); \
	RC=$$?; \
	echo "$$OUTPUT" | tail -5; \
	if [ $$RC -eq 0 ]; then \
		echo "$(GREEN)✓ Rule test passed$(RESET)"; \
	else \
		echo "$(RED)✗ Rule test failed$(RESET)"; \
		exit 1; \
	fi

# ==================== CrowdSec Management ====================

decisions: ## List active CrowdSec decisions (bans)
	@docker exec nib-crowdsec cscli decisions list

alerts: ## List CrowdSec alerts
	@docker exec nib-crowdsec cscli alerts list

ban: ## Ban an IP (usage: make ban IP=1.2.3.4)
	@if [ -z "$(IP)" ]; then echo "$(RED)Usage: make ban IP=1.2.3.4$(RESET)"; exit 1; fi
	@docker exec nib-crowdsec cscli decisions add --ip $(IP) --duration 24h --reason "manual ban via NIB"
	@echo "$(GREEN)✓ Banned $(IP) for 24h$(RESET)"

unban: ## Unban an IP (usage: make unban IP=1.2.3.4)
	@if [ -z "$(IP)" ]; then echo "$(RED)Usage: make unban IP=1.2.3.4$(RESET)"; exit 1; fi
	@docker exec nib-crowdsec cscli decisions delete --ip $(IP)
	@echo "$(GREEN)✓ Unbanned $(IP)$(RESET)"

collections: ## List installed CrowdSec collections
	@docker exec nib-crowdsec cscli collections list

bouncer-status: ## Check firewall bouncer status
	@docker exec nib-crowdsec cscli bouncers list

metrics: ## Show CrowdSec metrics
	@docker exec nib-crowdsec cscli metrics

# ==================== Router Sync (Sensor Mode) ====================

router-sync: ## Sync CrowdSec decisions to router (one-shot)
	@./scripts/router-sync.sh

router-sync-dry-run: ## Dry-run router sync (show what would change)
	@./scripts/router-sync.sh --dry-run

router-sync-daemon: ## Sync CrowdSec decisions to router (continuous)
	@./scripts/router-sync.sh --daemon

add-router-bouncer: ## Generate a bouncer API key for your router
	@echo "$(CYAN)Generating bouncer key for router...$(RESET)"
	@KEY=$$(docker exec nib-crowdsec cscli bouncers add nib-router-bouncer -o raw 2>/dev/null); \
	if [ -n "$$KEY" ]; then \
		echo "$(GREEN)✓ Bouncer key: $$KEY$(RESET)"; \
		echo ""; \
		echo "  Add to .env:"; \
		echo "    CROWDSEC_LAPI_KEY=$$KEY"; \
		echo ""; \
		echo "  Or for native router bouncers (pfSense/OPNsense plugin):"; \
		echo "    LAPI URL:  http://<nib-host>:$${CROWDSEC_API_PORT:-8080}"; \
		echo "    API Key:   $$KEY"; \
	else \
		echo "$(RED)Failed to generate key. Is CrowdSec running?$(RESET)"; \
	fi

# ==================== Omada Sync (Sensor Mode) ====================

omada-sync: ## Sync CrowdSec decisions to Omada Controller (one-shot)
	@echo "$(CYAN)Syncing CrowdSec decisions to Omada...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	python3 scripts/omada-sync.py

omada-sync-dry-run: ## Dry-run Omada sync (show what would change)
	@echo "$(CYAN)Dry-run Omada sync...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	python3 scripts/omada-sync.py --dry-run

omada-sync-daemon: ## Sync CrowdSec decisions to Omada (continuous)
	@echo "$(CYAN)Starting Omada sync daemon...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	python3 scripts/omada-sync.py --daemon

# ==================== AI Agents (hib, MCP) ====================
#
# Optional. A read-only MCP endpoint over NIB's data for coding agents, meant to
# be used through hib (https://github.com/matijazezelj/hib), whose daemon keeps
# the token and guards every result; and advise / ask, which go through hib too.

NIB_MCP_URL = http://127.0.0.1:$(or $(shell sed -n 's/^NIB_MCP_PORT=//p' .env 2>/dev/null | tail -1),3031)

install-mcp: network ## Install the read-only MCP endpoint for AI agents (hib) - optional
	@echo "$(CYAN)Installing the read-only MCP endpoint...$(RESET)"
	@./scripts/mcp-provision.sh
	@$(DOCKER_COMPOSE) -f mcp/compose.yaml up -d --remove-orphans
	@for i in $$(seq 1 20); do curl -fsS -o /dev/null --max-time 2 $(NIB_MCP_URL)/healthz 2>/dev/null && break; sleep 1; \
		if [ $$i = 20 ]; then echo "$(RED)✗ The MCP endpoint did not come up:$(RESET)"; docker logs --tail 20 nib-mcp 2>&1 | sed 's/^/    /'; exit 1; fi; done
	@echo "$(GREEN)✓ Read-only MCP endpoint at $(NIB_MCP_URL)/mcp$(RESET)"
	@$(MAKE) --no-print-directory mcp-config

mcp-config: ## Show the [mcp.nib] block for hib's config.toml
	@echo ""
	@echo "$(BOLD)Connect hib$(RESET) (0.5.0 or later; X-Hib-Client labels need 0.6.0). Add to $(YELLOW)~/.hib/config.toml$(RESET),"
	@echo "then restart hib's daemon (hib daemon stop; the next hib command starts it):"
	@echo ""
	@echo "  [mcp.nib]"
	@echo "  url = \"$(NIB_MCP_URL)/mcp\""
	@echo "  token_file = \"$(CURDIR)/mcp/secrets/mcp.env\""
	@echo "  token_key = \"NIB_MCP_TOKEN\""
	@echo "  read_only = true"
	@echo "  server = \"nib\""
	@echo "  # sensitive = true   # also offer it in hib's sensitive folders (investigations)"
	@echo "  tools = [\"source_health\", \"alerts\", \"top_signatures\", \"top_talkers\", \"decisions\", \"dns_top\", \"tls_fingerprints\", \"flows_for_ip\"]"
	@echo ""
	@echo "  hib calls the endpoint from its daemon, keeps the token, and guards every result"
	@echo "  (IPs become consistent placeholders) before the model sees it."

uninstall-mcp: ## Remove the MCP endpoint, its tokens and its CrowdSec bouncer
	@$(DOCKER_COMPOSE) -f mcp/compose.yaml down --remove-orphans --timeout 2 2>/dev/null || docker rm -f nib-mcp >/dev/null 2>&1 || true
	@docker exec nib-crowdsec cscli bouncers delete nib-mcp >/dev/null 2>&1 || true
	@rm -f mcp/secrets/mcp.env mcp/secrets/crowdsec.env
	@echo "$(GREEN)✓ MCP endpoint removed$(RESET)"

logs-mcp: ## Tail MCP endpoint logs
	@docker logs -f nib-mcp

advise: ## Ask a model (through hib) what to look at first: make advise [SINCE=24h] [FOCUS="..."] [MODEL=...] [DRY_RUN=1]
	@python3 scripts/advise.py --since '$(subst ','\'',$(or $(SINCE),24h))' --focus '$(subst ','\'',$(FOCUS))' \
		$(if $(MODEL),--model '$(subst ','\'',$(MODEL))') $(if $(DRY_RUN),--dry-run)

ask: ## Ask hib's agent about NIB's data via MCP: make ask Q="..." [SINCE=24h] [MODEL=...]
	@SINCE='$(subst ','\'',$(or $(SINCE),24h))' MODEL='$(subst ','\'',$(MODEL))' HIB='$(subst ','\'',$(or $(HIB),hib))' \
		MCP_URL='$(NIB_MCP_URL)' scripts/ask.sh '$(subst ','\'',$(Q))'

# ==================== Testing ====================

test-alert: ## Trigger a test IDS alert (requires curl + internet)
	@echo "$(CYAN)Triggering test alert...$(RESET)"
	@echo "  Fetching testmynids.org with a known-bad User-Agent (should trigger ET rules)..."
	@curl -sf http://testmynids.org/uid/index.html -H "User-Agent: BlackSun" >/dev/null 2>&1 || true
	@echo "$(GREEN)✓ Test requests sent$(RESET)"
	@echo "  Check 'make logs-alerts' or Grafana in ~30 seconds"

test-dns: ## Generate test DNS queries for dashboard
	@echo "$(CYAN)Generating test DNS queries...$(RESET)"
	@for domain in example.com google.com github.com cloudflare.com wikipedia.org; do \
		nslookup $$domain >/dev/null 2>&1 || true; \
	done
	@echo "$(GREEN)✓ DNS test queries sent$(RESET)"

test-vector: ## Unit-test both Vector pipelines (full and privacy) against real EVE events (needs Docker)
	@./scripts/test-vector.sh

test-bouncer: ## Firewall bouncer end to end in an isolated network namespace: ban, unban, clean rollback (needs Docker)
	@./scripts/test-bouncer.sh

test-mcp: ## MCP endpoint end to end in an isolated stack: auth, read-only, queries, privacy mode (needs Docker)
	@./scripts/test-mcp.sh

# ==================== Utilities ====================

open: ## Open Grafana in browser
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	open "http://localhost:$${GRAFANA_PORT:-3001}" 2>/dev/null || \
	xdg-open "http://localhost:$${GRAFANA_PORT:-3001}" 2>/dev/null || \
	echo "Open http://localhost:$${GRAFANA_PORT:-3001} in your browser"

ps: ## Show running NIB containers
	@docker ps --filter "name=nib-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

check-ports: ## Check if required ports are available
	@echo "$(CYAN)Checking port availability...$(RESET)"
	@set -a; . ./.env 2>/dev/null || true; set +a; \
	for port in $${GRAFANA_PORT:-3001} $${VICTORIALOGS_PORT:-9428} $${CROWDSEC_API_PORT:-8080} $${NIB_MCP_PORT:-3031}; do \
		if lsof -i :$$port >/dev/null 2>&1; then \
			echo "  $(RED)✗$(RESET) Port $$port is in use"; \
		else \
			echo "  $(GREEN)✓$(RESET) Port $$port is available"; \
		fi; \
	done

clean: ## Remove stopped containers and unused images
	@ids=$$(docker ps -aq --filter "name=^nib-" --filter "status=exited" --filter "status=created"); \
	[ -z "$$ids" ] || docker rm $$ids >/dev/null
	@docker image prune -f 2>/dev/null || true
	@echo "$(GREEN)✓ Cleaned up$(RESET)"

audit: ## Audit network exposure and security posture (exits non-zero on failure)
	@./scripts/audit.sh

audit-json: ## Audit with JSON output (for CI)
	@./scripts/audit.sh --json

validate: ## Validate configuration files
	@echo "$(CYAN)Validating configuration...$(RESET)"
	@test -f .env && echo "  $(GREEN)✓$(RESET) .env exists" || echo "  $(RED)✗$(RESET) .env missing (run: cp .env.example .env)"
	@test -f suricata/config/suricata.yaml && echo "  $(GREEN)✓$(RESET) suricata.yaml exists" || echo "  $(RED)✗$(RESET) suricata.yaml missing"
	@test -f crowdsec/config/acquis.yaml && echo "  $(GREEN)✓$(RESET) acquis.yaml exists" || echo "  $(RED)✗$(RESET) acquis.yaml missing"
	@test -f storage/vector.yaml && echo "  $(GREEN)✓$(RESET) vector.yaml exists" || echo "  $(RED)✗$(RESET) vector.yaml missing"
	@test -f suricata/rules/custom.rules && echo "  $(GREEN)✓$(RESET) custom.rules exists" || echo "  $(RED)✗$(RESET) custom.rules missing"
	@for f in vector vector-privacy; do \
		if docker run --rm --tmpfs /var/lib/vector -v "$(CURDIR)/storage/$$f.yaml:/etc/vector/$$f.yaml:ro" \
			timberio/vector:0.43.1-alpine validate --skip-healthchecks /etc/vector/$$f.yaml >/dev/null 2>&1; then \
			echo "  $(GREEN)✓$(RESET) $$f.yaml compiles (vector validate)"; \
		else echo "  $(RED)✗$(RESET) $$f.yaml does not compile: docker run --rm -v $(CURDIR)/storage:/c:ro timberio/vector:0.43.1-alpine validate --skip-healthchecks /c/$$f.yaml"; fi; \
	done
	@for f in mcp/server.py mcp/nibquery.py scripts/advise.py scripts/omada-sync.py; do \
		python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" $$f && echo "  $(GREEN)✓$(RESET) $$f parses" || echo "  $(RED)✗$(RESET) $$f has a syntax error"; \
	done

.PHONY: help network \
	install install-suricata install-crowdsec install-storage install-grafana \
	start stop restart \
	start-suricata stop-suricata start-crowdsec stop-crowdsec \
	start-storage stop-storage start-grafana stop-grafana \
	uninstall \
	status health info \
	logs logs-suricata logs-crowdsec logs-vector logs-grafana logs-alerts \
	shell-suricata shell-crowdsec shell-grafana \
	update-rules reload-rules test-rules capture-stats \
	decisions alerts ban unban collections bouncer-status metrics \
	router-sync router-sync-dry-run router-sync-daemon add-router-bouncer \
	omada-sync omada-sync-dry-run omada-sync-daemon \
	install-mcp mcp-config uninstall-mcp logs-mcp advise ask \
	test-alert test-dns test-vector test-bouncer test-mcp \
	open ps check-ports clean audit audit-json validate
