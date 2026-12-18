# secure-iot: ESP32-S3 SRAM-PUF identity + post-quantum (ML-KEM / ML-DSA) authenticated OTA.
# `make` (or `make help`) lists every target. Machine-specific overrides go in .env
# (copy .env.example); Wi-Fi and server URL for the firmware go in menuconfig (`make config`).

SHELL         := /bin/bash
.DEFAULT_GOAL := help
REPO          := $(abspath $(dir $(firstword $(MAKEFILE_LIST))))
-include $(REPO)/.env

APP_DIR       := $(REPO)/esp32s3/secure_iot_device
BUILD_DIR     := $(APP_DIR)/build
PQC_DIR       := $(REPO)/server/pqc

VENV          ?= $(HOME)/.venvs/secure-iot-pqc
PY            := $(VENV)/bin/python
SECURE_IOT_KEYDIR      ?= $(HOME)/secure-iot-keys
SECURE_IOT_REGISTRY_DB ?= $(PQC_DIR)/state/registry.sqlite3
export SECURE_IOT_KEYDIR SECURE_IOT_REGISTRY_DB

PORT          ?=
BAUD          ?= 230400
PROFILE       ?=
VER           ?=
SECURITY_VERSION ?= 0
RELEASE_DIR   ?= server/signed_v2
SERVER_BIND   ?= 0.0.0.0
SERVER_PORT   ?= 8001
CAPTURE_DIR   ?= $(REPO)/captures
CAPTURE       ?= $(CAPTURE_DIR)/serial-$(shell date +%Y%m%d-%H%M%S).log
LOG           ?=
LOG_ABS        = $(abspath $(LOG))
MAC           ?=

IDF           := idf.py -C $(APP_DIR)
ESPTOOL        = python -m esptool --chip esp32s3 -p $(PORT) -b $(BAUD) --before default-reset --after no-reset

define need_idf
	@command -v idf.py >/dev/null || { echo "ESP-IDF v6.1 is not active in this shell."; \
	  echo "  Run: . \$$IDF_PATH/export.sh   (install: https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32s3/get-started/)"; exit 1; }
endef
define need_venv
	@test -x "$(PY)" || { echo "No Python venv at $(VENV). Run: make setup"; exit 1; }
endef
define need_port
	@test -n "$(PORT)" || { echo "Set the serial port, e.g. make $@ PORT=/dev/cu.usbserial-XXXX (or PORT= in .env)"; exit 1; }
endef

.PHONY: help setup keygen keys-check config config-local show-config profile show-profile build \
        flash-bootloader flash flash-app monitor capture provision-firmware provision provision-flash-nvs \
        release serve serve-legacy devices test test-c test-py audit clean

##@ Getting started
help: ## Show this help
	@echo "secure-iot: make <target> [VAR=value]   (defaults can live in .env, see .env.example)"
	@awk 'BEGIN{FS=":.*## "} /^##@/{printf "\n\033[1m%s\033[0m\n", substr($$0,5)} \
	     /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(REPO)/Makefile
	@echo; echo "First time: make setup -> make keygen -> make config -> make provision-firmware PORT=..."
	@echo "            -> make provision LOG=... -> make serve -> make release VER=N"

setup: ## Create the Python venv, install host tools, check liboqs and ESP-IDF
	@command -v python3 >/dev/null || { echo "python3 not found"; exit 1; }
	@test -x "$(PY)" || { echo "creating venv $(VENV)"; python3 -m venv "$(VENV)"; }
	"$(PY)" -m pip install --quiet --upgrade pip
	"$(PY)" -m pip install --quiet -r $(PQC_DIR)/requirements.txt -r $(REPO)/tools/requirements.txt
	@"$(PY)" -c "import oqs; print('liboqs', oqs.oqs_version(), '| liboqs-python', oqs.oqs_python_version())" \
	  || echo "WARNING: liboqs not usable; build liboqs 0.16.0 into ~/_oqs (server/pqc/README_B0_B1.md section 1)"
	@if command -v idf.py >/dev/null; then idf.py --version; \
	 else echo "NOTE: ESP-IDF not active in this shell (needed for config/build/flash): . \$$IDF_PATH/export.sh"; fi
	@echo "setup done. Next: make keygen"

##@ Keys (private halves live in SECURE_IOT_KEYDIR, default ~/secure-iot-keys, never in the repo)
keygen: ## Generate fresh signing/server/provisioning keys (FORCE=1 backs up and replaces existing keys)
	$(need_venv)
	@if ls "$(SECURE_IOT_KEYDIR)"/*_sk.bin "$(SECURE_IOT_KEYDIR)"/*.pem >/dev/null 2>&1; then \
	  if [ "$(FORCE)" != 1 ]; then \
	    echo "Keys already exist in $(SECURE_IOT_KEYDIR): not touching them."; \
	    echo "  make keys-check        re-validate them and rewrite the public keys/headers"; \
	    echo "  make keygen FORCE=1    move them to a dated backup and create NEW keys"; \
	    echo "                         (every device then needs the new firmware over USB)"; \
	    exit 1; fi; \
	  bak="$(SECURE_IOT_KEYDIR).bak-$$(date +%Y%m%d-%H%M%S)"; mv "$(SECURE_IOT_KEYDIR)" "$$bak"; \
	  echo "old keys moved to $$bak"; fi
	cd $(PQC_DIR) && "$(PY)" gen_headers.py --keydir "$(SECURE_IOT_KEYDIR)" --fresh
	@echo; echo "Back up $(SECURE_IOT_KEYDIR) offline now. keys/*.pem, keys/*_pk.bin and the *_pk.h headers are public."

keys-check: ## Re-validate existing keys; rewrite public keys + firmware headers (never creates or rotates)
	$(need_venv)
	cd $(PQC_DIR) && "$(PY)" gen_headers.py --keydir "$(SECURE_IOT_KEYDIR)"

##@ Firmware configuration
config: ## Set Wi-Fi SSID/password and server URLs (idf.py menuconfig -> "Secure IoT device")
	$(need_idf)
	$(IDF) menuconfig
	@$(MAKE) --no-print-directory show-config

config-local: ## Regenerate sdkconfig from sdkconfig.defaults + your sdkconfig.local (old one -> sdkconfig.bak)
	$(need_idf)
	@test -f $(APP_DIR)/sdkconfig.local || { echo "No sdkconfig.local: cp $(APP_DIR)/sdkconfig.local.example $(APP_DIR)/sdkconfig.local and edit it"; exit 1; }
	@if [ -f $(APP_DIR)/sdkconfig ]; then mv $(APP_DIR)/sdkconfig $(APP_DIR)/sdkconfig.bak; echo "old sdkconfig -> sdkconfig.bak"; fi
	$(IDF) reconfigure >/dev/null
	@$(MAKE) --no-print-directory show-config

show-config: ## Print the firmware's Wi-Fi/server settings (password masked)
	@test -f $(APP_DIR)/sdkconfig || { echo "no sdkconfig yet: make config (or make build)"; exit 0; }
	@grep -E '^CONFIG_SECURE_IOT_|^# CONFIG_SECURE_IOT_' $(APP_DIR)/sdkconfig \
	  | sed -E 's/(PASSWORD=)"(.+)"/\1"********"/'

profile: ## Switch main.c build profile: PROFILE=release|i1|i1-ds|legacy|provision VER=N
	@test -n "$(PROFILE)" -a -n "$(VER)" || { echo "usage: make profile PROFILE=release VER=15"; exit 1; }
	python3 $(REPO)/tools/set_fw_profile.py $(APP_DIR) $(PROFILE) --version $(VER)

show-profile: ## Show the build switches currently set in main.c
	@python3 $(REPO)/tools/set_fw_profile.py $(APP_DIR) --show

##@ Build and flash (board on the UART connector)
build: ## Build firmware (optional PROFILE=... VER=N switches main.c first)
	$(need_idf)
	@if [ -n "$(PROFILE)" ]; then test -n "$(VER)" || { echo "PROFILE needs VER=N"; exit 1; }; \
	  python3 $(REPO)/tools/set_fw_profile.py $(APP_DIR) $(PROFILE) --version $(VER); fi
	$(IDF) build
	@python3 $(REPO)/tools/set_fw_profile.py $(APP_DIR) --show | grep -E 'CURRENT_FIRMWARE_VERSION|CLASSICAL_FALLBACK|ENROLL'
	@grep -q '^CONFIG_SECURE_IOT_WIFI_SSID=""' $(APP_DIR)/sdkconfig && \
	  echo "NOTE: Wi-Fi SSID is empty: the device will boot but skip OTA. Run make config." || true

flash-bootloader: ## Flash ONLY the bootloader (0x0, has the SRAM-PUF hook). NVS/otadata/apps untouched
	$(need_idf)
	$(need_port)
	cd $(BUILD_DIR) && $(ESPTOOL) write-flash @flash_bootloader_args
	@echo "Done. Unplug USB for ~10 s and plug back in: only a cold boot gives a fresh PUF sample."

flash: ## Flash bootloader + partition table + otadata + app (ota_0). Does NOT erase NVS
	$(need_idf)
	$(need_port)
	@echo "Writes 0x0 bootloader, 0x8000 partition table, 0xf000 otadata (boot slot -> ota_0), 0x20000 app."
	@echo "NVS (0x9000: PUF helper record, ota/max_ver) is NOT written or erased."
	cd $(BUILD_DIR) && $(ESPTOOL) write-flash @flash_args
	@echo "Done. Unplug USB for ~10 s and plug back in (cold boot)."

flash-app: ## Flash only the app into ota_0 (0x20000). If otadata selects ota_1 it will not run: use flash
	$(need_idf)
	$(need_port)
	cd $(BUILD_DIR) && $(ESPTOOL) write-flash @flash_app_args

capture: ## Record the serial console to captures/ without resetting the board (Ctrl+] to stop)
	$(need_venv)
	$(need_port)
	@mkdir -p $(CAPTURE_DIR); echo "logging to $(CAPTURE)"
	"$(PY)" -m serial.tools.miniterm --raw --dtr 0 --rts 0 $(PORT) 115200 2>&1 | tee $(CAPTURE)

monitor: ## idf.py monitor (it resets the chip: a warm reset, so the PUF key is NOT rebuilt; use capture)
	$(need_idf)
	$(need_port)
	$(IDF) -p $(PORT) monitor

##@ One-time USB provisioning (per device)
provision-firmware: ## Step 1: build + flash the provisioning image (PUF enroll + [PQC_EK] print). VER=N PORT=...
	@test -n "$(VER)" || { echo "usage: make provision-firmware VER=14 PORT=/dev/cu...."; exit 1; }
	$(MAKE) --no-print-directory build PROFILE=provision VER=$(VER)
	$(MAKE) --no-print-directory flash
	@echo; echo "Step 2: make capture PORT=$(PORT), then unplug/replug USB once (cold boot)."
	@echo "        Wait for [PUF_BODY] END and [PQC_EK] END, press Ctrl+], then:"
	@echo "        make provision LOG=<the capture file> PORT=$(PORT)"

provision: ## Step 3: sign the PUF helper record + register the device. LOG=capture [MAC=aa:bb:..]
	$(need_venv)
	@test -n "$(LOG)" -a -f "$(LOG_ABS)" || { echo "usage: make provision LOG=captures/serial-....log [MAC=..]"; exit 1; }
	@mac="$(MAC)"; if [ -z "$$mac" ]; then mac=$$(sed -n 's/.*\[PUF_MAC\] \([0-9a-fA-F:]*\).*/\1/p' "$(LOG_ABS)" | tail -1); fi; \
	 test -n "$$mac" || { echo "no [PUF_MAC] line in $(LOG); pass MAC= from: python -m esptool -p PORT read-mac"; exit 1; }; \
	 out="$(CAPTURE_DIR)/provision-$${mac//:/}"; mkdir -p "$$out"; set -e; \
	 "$(PY)" $(REPO)/tools/puf_provision.py sign --log "$(LOG_ABS)" --mac "$$mac" --pub $(REPO)/keys/provisioning_public.pem --out "$$out/record_v2.bin"; \
	 "$(PY)" $(REPO)/tools/puf_provision.py verify --record "$$out/record_v2.bin" --pub $(REPO)/keys/provisioning_public.pem --mac "$$mac"; \
	 "$(PY)" $(REPO)/tools/puf_provision.py nvs --record "$$out/record_v2.bin" --out "$$out/nvs_good.bin"; \
	 cd $(PQC_DIR) && "$(PY)" register_device.py add --log "$(LOG_ABS)" --mac "$$mac"; \
	 echo; echo "Step 4: make provision-flash-nvs NVS=$$out/nvs_good.bin PORT=$(PORT) CONFIRM=yes"; \
	 echo "Step 5: make build PROFILE=release VER=<N> && make flash PORT=$(PORT), then cold boot."

provision-flash-nvs: ## Step 4: write the signed record's NVS image at 0x9000 (REPLACES all of NVS) CONFIRM=yes
	$(need_idf)
	$(need_port)
	@test -f "$(NVS)" || { echo "usage: make provision-flash-nvs NVS=captures/provision-<mac>/nvs_good.bin CONFIRM=yes"; exit 1; }
	@test "$(CONFIRM)" = yes || { echo "This replaces the WHOLE nvs partition (any existing PUF record and"; \
	  echo "ota/max_ver are lost). Only for first provisioning or deliberate re-provisioning."; \
	  echo "Back up first: python -m esptool -p $(PORT) read-flash 0x9000 0x6000 nvs_backup.bin"; \
	  echo "Then re-run with CONFIRM=yes."; exit 1; }
	$(ESPTOOL) write-flash 0x9000 "$(NVS)"

##@ Releases and server
release: ## Build the release profile and dual-sign (ML-DSA-44 + ECDSA) manifest v2 into RELEASE_DIR. VER=N
	$(need_venv)
	@test -n "$(VER)" || { echo "usage: make release VER=15 (must be newer than every released version)"; exit 1; }
	$(MAKE) --no-print-directory build PROFILE=release VER=$(VER)
	cd $(PQC_DIR) && "$(PY)" sign_manifest_v2.py sign --bin $(BUILD_DIR)/secure_iot_device.bin \
	  --version $(VER) --security-version $(SECURITY_VERSION) --out $(REPO)/$(RELEASE_DIR)
	@echo "Release v$(VER) in $(RELEASE_DIR). Devices pick it up from make serve."

serve: ## Run the PQC OTA server (pqc_ota_server.py) on SERVER_BIND:SERVER_PORT, log to captures/
	$(need_venv)
	@mkdir -p $(CAPTURE_DIR)
	cd $(PQC_DIR) && "$(PY)" pqc_ota_server.py --host $(SERVER_BIND) --port $(SERVER_PORT) \
	  --release-dir $(REPO)/$(RELEASE_DIR) --db "$(SECURE_IOT_REGISTRY_DB)" 2>&1 \
	  | tee -a $(CAPTURE_DIR)/server-$(shell date +%Y%m%d).log

serve-legacy: ## Run the classical HTTP server (port 8000, server/signed/) for legacy/i1 profiles
	python3 $(REPO)/server/ota_http_server.py

devices: ## List registered devices (status, max_ver, last seen)
	$(need_venv)
	cd $(PQC_DIR) && "$(PY)" register_device.py list

##@ Quality
test: test-c test-py ## Run every host test (C + Python) and the release-profile check
	@echo; echo "ALL HOST TESTS PASSED"

test-c: ## Host C tests: puf_fe, pqc_selftest (KATs), pqc_session (+ manifest) with -Werror
	sh $(APP_DIR)/components/puf_fe/test/run_host_tests.sh
	bash $(APP_DIR)/components/pqc_selftest/test/run_host_tests.sh
	bash $(APP_DIR)/components/pqc_session/test/run_host_tests.sh

test-py: ## Python: Track B gates, fe_reference, puf_provision, i1_report selftests, profile check
	$(need_venv)
	cd $(PQC_DIR) && PATH="$(VENV)/bin:$$PATH" ./run_b_gates.sh
	"$(PY)" $(REPO)/tools/fe_reference.py selftest | tail -1
	"$(PY)" $(REPO)/tools/puf_provision.py selftest | tail -1
	"$(PY)" $(REPO)/tools/i1_report.py --selftest
	python3 $(REPO)/tools/set_fw_profile.py $(APP_DIR) release --check

audit: ## Scan everything git would publish for keys, Wi-Fi credentials, personal paths, LAN IPs
	@bash $(REPO)/tools/secret_scan.sh

clean: ## Remove build output and caches (keeps keys, sdkconfig, captures and NVS backups)
	rm -rf $(BUILD_DIR)
	find $(REPO) -name __pycache__ -type d -not -path '*/v6.1/*' -prune -exec rm -rf {} +
