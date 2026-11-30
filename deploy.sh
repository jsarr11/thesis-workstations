#!/bin/bash
# Continuous Deployment στο Proxmox VM (εκτελείται από τον self-hosted GitHub Actions runner).
# Σταματά στο πρώτο σφάλμα, ώστε το GitHub Action να γίνεται κόκκινο όταν κάτι αποτύχει.
set -euo pipefail

REPO_DIR="$HOME/thesis-workstations"
MANAGER_DIR="$REPO_DIR/manager"
DOCKER_DIR="$REPO_DIR/docker"
BASE_IMAGE="workstation-base:v1"
PROFILES=("developer" "data-analyst" "devops")   # image: workstation-profile:<profile>, Dockerfile.<profile>

echo "=== [CD] Starting Deployment on Proxmox VM ==="

# 1. Τράβηγμα του νέου κώδικα από το GitHub (αποτυγχάνει αν υπάρχουν τοπικές αλλαγές στο VM)
cd "$REPO_DIR"
git pull --ff-only origin main
echo "[+] Code at commit: $(git log -1 --oneline)"

# 2. Το .env υπάρχει μόνο στο VM (δεν είναι στο git)
cd "$MANAGER_DIR"
if [ ! -f .env ]; then
  echo "[ERROR] Λείπει το $MANAGER_DIR/.env — δημιούργησέ το από το .env.example"
  exit 1
fi

# 3. Εγκατάσταση εξαρτήσεων ακριβώς όπως ορίζει το package-lock.json
npm ci --omit=dev

# 3b. Compliance Engine (ξεχωριστή υπηρεσία, χωρίς npm εξαρτήσεις): ρυθμίσεις, εκκίνηση και health check.
#     Πρέπει να τρέχει πριν από τον Manager: χωρίς αυτό κανένα workstation δεν γίνεται deploy (fail-closed).
ENGINE_DIR="$REPO_DIR/compliance-engine"
env_value() { { grep -E "^$1=" "$2" || true; } | tail -1 | cut -d= -f2- | tr -d '[:space:]'; }

if [ ! -f "$ENGINE_DIR/.env" ]; then
  ENGINE_KEY_NEW="$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')"
  ( umask 077; printf 'HOST=127.0.0.1\nPORT=5100\nAPI_KEY=%s\n' "$ENGINE_KEY_NEW" > "$ENGINE_DIR/.env" )
  echo "[+] Δημιουργήθηκε το $ENGINE_DIR/.env με νέο τυχαίο API key"
fi
ENGINE_PORT="$(env_value PORT "$ENGINE_DIR/.env")"; ENGINE_PORT="${ENGINE_PORT:-5100}"
ENGINE_KEY="$(env_value API_KEY "$ENGINE_DIR/.env")"

# Ο Manager χρειάζεται τη διεύθυνση και το ίδιο API key (προστίθενται μόνο αν λείπουν)
[ -n "$(tail -c1 .env)" ] && echo >> .env
if ! grep -q '^COMPLIANCE_ENGINE_URL=' .env; then
  echo "COMPLIANCE_ENGINE_URL=http://127.0.0.1:$ENGINE_PORT" >> .env
  echo "[+] Προστέθηκε το COMPLIANCE_ENGINE_URL στο manager/.env"
fi
if ! grep -q '^COMPLIANCE_ENGINE_API_KEY=' .env; then
  echo "COMPLIANCE_ENGINE_API_KEY=$ENGINE_KEY" >> .env
  echo "[+] Προστέθηκε το COMPLIANCE_ENGINE_API_KEY στο manager/.env"
fi
if [ "$(env_value COMPLIANCE_ENGINE_API_KEY .env)" != "$ENGINE_KEY" ]; then
  echo "[ERROR] Το COMPLIANCE_ENGINE_API_KEY του manager/.env διαφέρει από το API_KEY του compliance-engine/.env"
  exit 1
fi

if pm2 describe compliance-engine >/dev/null 2>&1; then
  pm2 restart compliance-engine --update-env
else
  pm2 start "$ENGINE_DIR/src/server.js" --name compliance-engine --cwd "$ENGINE_DIR"
fi
for i in $(seq 1 15); do
  if curl -fsS "http://127.0.0.1:$ENGINE_PORT/health" >/dev/null 2>&1; then
    echo "[+] Compliance Engine health check OK (port $ENGINE_PORT)"
    break
  fi
  if [ "$i" -eq 15 ]; then
    echo "[ERROR] Το Compliance Engine δεν απαντά στο /health — δες: pm2 logs compliance-engine"
    exit 1
  fi
  sleep 1
done

# 3c. Namespace των workstations με Pod Security Admission (A.8.9): το k3s απορρίπτει μόνο του ό,τι παραβιάζει
#     το επίπεδο baseline. Την πρώτη φορά τα workstations μεταφέρονται από το default στο νέο namespace.
WS_NAMESPACE="workstations"
kc() {
  if [ -f "$HOME/.kube/config" ]; then KUBECONFIG="$HOME/.kube/config" kubectl "$@"; else sudo -n k3s kubectl "$@"; fi
}
kc apply -f "$REPO_DIR/deploy/k8s/workstations-namespace.yaml"
# 3d. A.8.27 (CIS 5.1.5/5.1.6): οι λογαριασμοί default των namespaces να μη δίνουν αυτόματα token στα Pods
#     (compliance-engine/src/harden.js, εκτός kube-system). Αν αποτύχει, η επανεξέταση του cluster το δείχνει ως FAIL.
(cd "$ENGINE_DIR" && node src/harden.js) || echo "[WARN] harden.js απέτυχε: οι λογαριασμοί default δίνουν ακόμα token (CIS 5.1.5)"
CURRENT_NS="$(env_value K8S_NAMESPACE .env)"
if [ "$CURRENT_NS" != "$WS_NAMESPACE" ]; then
  LEFT="$({ kc get pods -n "${CURRENT_NS:-default}" -l managed-by=thesis-manager --no-headers 2>/dev/null || true; } | wc -l)"
  if [ "$LEFT" -gt 0 ]; then
    echo "[ERROR] Υπάρχουν ακόμα $LEFT workstation Pods στο namespace '${CURRENT_NS:-default}'."
    echo "        Τερμάτισέ τα από το /admin (ή: kubectl delete pods,svc,secrets -l managed-by=thesis-manager -n ${CURRENT_NS:-default})"
    echo "        και τρέξε ξανά το deploy (π.χ. Re-run στο GitHub Actions ή bash deploy.sh)."
    exit 1
  fi
  if grep -q '^K8S_NAMESPACE=' .env; then
    sed -i "s/^K8S_NAMESPACE=.*/K8S_NAMESPACE=$WS_NAMESPACE/" .env
  else
    echo "K8S_NAMESPACE=$WS_NAMESPACE" >> .env
  fi
  echo "[+] Τα workstations μεταφέρθηκαν στο namespace '$WS_NAMESPACE' (K8S_NAMESPACE στο manager/.env)"
fi

# 4. Επανεκκίνηση του Manager μέσω PM2 (ή πρώτη εκκίνηση αν δεν υπάρχει)
if pm2 describe manager >/dev/null 2>&1; then
  pm2 restart manager --update-env
else
  pm2 start server.js --name manager
fi
pm2 save

# 5. Workstation images: build όσων λείπουν από το Docker και import όσων λείπουν από το k3s
#    (FORCE_IMAGE_IMPORT=1 για εξαναγκασμένο import όλων στο k3s)
docker_has() { sudo -n docker image inspect "$1" >/dev/null 2>&1; }

echo "=== Checking workstation images (Docker & k3s) ==="
# Ελέγχουμε μόνο τις δύο εντολές που χρειαζόμαστε (λειτουργεί και με τον περιορισμένο κανόνα του deploy/runner-sudoers)
if sudo -n docker info >/dev/null 2>&1 && sudo -n k3s ctr version >/dev/null 2>&1; then
  BUILT_ANY=0
  for profile in "${PROFILES[@]}"; do
    img="workstation-profile:$profile"
    if ! docker_has "$img"; then
      if [ "$(df --output=pcent / | tail -1 | tr -dc '0-9')" -ge 80 ]; then
        echo "[ERROR] Ο δίσκος είναι πάνω από 80% — ακυρώνεται το build του $img για να μη γεμίσει ο δίσκος"
        exit 1
      fi
      if ! docker_has "$BASE_IMAGE"; then
        echo "[+] Build του $BASE_IMAGE (λείπει από το Docker)..."
        sudo -n docker build -f "$DOCKER_DIR/Dockerfile.base" -t "$BASE_IMAGE" "$DOCKER_DIR"
      fi
      echo "[+] Build του $img (λείπει από το Docker) — μπορεί να διαρκέσει μερικά λεπτά..."
      sudo -n docker build -f "$DOCKER_DIR/Dockerfile.$profile" -t "$img" "$DOCKER_DIR"
      BUILT_ANY=1
    fi
  done
  if [ "$BUILT_ANY" = "1" ]; then
    sudo -n docker image prune -f >/dev/null   # σβήνει μόνο dangling layers, όχι images με tag
  fi

  K3S_IMAGES="$(sudo -n k3s ctr -n k8s.io images ls -q)"
  for profile in "${PROFILES[@]}"; do
    img="workstation-profile:$profile"
    if [ "${FORCE_IMAGE_IMPORT:-0}" != "1" ] && grep -qx "docker.io/library/$img" <<< "$K3S_IMAGES"; then
      echo "[=] $img υπάρχει ήδη στο k3s"
    else
      echo "[+] Import του $img στο k3s containerd (namespace k8s.io)..."
      sudo -n docker save "$img" | sudo -n k3s ctr -n k8s.io images import -
    fi
  done

  # 5b. A.8.7: σάρωση των workstation images για malware (ClamAV) από το Compliance Engine (src/malware.js).
  #     Σαρώνονται μόνο όσα δεν έχουν πρόσφατο αποτέλεσμα (24 ώρες) του ίδιου digest· η πρώτη φορά κρατά λίγα λεπτά.
  #     Αν αποτύχει, το deploy συνεχίζει, αλλά ο κανόνας A.8.7 μπλοκάρει τα workstations όσων images δεν σαρώθηκαν.
  SCAN_IMAGES=()
  for profile in "${PROFILES[@]}"; do SCAN_IMAGES+=("workstation-profile:$profile"); done
  echo "=== A.8.7: malware scan of the workstation images (ClamAV) ==="
  (cd "$ENGINE_DIR" && node src/malware.js "${SCAN_IMAGES[@]}")     || echo "[WARN] Η σάρωση για malware δεν ολοκληρώθηκε καθαρά: δες τα μηνύματα [MALWARE] παραπάνω (ο κανόνας A.8.7 μπλοκάρει ό,τι δεν είναι καθαρό)"
else
  echo "[!] Δεν υπάρχει passwordless sudo για τον runner — παραλείπεται ο έλεγχος images (τρέξε το deploy.sh χειροκίνητα)"
fi

# 6. Health check: το deployment θεωρείται επιτυχές μόνο αν ο Manager απαντά
PORT="$(grep -E '^PORT=' .env | cut -d= -f2 | tr -d '[:space:]')"
PORT="${PORT:-5000}"
for i in $(seq 1 15); do
  if curl -fsS "http://localhost:$PORT/api/health" >/dev/null 2>&1; then
    echo "[+] Manager health check OK (port $PORT)"
    break
  fi
  if [ "$i" -eq 15 ]; then
    echo "[ERROR] Ο Manager δεν απαντά στο /api/health — δες: pm2 logs manager"
    exit 1
  fi
  sleep 2
done

# 7. Προειδοποίηση για τον δίσκο (το k3s σβήνει images όταν ο δίσκος γεμίζει)
DISK_USE="$(df --output=pcent / | tail -1 | tr -dc '0-9')"
if [ "$DISK_USE" -ge 80 ]; then
  echo "[!] ΠΡΟΣΟΧΗ: Ο δίσκος είναι στο ${DISK_USE}% — το k3s μπορεί να σβήσει workstation images"
fi

echo "=== [CD] Deployment Completed Successfully! ==="
