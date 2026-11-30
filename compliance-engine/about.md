# Compliance Engine

> Αυτόνομο εργαλείο ελέγχου συμμόρφωσης (compliance) και αυτόματης αποκατάστασης (auto-remediation) για workloads σε Kubernetes, με βάση το ISO/IEC 27001:2022 Annex A.8 και τα CIS Benchmarks.

**Κατάσταση (v0.8.0):** λειτουργεί το API (`/evaluate`) με επτά κανόνες, **A.8.9 Configuration management**, **A.8.28 Secure coding**, **A.8.2 Privileged access rights**, **A.8.6 Capacity management**, **A.8.31 Separation of environments**, **A.8.12 Data leakage prevention** και **A.8.7 Protection against malware** (σάρωση κάθε image με ClamAV, `/images/scan`), μαζί με την επανεξέταση του cluster (`/cluster/scan`: kube-bench + Pod Security Admission), της οποίας η μέτρηση διορθώνεται στον κόμβο (**A.8.27 Secure system architecture**). Η πλατφόρμα της διπλωματικής το χρησιμοποιεί σε κάθε deploy.

---

## Τι είναι

Το Compliance Engine ελέγχει κάθε workload που πάει να σηκωθεί σε ένα Kubernetes cluster απέναντι σε ένα σύνολο κανόνων ασφαλείας. Ό,τι μπορεί να διορθωθεί το διορθώνει αυτόματα, ό,τι δεν μπορεί το απορρίπτει, και καταγράφει κάθε απόφαση ως αποδεικτικό στοιχείο (audit evidence) για έναν auditor.

Είναι **ξεχωριστό από την πλατφόρμα** που δημιουργεί τα workloads. Η πλατφόρμα της διπλωματικής (on-demand workstations) είναι ο πρώτος χρήστης του, αλλά το εργαλείο δεν εξαρτάται από αυτήν και μπορεί να χρησιμοποιηθεί από οποιοδήποτε σύστημα κάνει deploy σε Kubernetes.

## Γιατί ξεχωριστό εργαλείο

- **Μεταφέρσιμο:** το ίδιο εργαλείο λειτουργεί με οποιαδήποτε πλατφόρμα και σε οποιοδήποτε cluster (on-prem ή cloud).
- **Ανεξάρτητο από γλώσσα:** τρέχει ως υπηρεσία και επικοινωνεί μέσω HTTP.
- **Χωρίς εξαρτήσεις:** μόνο Node.js, καμία εξωτερική βιβλιοθήκη.
- **Μετρήσιμο:** μπορεί να τρέξει πάνω σε οποιοδήποτε manifest και να δώσει σύγκριση «πριν / μετά».
- **Διαχωρισμός καθηκόντων (ISO A.5.3):** οι κανόνες ασφαλείας και τα αποδεικτικά ανήκουν στο εργαλείο, όχι στην πλατφόρμα.

## Τρόποι χρήσης

```
                      ┌──────────── Compliance Engine ─────────────────────────────────────┐
Πλατφόρμα ───────────► POST /evaluate     έλεγχος + διόρθωση πριν από το deploy      ✅ v0.6
Πλατφόρμα ───────────► POST /cluster/scan επανεξέταση cluster (kube-bench + PSA)    ✅ v0.1
Πλατφόρμα / deploy ──► POST /images/scan  σάρωση images για malware (ClamAV)       ✅ v0.8
Οποιοσδήποτε (kubectl) ► Admission Webhook  έλεγχος ό,τι μπαίνει στο cluster          σχέδιο
CI/CD ───────────────► CLI                έλεγχος αρχείων YAML πριν από το merge     σχέδιο
Υπεύθυνος ασφαλείας ─► UI                 κανόνες ON/OFF, reports                    σχέδιο
                      └────────────────────────────────────────────────────────────────────┘
```

Μέχρι να υπάρξει το δικό του UI, οι διακόπτες ON/OFF των κανόνων βρίσκονται στην πλατφόρμα που το καλεί, και στέλνονται σε κάθε κλήση του `/evaluate`. Έτσι το εργαλείο δεν κρατά καμία ρύθμιση πλατφόρμας.

## Πώς αποφασίζει

Για κάθε κανόνα και κάθε έλεγχο (check) του κανόνα:

| Αποτέλεσμα ελέγχου | Σημασία |
|---|---|
| `PASS` | Η ρύθμιση είναι ήδη συμμορφούμενη |
| `REMEDIATED` | Διορθώθηκε αυτόματα στο manifest (φαίνεται η τιμή πριν και μετά) |
| `BLOCKED` | Δεν διορθώνεται χωρίς να χαλάσει το workload → **το deployment απορρίπτεται** (`DENY`) |
| `VIOLATION_NOT_ENFORCED` | Υπάρχει παράβαση, αλλά ο κανόνας είναι απενεργοποιημένος (εξαίρεση ορατή στον auditor) |

Ο έλεγχος τρέχει **και όταν ο κανόνας είναι OFF**: το manifest δεν αλλάζει, αλλά το report καταγράφει την παράβαση και ποιος απενεργοποίησε τον κανόνα και πότε.

## Κανόνες

Κάθε κανόνας είναι ανεξάρτητο module στο `src/rules/` που δηλώνει τον έλεγχο του ISO, την πηγή (CIS), τους ελέγχους του και πώς διορθώνεται ο καθένας. Νέος κανόνας = νέο αρχείο + μία γραμμή στο `src/rules/index.js`.

### Υλοποιημένοι

**A.8.9 Configuration management**: CIS Kubernetes Benchmark v1.8, §5.2

| CIS | Έλεγχος | Αν παραβιάζεται |
|---|---|---|
| 5.2.3 | `hostPID` | διόρθωση σε `false` |
| 5.2.4 | `hostIPC` | διόρθωση σε `false` |
| 5.2.5 | `hostNetwork` | διόρθωση σε `false` |
| 5.2.6 | `allowPrivilegeEscalation` (κάθε container και init container) | διόρθωση σε `false` |
| 5.2.12 | `hostPath` volumes | μπλοκάρισμα |
| 5.2.13 | `hostPort` | μπλοκάρισμα |

Επανεξέταση του cluster (το «reviewed» του A.8.9), `POST /cluster/scan`:

| Έλεγχος | Πώς |
|---|---|
| CIS Kubernetes Benchmark για το cluster (nodes, control plane, policies) | **kube-bench** (`aquasec/kube-bench:v0.15.6`), ως Job στο namespace `compliance-system`. Αναγνωρίζει μόνο του το k3s και διαλέγει το αντίστοιχο benchmark |
| Pod Security Admission στα namespaces των workloads (CIS 5.2.1, δεύτερη γραμμή άμυνας) | έλεγχος των labels `pod-security.kubernetes.io/*`: `enforce: baseline` ή `restricted` = συμμορφούμενο |
| **A.8.27**: σωστή μέτρηση (v0.7.0) | Το kube-bench τρέχει με δικό του ServiceAccount (`kube-bench`) με δικαίωμα **μόνο ανάγνωσης** (get/list) σε ρόλους RBAC, service accounts, pods και namespaces, ώστε οι έλεγχοι 5.1.x να μετρούν αντί να αποτυγχάνουν με Forbidden. Στο k3s τα ορίσματα του API server, του controller manager, του scheduler και του kubelet φαίνονται μόνο στο log της υπηρεσίας, και το `journalctl` του κόμβου δεν τρέχει μέσα στο container του kube-bench: ο engine, που τρέχει στον ίδιο κόμβο, ξαναμετρά αυτούς τους ελέγχους (21 του k3s CIS) με `journalctl -b -u k3s` και τα ίδια κριτήρια, και γράφει την τιμή που βρήκε (`observed`) και την αρχική κατάσταση του kube-bench (`kube_bench_status`). Οι χειροκίνητοι έλεγχοι μένουν WARN. Τα σύνολα του kube-bench κρατιούνται ως `totals_reported_by_kube_bench` |
| **A.8.27**: τα ευρήματα που έμειναν (v0.7.1) | Το Job βλέπει το `/var/lib/cni` (μόνο ανάγνωση) για τους ελέγχους 1.1.9/1.1.10 των αρχείων CNI. Το 1.2.26 (`--etcd-cafile`) γράφεται INFO «δεν ισχύει» όταν το k3s δεν έχει etcd (`--etcd-servers=unix://kine.sock`, SQLite). CIS 5.1.5/5.1.6: το `src/harden.js` (το τρέχει το `deploy.sh`) βάζει `automountServiceAccountToken: false` στους λογαριασμούς `default` όλων των namespaces εκτός του `kube-system`· οι λογαριασμοί του `compliance-system` δεν δίνουν αυτόματα token, και το kube-bench παίρνει το δικό του ρητά (projected volume, 1 ώρα). Το 1.1.20 (πιστοποιητικά 644) μένει FAIL με αιτιολογημένη αποδοχή: τα πιστοποιητικά είναι δημόσια στοιχεία, τα κλειδιά είναι 600 (1.1.21 PASS) και το k3s τα ξαναγράφει 644 σε κάθε ανανέωση |

Κάθε scan αποθηκεύεται ως **cluster-logs** (με SHA-256), και το τελευταίο scan μπαίνει αυτούσιο στην ενότητα `cluster_review` κάθε report αξιολόγησης (workspace-logs). Το εργαλείο **δεν** αποφασίζει πότε τρέχει: η πλατφόρμα το καλεί (π.χ. καθημερινά, σε κάθε deploy, κατ' απαίτηση).

**A.8.28 Secure coding**: CIS Kubernetes Benchmark v1.8, §5.2.7 (Minimize the admission of root containers)

| CIS | Έλεγχος | Αν παραβιάζεται |
|---|---|---|
| 5.2.7a | `runAsNonRoot: true` στο Pod (ή σε όλα τα containers) | διόρθωση: `runAsNonRoot: true` στο Pod. Αν είναι ρητά `false` στο Pod: μπλοκάρισμα |
| 5.2.7b | ρητό root: `runAsUser: 0` (Pod ή container) ή `runAsNonRoot: false` σε container | μπλοκάρισμα |

Ο κανόνας **δεν** ορίζει UID (`runAsUser`): κάθε πλατφόρμα έχει τα δικά της images και UID. Με `runAsNonRoot: true` το kubelet αρνείται να ξεκινήσει container που θα έτρεχε ως root. Προϋπόθεση: το image να δηλώνει αριθμητικό χρήστη (π.χ. `USER 1000`), αλλιώς το kubelet δεν μπορεί να το επαληθεύσει και το container δεν ξεκινά.

**A.8.2 Privileged access rights**: CIS Kubernetes Benchmark v1.8, §5.2.2, §5.2.8, §5.2.9, §5.2.10 (privileged containers και Linux capabilities)

| CIS | Έλεγχος | Αν παραβιάζεται |
|---|---|---|
| 5.2.10 | `capabilities.drop: ["ALL"]` σε κάθε container και init container | διόρθωση: `drop: ["ALL"]` (άλλα `drop` αντικαθίστανται, το `ALL` τα περιέχει) |
| 5.2.2 | `privileged: true` | μπλοκάρισμα |
| 5.2.8 | `NET_RAW` (ή `ALL`) στο `capabilities.add` | μπλοκάρισμα |
| 5.2.9 | άλλο capability στο `capabilities.add` (επιτρέπεται μόνο το `NET_BIND_SERVICE`) | μπλοκάρισμα |

Χωρίς ρύθμιση, το container runtime δίνει σε κάθε container ένα προεπιλεγμένο σύνολο capabilities (π.χ. `CHOWN`, `SETUID`, `NET_RAW`), που ισχύουν όταν μια διεργασία γίνει root (π.χ. με `sudo`). Με `drop: ["ALL"]` ακόμη και ο root μέσα στο container δεν έχει κανένα προνόμιο του πυρήνα. Ό,τι ζητά ρητά το manifest (`privileged`, `capabilities.add`) δεν αλλάζει σιωπηλά, αφού το workload μπορεί να το χρειάζεται: το deployment μπλοκάρεται.

**A.8.6 Capacity management**: Kubernetes resource requests και limits (τεκμηρίωση του Kubernetes· NSA/CISA Kubernetes Hardening Guide)

| Έλεγχος | Τι κοιτάει | Αν παραβιάζεται |
|---|---|---|
| A86-1 | `resources.requests` και `resources.limits` για `cpu` και `memory` σε κάθε container και init container | διόρθωση: όσα λείπουν συμπληρώνονται με τις τιμές της πλατφόρμας· όσα υπάρχουν μένουν |
| A86-2 | άκυρη ποσότητα ή `requests` μεγαλύτερα από τα `limits` | μπλοκάρισμα (αλλιώς το Kubernetes θα απέρριπτε το Pod με ασαφές σφάλμα) |

Ο κανόνας έχει **παραμέτρους**: η πλατφόρμα στέλνει μαζί με τον κανόνα τις τιμές του profile, ως αντικείμενο ή ως κείμενο `requests.cpu=250m, requests.memory=512Mi, limits.cpu=1, limits.memory=1Gi`. Ό,τι δεν δίνεται παίρνει την προεπιλογή του εργαλείου (οι παραπάνω τιμές). Αν οι τιμές της πλατφόρμας είναι άκυρες, το εργαλείο **δεν μαντεύει**: το deployment μπλοκάρεται. Το report γράφει ποιες τιμές χρησιμοποιήθηκαν και από πού ήρθαν (`parameters.source`: `platform` ή `engine-default`). Χωρίς limits ένα workload μπορεί να εξαντλήσει τη μνήμη ή τη CPU του κόμβου και να ρίξει τα υπόλοιπα· με limits το kubelet το περιορίζει (CPU) ή το τερματίζει (OOM) χωρίς να επηρεαστούν τα άλλα.

**A.8.31 Separation of development, test and production environments**: CIS Kubernetes Benchmark v1.8, §5.7.1 και §5.7.4 (namespaces ως διοικητικά όρια· όχι στο `default`)

| Έλεγχος | Τι κοιτάει | Αν παραβιάζεται |
|---|---|---|
| A831-1 | `metadata.namespace` του workload | λείπει: διόρθωση με το namespace της πλατφόρμας· `default`, `kube-system`, `kube-public`, `kube-node-lease` ή άλλο από αυτό της πλατφόρμας: μπλοκάρισμα |
| A831-2 | label `environment` στο Pod (ή στο Pod template) | λείπει: διόρθωση με το περιβάλλον της πλατφόρμας· άλλη τιμή: μπλοκάρισμα |

Παράμετροι: `namespace=workstations, environment=development` (κείμενο ή αντικείμενο). Χωρίς `namespace`, ένα manifest χωρίς namespace μπλοκάρεται, γιατί το εργαλείο δεν ξέρει πού ανήκει· το `environment` έχει προεπιλογή `development`. Ρητό namespace δεν αλλάζει σιωπηλά. Το label επιτρέπει σε NetworkPolicies, quotas και ελέγχους να ξεχωρίζουν τα περιβάλλοντα.

**A.8.12 Data leakage prevention**: CIS Kubernetes Benchmark v1.8, §5.4.1 (secrets ως αρχεία, όχι ως μεταβλητές)· NSA/CISA Kubernetes Hardening Guide και CIS Docker Benchmark (root filesystem μόνο για ανάγνωση)

| Έλεγχος | Τι κοιτάει | Αν παραβιάζεται |
|---|---|---|
| A812-1 | `securityContext.readOnlyRootFilesystem` σε κάθε container και init container | λείπει: διόρθωση σε `true` και ένα `emptyDir` για κάθε εγγράψιμο φάκελο της πλατφόρμας που δεν έχει ήδη volume· ρητό `false`: μπλοκάρισμα |
| A812-2 | μεταβλητή με όνομα κωδικού/κλειδιού (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY` κ.λπ.) και ρητή τιμή `value` | μπλοκάρισμα· η τιμή δεν γράφεται στο report, μόνο το όνομα της μεταβλητής |
| CIS-5.4.1 | `env[].valueFrom.secretKeyRef` και `envFrom[].secretRef` | μπλοκάρισμα (η εφαρμογή πρέπει να διαβάζει το secret από αρχείο) |

Παράμετροι: `writable=/home/workspace, /tmp` (κείμενο ή αντικείμενο `{ writable: [...] }`). Χωρίς παραμέτρους εγγράψιμο είναι μόνο το `/tmp`. Φάκελος του συστήματος (`/usr`, `/etc`, `/bin`, `/lib`, `/proc`, `/sys`, `/dev` κ.λπ.) ή άκυρο path δεν γίνεται δεκτό, γιατί ένα volume εκεί θα έκρυβε τα αρχεία του image: ο κανόνας μπλοκάρει. Τα εγγράψιμα volumes είναι `emptyDir`: ζουν όσο το Pod, όπως και σήμερα τα αρχεία του container.

**A.8.7 Protection against malware**: σάρωση κάθε container image με **ClamAV** πριν τρέξει (NIST SP 800-190 §4.1.3, embedded malware). Το CIS Benchmark δεν καλύπτει malware, και το Trivy ψάχνει ευπάθειες (CVEs), όχι κακόβουλο κώδικα.

| Έλεγχος | Τι κοιτάει | Αν παραβιάζεται |
|---|---|---|
| A87-1 | για κάθε container και init container: το τελευταίο οριστικό αποτέλεσμα σάρωσης του **ίδιου digest** του image, όπως το έχει το containerd του κόμβου | μολυσμένο (`INFECTED`), χωρίς σάρωση (`NOT_SCANNED`, και όταν σαρώθηκε μόνο παλαιότερο build), άγνωστο image (`UNKNOWN_IMAGE`) ή καθαρό αλλά παλαιότερο από `max_age_days` (`SCAN_OUTDATED`): μπλοκάρισμα |

Παράμετροι: `max_age_days=30` (πόσες μέρες ισχύει ένα καθαρό αποτέλεσμα· οι υπογραφές του ClamAV ανανεώνονται καθημερινά). Ο κανόνας δεν διορθώνει τίποτα: ένα μολυσμένο image δεν «διορθώνεται» στο manifest. Στο report, κάθε έλεγχος γράφει ως `evidence` ποια σάρωση τον επέτρεψε (`scan_id`, SHA-256 του image-logs, digest, έκδοση και βάση του ClamAV).

Η σάρωση (`src/malware.js`, CLI `node src/malware.js [--force] <image>…` ή `POST /images/scan`):

1. Έλεγχος πόρων: χωρίς `MALWARE_MIN_AVAILABLE_MB` (1536) ελεύθερη μνήμη ή `MALWARE_MIN_FREE_DISK_MB` (1024) δίσκο η σάρωση δεν ξεκινά (`FAILED` με την αιτία). Μία σάρωση τη φορά στον κόμβο (κλείδωμα αρχείου, και ανάμεσα στο CLI και τον server).
2. Το digest κάθε image από το containerd του k3s (`k3s ctr images ls`) και **mount μόνο για ανάγνωση** (`k3s ctr images mount`): overlay πάνω στα layers που ήδη υπάρχουν, χωρίς αντίγραφο στον δίσκο.
3. Job `clamav-scan-*` στο `compliance-system` με το επίσημο image `clamav/clamav:1.5.5`: `freshclam` (ενημέρωση της βάσης, αν υπάρχει ίντερνετ· αλλιώς μένει η βάση του image και καταγράφεται), μετά `clamscan` σε όλα τα images μαζί (η βάση φορτώνεται μία φορά), με όριο μνήμης `MALWARE_MEMORY_LIMIT` (2Gi) και χωρίς token του Kubernetes. Τα εργαλεία της σάρωσης είναι του ClamAV, όχι του image που ελέγχεται. Τα symlinks του image δεν ακολουθούνται.
4. Αποτέλεσμα ανά image: `CLEAN`, `INFECTED` (αρχεία και υπογραφές) ή `ERROR` (π.χ. το clamscan τερματίστηκε από έλλειψη μνήμης). Ποτέ «καθαρό» χωρίς ολοκληρωμένη σάρωση. Το report αποθηκεύεται ως **image-logs** με SHA-256· ακολουθεί unmount και διαγραφή του Job.

Δεν τρέχει μόνιμη υπηρεσία (`clamd`, που κατά την τεκμηρίωση του ClamAV θέλει 3–4 GiB RAM): η μνήμη πιάνεται μόνο όσο κρατά η σάρωση. Το `deploy.sh` σαρώνει τα workstation images μετά το import στο k3s, μόνο όσα δεν έχουν αποτέλεσμα του ίδιου digest νεότερο από `MALWARE_RESCAN_HOURS` (24).

### Σχεδιασμένοι (Tiers 1–3, 22 έλεγχοι του Annex A.8)

| Τρόπος υλοποίησης | Έλεγχοι |
|---|---|
| Έλεγχος και διόρθωση manifest | A.8.16, A.8.29, A.8.24, A.8.21 |
| Εξωτερικά εργαλεία (Trivy, Cosign) και έλεγχοι του cluster | A.8.8, A.8.12 (secrets στο image), A.8.4, A.8.20, A.8.22, A.8.15 |
| Μέσω webhook (ποιος κάνει το αίτημα) | A.8.5, A.8.32, A.8.3 (μόνο report) |
| Ιδιότητες του ίδιου του εργαλείου | A.8.25 (shift-left έλεγχος), A.8.26 (δυναμικοί κανόνες) |

## Αποδεικτικά (evidence)

Τα αποδεικτικά ανήκουν στο εργαλείο και αποθηκεύονται στον φάκελο δεδομένων του (`DATA_DIR`, προεπιλογή `compliance-engine/data/`, εκτός git):

```
data/
├── reports/<report_id>.json        ένα πλήρες report ανά αξιολόγηση (workspace-logs)
├── cluster/<scan_id>.json          ένα πλήρες report ανά επανεξέταση του cluster (cluster-logs)
├── images/<scan_id>.json           ένα πλήρες report ανά σάρωση images για malware (image-logs, A.8.7)
├── malware/                        προσωρινά mounts των images και κλείδωμα της σάρωσης (άδειο όταν δεν τρέχει σάρωση)
└── logs/decisions-YYYY-MM-DD.jsonl ημερήσιο log αποφάσεων (μία γραμμή ανά αξιολόγηση ή scan, μόνο προσθήκες)
```

Κάθε report περιέχει: ποιο workload ελέγχθηκε και για ποιον (context του καλούντος), έκδοση εργαλείου και κανόνων, όλους τους κανόνες (ON και OFF), κάθε έλεγχο με αναφορά ISO/CIS και τιμή πριν/μετά, την τελική απόφαση (`ALLOW`/`DENY`), SHA-256 του manifest πριν και μετά, το τελευταίο review του cluster (`cluster_review`) και τους κανόνες που ζητήθηκαν αλλά δεν υπάρχουν στο εργαλείο (`unknown_rules`). Το SHA-256 του ίδιου του report επιστρέφεται στον καλούντα και γράφεται στο log, ώστε κάθε αλλοίωση να εντοπίζεται. Παράδειγμα: [examples/sample-report.json](examples/sample-report.json).

## Τι δεν κάνει

Το εργαλείο **ελέγχει, διορθώνει όσα μπορεί και αποδεικνύει**. Δεν φτιάχνει και δεν στήνει:

- **Την ασφάλεια της πλατφόρμας** (login, ρόλοι, έγκριση αιτημάτων). Ευθύνη της πλατφόρμας.
- **Το hardening των images** (αφαίρεση sudo, pinning εκδόσεων, υπογραφή). Γίνεται στο build της πλατφόρμας· το εργαλείο ελέγχει το αποτέλεσμα (scans, υπογραφή).
- **Την υποδομή** (namespaces με τα labels του Pod Security Admission, audit logging του k3s, Ingress, TLS). Το εργαλείο ελέγχει ότι υπάρχουν και αναφέρει όσα λείπουν.

**Γνωστό ρίσκο:** για να στήσει το Job του kube-bench το εργαλείο χρησιμοποιεί το kubeconfig του μηχανήματος (πλήρη δικαιώματα στο cluster). Το ίδιο το kube-bench τρέχει πια με δικό του ServiceAccount μόνο ανάγνωσης (v0.7.0)· ο λογαριασμός του εργαλείου θα περιοριστεί με τον κανόνα A.8.3. Για τη σάρωση malware (A.8.7) το εργαλείο καλεί `sudo -n k3s ctr` (ο χρήστης του έχει ήδη αυτό το δικαίωμα για το deploy, `deploy/runner-sudoers`), και το clamscan τρέχει ως root μέσα στο container του, με τα images μόνο για ανάγνωση. Ανάμεσα στον έλεγχο του digest και την εκκίνηση του Pod υπάρχει ένα μικρό διάστημα (δευτερόλεπτα) στο οποίο το tag θα μπορούσε να αλλάξει· το κλείνει μόνο ένα admission webhook ή η αναφορά του image με digest (μελλοντική εργασία).

Τι χρειάζεται να κάνει μια πλατφόρμα για να το χρησιμοποιήσει: [integration-instructions.md](integration-instructions.md).

## Δομή

```
compliance-engine/
├── src/
│   ├── server.js        HTTP API (/health, /rules, /evaluate, /reports/:id), API key
│   ├── engine.js        αξιολόγηση, διόρθωση, report (δεν αποθηκεύει τίποτα)
│   ├── store.js         αποθήκευση reports και log αποφάσεων
│   ├── workload.js      εντοπισμός του Pod spec (Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob)
│   ├── cluster.js       επανεξέταση του cluster: kube-bench (Job) και Pod Security Admission, μέσω kubectl
│   ├── node-check.js    A.8.27: επαναμέτρηση στον κόμβο (journalctl) όσων ελέγχων το kube-bench δεν μέτρησε
│   ├── harden.js        A.8.27 (CIS 5.1.5): οι λογαριασμοί default χωρίς αυτόματο token (από το deploy.sh)
│   ├── malware.js       A.8.7: σάρωση images με ClamAV (mount από το containerd, Job με όριο μνήμης), CLI για το deploy.sh
│   ├── canonical.js     κανονικοποιημένο JSON και SHA-256
│   ├── config.js        ρυθμίσεις από .env
│   └── rules/           ένας κανόνας ανά αρχείο
├── test/                αυτόματα tests (npm test)
├── examples/            δείγμα report
└── .env.example
```

## Εκτέλεση

```bash
cp .env.example .env      # API_KEY: openssl rand -hex 32
npm start                 # http://127.0.0.1:5100
npm test                  # tests (node:test)
```

Στο VM της διπλωματικής το ξεκινά και το ενημερώνει το `deploy.sh` (pm2 process `compliance-engine`).
