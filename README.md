# NetScan Reporter

Εργαλείο Python για **εξουσιοδοτημένο** έλεγχο δικτύου: βρίσκει ενεργούς hosts, ανοιχτές πόρτες και εκδόσεις υπηρεσιών (υπολογιστές, εκτυπωτές, δικτυακές συσκευές) και βγάζει report σε PDF.

> ⚠️ Χρησιμοποίησέ το μόνο σε δίκτυα που σου ανήκουν ή για τα οποία έχεις **γραπτή άδεια**. Το εργαλείο σε ρωτάει για επιβεβαίωση πριν ξεκινήσει (παράκαμψη με `-y`).

## Εγκατάσταση
```bash
pip install -r requirements.txt
# προαιρετικά: nmap (https://nmap.org) για καλύτερο version detection με --nmap
```

## Χρήση
```bash
python netscan.py 192.168.1.0/24                       # ολόκληρο subnet, κοινές πόρτες
python netscan.py 192.168.1.10-60 -p 1-1024 -o lab.pdf  # εύρος IP και πορτών
python netscan.py 10.0.0.5 -p all --nmap                # όλες οι πόρτες + nmap -sV
python netscan.py 192.168.1.0/24 --client "ΔΕΗ Lab" --tester "Όνομα" --json out.json
```

| Επιλογή | Περιγραφή |
|---|---|
| `-p` | Πόρτες: `22,80,443`, `1-1024`, `all` (default: ~50 κοινές πόρτες) |
| `-o` | Αρχείο PDF (default `netscan_<ημερομηνία>.pdf`) |
| `--json` | Αποθήκευση και των raw αποτελεσμάτων σε JSON |
| `-t` | Timeout socket σε δευτερόλεπτα (default 1.0) |
| `--threads` | Threads ανά host (default 100) |
| `--community` | SNMP community προς έλεγχο (default `public`) |
| `--nmap` | Εμπλουτισμός με `nmap -sV` αν υπάρχει εγκατεστημένο |
| `--no-ping` / `--no-discovery` / `--no-snmp` | Παράλειψη αντίστοιχων βημάτων |

## Τι κάνει
1. **Host discovery**: ICMP ping + TCP probes (ένα RST αρκεί για να θεωρηθεί ο host ενεργός).
2. **Port scan**: πολυνηματικό TCP connect scan.
3. **Ανίχνευση εκδόσεων**:
   - Banners (SSH, FTP, SMTP, POP3/IMAP, Telnet, VNC, MySQL, Redis)
   - HTTP `Server` / `X-Powered-By` headers και `<title>` σελίδας
   - Πιστοποιητικά TLS (CN, issuer, λήξη, self-signed, μέγεθος κλειδιού, έκδοση TLS)
   - **Εκτυπωτές**: PJL `INFO ID` στην 9100, embedded web server, SNMP `sysDescr`
   - **Δικτυακές συσκευές**: SNMP `sysDescr`/`sysName` (Cisco, MikroTik, HP κ.λπ.)
4. **Κατηγοριοποίηση συσκευής**: Printer, Windows, Linux, Network device, Web/embedded.
5. **Ευρήματα με σοβαρότητα**: Telnet/FTP, SMB/RDP/VNC εκτεθειμένα, SNMP `public`, παλιές εκδόσεις (OpenSSH, Apache, nginx, IIS, PHP, vsftpd…), ληγμένα ή self-signed πιστοποιητικά, admin panels χωρίς TLS, raw printing 9100.
6. **PDF report**: εξώφυλλο, executive summary, απογραφή συσκευών, πίνακας ευρημάτων, λεπτομέρειες ανά host, μεθοδολογία.

## Σημειώσεις
- Σε Windows τρέξε το από κανονικό terminal· δεν χρειάζεται admin (δεν χρησιμοποιεί raw sockets).
- Οι κανόνες εκδόσεων (`VERSION_RULES` στην αρχή του κώδικα) είναι ενδεικτικοί· πρόσθεσε δικούς σου και επιβεβαίωσε στο NVD πριν τα αναφέρεις.
- Το scan δεν είναι καταστροφικό: δεν κάνει exploitation ούτε δοκιμές κωδικών.
