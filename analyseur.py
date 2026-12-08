"""Analyseur de journal web : repère les attaques dans un fichier d'accès Apache/Nginx."""

import argparse
import re
import sys
from collections import defaultdict
from urllib.parse import unquote_plus

# Format "combiné" d'Apache/Nginx : IP - - [date] "METHODE chemin HTTP/x" code taille ...
LIGNE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<date>[^\]]+)\] '
    r'"(?P<methode>\S+) (?P<chemin>\S+)[^"]*" '
    r'(?P<code>\d{3}) (?P<taille>\S+)'
)

# Signatures d'attaques : (nom, expression régulière cherchée dans le chemin)
SIGNATURES = [
    ("Vol de fichier sensible", re.compile(r"\.(env|git|htpasswd|bak|sql|pem|key)\b|/\.git/|/\.env", re.I)),
    ("Remontée de dossier", re.compile(r"\.\./|\.\.%2f|%2e%2e", re.I)),
    ("Injection SQL", re.compile(r"union\s+select|'\s+or\s+1=1|sleep\(|information_schema|--\s|;--", re.I)),
    ("Injection de code (XSS)", re.compile(r"<script|javascript:|onerror\s*=|%3cscript", re.I)),
    ("Exécution de commande", re.compile(r";\s*(cat|wget|curl|bash|sh|nc)\s|\|\s*(sh|bash)|%3b", re.I)),
    ("Page d'admin ou connue", re.compile(r"/(wp-login|wp-admin|phpmyadmin|administrator|xmlrpc|\.well-known/.*\.php)", re.I)),
]
SEUIL_SCAN = 15   # nombre de 404 avant de parler de scan


def analyser_ligne(ligne):
    """Renvoie un dictionnaire pour une ligne, ou None si elle est illisible."""
    m = LIGNE.match(ligne.strip())
    if not m:
        return None
    return {"ip": m["ip"], "chemin": m["chemin"], "code": int(m["code"]), "methode": m["methode"]}


def examiner(requetes):
    """Renvoie un dictionnaire ip -> {attaques, scan, exemples}."""
    erreurs = defaultdict(int)       # ip -> nombre de 404
    attaques = defaultdict(lambda: defaultdict(list))   # ip -> type -> exemples

    for r in requetes:
        if r["code"] == 404:
            erreurs[r["ip"]] += 1
        # on décode %20, + etc. pour que les attaques déguisées soient visibles
        chemin_clair = unquote_plus(r["chemin"])
        for nom, motif in SIGNATURES:
            if motif.search(chemin_clair):
                exemples = attaques[r["ip"]][nom]
                if len(exemples) < 3 and r["chemin"] not in exemples:
                    exemples.append(r["chemin"])

    resultat = {}
    ips = set(attaques) | {ip for ip, n in erreurs.items() if n >= SEUIL_SCAN}
    for ip in ips:
        resultat[ip] = {
            "attaques": dict(attaques.get(ip, {})),
            "scan": erreurs.get(ip, 0),
        }
    return resultat


def gravite(info):
    """Score pour trier : les attaques ciblées d'abord, puis les scans."""
    return (len(info["attaques"]) * 100 + info["scan"])


def faire_rapport(total, illisibles, resultat):
    lignes = [
        "=== RAPPORT DE SECURITE WEB ===",
        f"Requêtes analysées : {total}",
        f"Lignes illisibles  : {illisibles}",
        f"Adresses suspectes : {len(resultat)}",
    ]
    for ip, info in sorted(resultat.items(), key=lambda x: -gravite(x[1])):
        niveau = "DANGER" if info["attaques"] else "SCAN"
        lignes += ["", f"[{niveau}] {ip}"]
        if info["scan"] >= SEUIL_SCAN:
            lignes.append(f"   Scan      : {info['scan']} pages introuvables (404)")
        for nom, exemples in info["attaques"].items():
            # ascii() neutralise les caractères piégés dans les chemins
            vus = ", ".join(ascii(c)[1:-1] for c in exemples)
            lignes.append(f"   {nom} : {vus}")
    return "\n".join(lignes)


def main():
    p = argparse.ArgumentParser(description="Repère les attaques dans un journal web Apache/Nginx.")
    p.add_argument("journal", help="fichier d'accès, ex : /var/log/apache2/access.log")
    p.add_argument("--rapport", help="enregistre le rapport dans ce fichier")
    args = p.parse_args()

    requetes, illisibles = [], 0
    try:
        with open(args.journal, encoding="utf-8", errors="replace") as f:
            for ligne in f:
                if not ligne.strip():
                    continue
                r = analyser_ligne(ligne)
                if r:
                    requetes.append(r)
                else:
                    illisibles += 1
    except OSError as erreur:
        sys.exit(f"Impossible de lire {args.journal} : {erreur.strerror}")

    resultat = examiner(requetes)
    rapport = faire_rapport(len(requetes), illisibles, resultat)
    print(rapport)
    if args.rapport:
        try:
            with open(args.rapport, "w", encoding="utf-8") as f:
                f.write(rapport + "\n")
        except OSError as erreur:
            sys.exit(f"Impossible d'écrire {args.rapport} : {erreur.strerror}")
    sys.exit(1 if resultat else 0)


if __name__ == "__main__":
    main()
