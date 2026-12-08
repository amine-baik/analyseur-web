"""Crée un faux journal web (acces.log) pour tester l'analyseur sans risque."""

import random

random.seed(7)
lignes = []
H = "08/Dec/2026:10:{:02d}:{:02d} +0100"


def ajouter(ip, methode, chemin, code):
    m, s = random.randint(0, 59), random.randint(0, 59)
    lignes.append(
        f'{ip} - - [{H.format(m, s)}] "{methode} {chemin} HTTP/1.1" {code} {random.randint(200, 5000)} '
        f'"-" "Mozilla/5.0"'
    )


# Trafic normal de visiteurs
pages = ["/", "/accueil", "/produits", "/contact", "/images/logo.png", "/style.css"]
for _ in range(40):
    ajouter(f"82.65.{random.randint(1, 254)}.{random.randint(1, 254)}",
            "GET", random.choice(pages), random.choice([200, 200, 200, 304]))

# Un scanner : il teste plein de pages qui n'existent pas
for chemin in ["/admin", "/backup", "/old", "/test", "/config", "/db", "/tmp",
               "/secret", "/private", "/data", "/api/v1", "/login.php", "/panel",
               "/manager", "/.svn", "/server-status", "/cgi-bin"]:
    ajouter("45.133.1.88", "GET", chemin, 404)

# Un attaquant ciblé : vol de fichiers, injection SQL, remontée de dossier
for chemin in ["/.env", "/.git/config", "/backup.sql", "/wp-config.php.bak"]:
    ajouter("185.220.101.5", "GET", chemin, 404)
ajouter("185.220.101.5", "GET", "/produits?id=1'+OR+1=1--", 500)
ajouter("185.220.101.5", "GET", "/produits?id=1+UNION+SELECT+user,password+FROM+users", 500)
ajouter("185.220.101.5", "GET", "/../../../../etc/passwd", 403)
ajouter("185.220.101.5", "POST", "/wp-login.php", 200)
ajouter("185.220.101.5", "GET", "/recherche?q=<script>alert(1)</script>", 200)

random.shuffle(lignes)
with open("acces.log", "w", encoding="utf-8") as f:
    f.write("\n".join(lignes) + "\n")
print(f"acces.log créé : {len(lignes)} lignes")
