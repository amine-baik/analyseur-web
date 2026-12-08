# Analyseur de journal web

Outil Python qui lit le journal d'accès d'un site (Apache ou Nginx) et repère les attaques : scans automatiques, injection SQL, remontée de dossier, vol de fichiers sensibles (`.env`, `.git`), tentatives sur les pages d'admin. Aucune bibliothèque à installer.

## Utilisation

```bash
python3 generer_journal.py          # crée un faux journal
python3 analyseur.py acces.log      # l'analyse
python3 analyseur.py acces.log --rapport rapport.txt
```

Sur un vrai serveur :

```bash
sudo python3 analyseur.py /var/log/apache2/access.log
```

Code de sortie : `1` si des adresses suspectes sont trouvées, `0` sinon.

## Ce qu'il repère

- **Vol de fichier sensible** : `.env`, `.git`, `.sql`, `.bak`, clés...
- **Remontée de dossier** : `../../etc/passwd`
- **Injection SQL** : `UNION SELECT`, `' OR 1=1`...
- **Injection de code (XSS)** et **exécution de commande**
- **Pages d'admin connues** : `wp-login`, `phpmyadmin`...
- **Scan** : trop de pages introuvables (404) depuis une même adresse

## Tests

```bash
python3 test_analyseur.py
```

## Limites

L'outil se base sur des signatures connues : une attaque nouvelle ou déguisée peut passer. Il analyse après coup, il ne bloque rien en direct (pour ça : un pare-feu applicatif comme ModSecurity).
