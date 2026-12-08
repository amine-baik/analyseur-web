import unittest

from analyseur import analyser_ligne, examiner

MODELE = '{ip} - - [08/Dec/2026:10:00:00 +0100] "{m} {chemin} HTTP/1.1" {code} 100 "-" "nav"'


def ligne(chemin, ip="1.2.3.4", code=200, m="GET"):
    return MODELE.format(ip=ip, m=m, chemin=chemin, code=code)


def requetes(*lignes):
    return [r for r in (analyser_ligne(l) for l in lignes) if r]


class TestLecture(unittest.TestCase):
    def test_ligne_normale(self):
        r = analyser_ligne(ligne("/accueil", code=200))
        self.assertEqual((r["ip"], r["chemin"], r["code"]), ("1.2.3.4", "/accueil", 200))

    def test_ligne_illisible(self):
        self.assertIsNone(analyser_ligne("n'importe quoi"))


class TestAttaques(unittest.TestCase):
    def test_vol_env(self):
        r = examiner(requetes(ligne("/.env", code=404)))
        self.assertIn("Vol de fichier sensible", r["1.2.3.4"]["attaques"])

    def test_injection_sql(self):
        # espaces encodés en +, comme dans un vrai journal
        r = examiner(requetes(ligne("/p?id=1+UNION+SELECT+a+FROM+b")))
        self.assertIn("Injection SQL", r["1.2.3.4"]["attaques"])

    def test_remontee_dossier(self):
        r = examiner(requetes(ligne("/../../etc/passwd")))
        self.assertIn("Remontée de dossier", r["1.2.3.4"]["attaques"])

    def test_scan(self):
        lignes = [ligne(f"/p{i}", code=404) for i in range(20)]
        self.assertEqual(examiner(requetes(*lignes))["1.2.3.4"]["scan"], 20)

    def test_quelques_404_pas_un_scan(self):
        lignes = [ligne(f"/p{i}", code=404) for i in range(5)]
        self.assertEqual(examiner(requetes(*lignes)), {})

    def test_trafic_normal(self):
        lignes = [ligne("/accueil"), ligne("/contact"), ligne("/style.css")]
        self.assertEqual(examiner(requetes(*lignes)), {})

    def test_max_3_exemples(self):
        lignes = [ligne(f"/x{i}.env", code=404) for i in range(10)]
        exemples = examiner(requetes(*lignes))["1.2.3.4"]["attaques"]["Vol de fichier sensible"]
        self.assertEqual(len(exemples), 3)


if __name__ == "__main__":
    unittest.main()
