# MARAUDER — Banc de test MQTT / MQTTS (Red Team / Blue Team)

Projet SEE — décembre 2026. **Deux M5Stack Tab5** et un **PC Python** pour comparer trois modes de sécurité MQTT et centraliser les observations.

> **Environnement de laboratoire autorisé uniquement.** Ce dépôt contient une version destinée à GitHub : les secrets Wi-Fi/MQTT et la clé TLS de démonstration ont été retirés. Ils doivent être configurés **localement**, jamais versionnés.

## Équipe et responsabilités

| Partie | Responsable | Réalisation |
|---|---|---|
| Red Team | Evan Zigui | Client Pentest Tab5, écran tactile, neuf scénarios, verdicts et LittleFS |
| Blue Team | Kerim Altinsoy | Point d'accès et serveurs MQTT/MQTTS, authentification, journaux |
| Supervision | Othman Zaghdane | Collecte HTTP, base SQLite, tableau de bord, suivi des campagnes |

## Architecture

```text
          Wi-Fi « TAB5 » — serveur cible 192.168.4.1
     ┌─────────────────┐        MQTT/MQTTS        ┌──────────────────┐
     │ TAB5 Evan       │ ───────────────────────► │ TAB5 Kerim       │
     │ Client Pentest  │   1884 / 1885 / 8883     │ Broker / défense │
     └───────┬─────────┘                          └────────┬─────────┘
             │ HTTP POST /events                          │ HTTP POST /events
             └──────────────────────┬─────────────────────┘
                                    ▼
                            ┌─────────────────┐
                            │ PC Python       │
                            │ :8000 collecteur│
                            │ SQLite events.db│
                            │ :8001 dashboard │
                            └─────────────────┘
```

### Ports et protocole

| Mode | Port réel du banc | Service | Protection |
|---|---:|---|---|
| 1 — OPEN | **1884** | MQTT | Sans authentification, sans TLS |
| 2 — AUTH | **1885** | MQTT | Identifiants MQTT, sans TLS |
| 3 — MQTTS | **8883** | MQTT sur TLS | TLS + authentification MQTT |
| Supervision | **8000** | API HTTP | Réception `POST /events` |
| Interface PC | **8001** | HTTP local | Dashboard sur `127.0.0.1` |

Le port MQTT **standard** est **1883**. Les ports 1884 et 1885 sont des **choix personnalisés du banc**, et non des ports réservés par la norme. Le port MQTTS standard est 8883.

## Neuf scénarios

| Mode | S1 | S2 | S3 |
|---|---|---|---|
| OPEN | Accessibilité du broker | Publication anonyme | Publication d'un payload de test |
| AUTH | Sans identifiants | Identifiants incorrects | Identifiants valides |
| MQTTS | MQTT non chiffré vers 8883 | TLS sans identifiants MQTT | TLS avec identifiants valides |

**Attention aux verdicts :** `PASS` indique qu'un comportement prévu par le test a été observé, pas que le système est sécurisé. `SENT_VERIFY` signifie que l'émission réclame une preuve de réception ; `OBSERVED` est un événement serveur. La corrélation exacte exige des éléments concordants, notamment un identifiant de message partagé.

## Installation rapide

**Matériel** : deux M5Stack Tab5 compatibles ESP32-P4, un Mac/PC sur le réseau de laboratoire.

**Firmware Evan** : ouvrir `firmware/Tab5_Evan_Pentest/Tab5_Evan_Pentest.ino` dans Arduino IDE ; installer les bibliothèques nécessaires (notamment M5Unified, M5GFX, PubSubClient, modules ESP32) et compiler avec la carte Tab5 compatible. Les identifiants sont saisis depuis l'IHM.

**Firmware Kerim** : ouvrir `firmware/Tab5_Kerim_Defense/Tab5_Kerim_Defense.ino`. **Avant tout téléversement**, remplacer les placeholders de `AP_PASSWORD`, `MQTT_PASSWORD`, `TLS_CERT`, `TLS_KEY` par des valeurs de laboratoire locales (voir `docs/SECURITE.md`). Le code public est un **gabarit expurgé de secrets**, pas un binaire utilisable en mode TLS sans cette configuration. Requiert les dépendances M5Unified, PicoMQTT et mbedTLS fournies par l'environnement ESP32.

**PC supervision** (Python 3.9+ ; aucune bibliothèque pip) :

```bash
cd supervision
python3 server.py      # terminal A : 0.0.0.0:8000
python3 dashboard.py   # terminal B : 127.0.0.1:8001
```

Ouvrir `http://127.0.0.1:8001/`. Le dashboard lit `supervision/events.db`, partagé avec le collecteur. Le PC doit être connecté au Wi-Fi `TAB5` et son adresse IP doit correspondre à `SUPERVISION_IP` dans le firmware Kerim et à l'URL de supervision du firmware Evan. **Ne pas présumer que l'adresse DHCP du PC est toujours `.2` ou `.3`.**

### Test sans Tab5

```bash
curl -i -X POST http://127.0.0.1:8000/events \
  -H 'Content-Type: application/json' \
  -d '{"device":"DEMO_LOCAL","mode":2,"scenario":"S1","event":"EXAMPLE","verdict":"OBSERVED"}'
```

Retour attendu : `HTTP 201` et `{"stored": true, "id": ...}`. Cet exemple est un **test synthétique**, pas une preuve d'exécution Tab5.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) : communications, composants, limites.
- [`docs/DEMONSTRATION.md`](docs/DEMONSTRATION.md) : démonstration reproductible en salle.
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) : difficultés rencontrées et dépannage.
- [`docs/SECURITE.md`](docs/SECURITE.md) : règles de publication des secrets.
- [`docs/FICHE_PROJET.md`](docs/FICHE_PROJET.md) : fiche projet.

## Limites / état des preuves

- **TLS 1.2** a été négocié en mode 3 lors des essais ; **TLS 1.3 n'est pas démontré**.
- Pas d'ACL par topic démontrée pour le mode 2.
- La présence d'un événement dans SQLite n'est pas, à elle seule, une preuve de réception MQTT correspondante.
- Tests Arduino réels réalisés sur le banc, mais **ce ZIP public expurgé n'a pas été recompilé sur une Tab5** ; revalider après réintégration de nouveaux secrets/certificats.
- Le serveur Python fourni est une **reconstitution compatible avec le schéma du dashboard** ; il doit être testé sur votre Mac avant soutenance. L'original de `server.py` n'était pas disponible parmi les fichiers joints.

## Démonstration / évaluation

Présentation, répartition des tâches, code source, architecture, problèmes/résolutions, prototype, démonstration et observations cyber. Voir `docs/DEMONSTRATION.md`.
