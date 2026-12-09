# Architecture technique

- **Evan (Red Team)** : interface tactile Marauder V4.8.3, client MQTT/MQTTS, neuf scénarios, journal local `LittleFS:/pentest_events.csv`, événements HTTP vers le PC.
- **Kerim (Blue Team)** : point d'accès `TAB5`, IP `192.168.4.1`, broker MQTT OPEN sur 1884, broker MQTT AUTH sur 1885, serveur MQTTS sur 8883, journaux `AUTH` / `RX` / `TLS` et HTTP vers le PC.
- **Othman (supervision)** : API `POST /events` sur port 8000, SQLite `events.db`, dashboard sur `127.0.0.1:8001`.

## Chaîne expérimentale

1. La Tab5 Evan rejoint le SSID de laboratoire `TAB5`.
2. Elle lance le scénario choisi sur le port **réel** du mode.
3. Kerim répond (rejet/acception) et journalise les événements constatés.
4. Les deux Tab5 publient les événements au collecteur Python via HTTP.
5. Le dashboard visualise séparément tests Evan, événements Kerim et indices de corrélation.

## Sécurité et limites

Le mode 1 est volontairement non authentifié/non chiffré ; le mode 2 authentifie sans chiffrer le transport ; le mode 3 chiffre par TLS **1.2 observé** et authentifie au niveau MQTT. MQTT port standard : 1883 ; MQTTS : 8883. Les ports 1884/1885 sont personnalisés. La corrélation par temps seul ne prouve pas une réception particulière ; utiliser un identifiant commun. Les certificats auto-signés de laboratoire ne constituent pas une PKI de production.
