# Script de démonstration (2–3 minutes)

## Préparation

1. Brancher et démarrer les deux Tab5 ; sélectionner le mode **2 AUTH (port 1885)** côté Kerim.
2. Connecter le Mac au Wi-Fi `TAB5`. Confirmer l'adresse du Mac (`ipconfig getifaddr en0` si `en0` est le Wi-Fi).
3. Vérifier l'adresse du collecteur configurée dans les deux firmwares. Démarrer `python3 server.py` puis `python3 dashboard.py` depuis `supervision/` dans deux terminaux.
4. Ouvrir le dashboard ; ne pas effacer l'historique du projet, mais distinguer clairement les anciens événements.

## Séquence en direct

1. Evan → MODE 2 / S1 (sans identifiants) : montrer le refus côté Evan et `MQTT_AUTH_REJECT` côté Kerim.
2. Evan → MODE 2 / S3 (identifiants valides saisis localement) : montrer `AUTH ACCEPT`, puis publication de `lab/telemetry` et `RX` côté Kerim.
3. Dans le dashboard : retrouver `PENTEST_MODE_2_SCENARIO_...` et les événements de Kerim ; montrer un identifiant partagé s'il existe, sinon dire « preuve à vérifier ».
4. Exporter le journal CSV si le temps le permet.

## Tests complémentaires

- Mode 1 : démontrer une publication anonyme sur **1884**.
- Mode 3 : sur **8883**, illustrer un rejet de connexion sans TLS, puis TLS + identifiants valides ; préciser que le serveur a négocié **TLS 1.2**.
- En cas d'échec réseau : utiliser une vidéo préenregistrée, clairement identifiée comme démonstration enregistrée, et expliquer la panne.

## Phrase de conclusion

« Nous avons comparé trois configurations MQTT et centralisé des observations provenant du client Pentest et du serveur cible. Les résultats montrent l'intérêt combiné de l'authentification, du chiffrement et de la journalisation. »
