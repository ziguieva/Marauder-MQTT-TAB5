# Dépannage et difficultés rencontrées

| Symptôme | Cause probable | Résolution / vérification |
|---|---|---|
| Carte Tab5 non détectée dans Arduino IDE | Port USB / câble / sélection de carte | Vérifier le port série, choisir la carte cible et un câble de données |
| `M5Unified.h` absent | Bibliothèque manquante | Installer M5Unified et M5GFX depuis Arduino IDE |
| Échec de compilation sur la défense | `MqttPacket.h` absent | Garder `MqttPacket.h` à côté du `.ino` de Kerim |
| LittleFS `Corrupted dir pair` | Partition corrompue | Sauvegarder si possible ; vérifier le schéma de partition ; ne formater qu'après autorisation |
| `HTTP -1` depuis Kerim | Mac hors réseau ou IP DHCP modifiée | Confirmer SSID, adresse IP du Mac, pare-feu, port 8000 ; adapter `SUPERVISION_IP` |
| MQTT AUTH refusé | Mauvais identifiants / identifiants manquants | Contrôler réglages saisis sur Evan et les paramètres locaux de Kerim |
| Mode 3 échoue au handshake | Paramètres TLS / certificat / mode non-TLS | Vérifier que le client utilise le port **8883**, TLS et un certificat de test cohérent |
| Dashboard vide | Collecteur arrêté ou mauvaise base de données | Exécuter `server.py` et `dashboard.py` dans **le même dossier `supervision/`** ; vérifier `events.db` |
| Événement `SENT_VERIFY` | Envoi ≠ réception démontrée | Chercher côté Kerim `RX` et, si possible, un identifiant partagé |

## Démarche technique

Les callbacks MQTT ne doivent pas exécuter des opérations HTTP bloquantes : le firmware Kerim place les événements dans une file limitée et les envoie ensuite depuis la boucle principale. Le comportement complet doit être contrôlé sur matériel, notamment si le Wi-Fi est instable.
