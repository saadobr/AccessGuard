# AccessGuard

**AccessGuard** est une plateforme complète de gestion des identités et des accès (**IAM**), une passerelle d’authentification fédérée (**SSO PKCE**) et une console d’opérations de sécurité (**SOC**), développée en **ASP.NET Core (.NET 10)**, **Entity Framework Core** et **SQLite**.

Conçue avec une approche *Defense-in-Depth*, l’application combine contrôle d’accès granulaire côté serveur (RBAC), authentification forte TOTP chiffrée au repos, défense active contre les attaques par force brute, régulation adaptative de débit selon les pics horaires de trafic, résolution sécurisée des IP clientes derrière reverse proxy / Cloudflare Tunnel, et journalisation d’audit en ajout seul.

---

## Sommaire

1. [Architecture de la solution](#architecture-de-la-solution)
2. [Fonctionnalités principales](#fonctionnalités-principales)
3. [Démarrage rapide (PowerShell)](#démarrage-rapide-powershell)
4. [Configuration & Stockage](#configuration--stockage)
5. [Surface API principale](#surface-api-principale)
6. [Tests & Vérifications](#tests--vérifications)
7. [Limites connues & Prérequis avant production](#limites-connues--prérequis-avant-production)
8. [Crédits & Références](#crédits--références)

---

## Architecture de la solution

```text
AccesGuard/
├── AccessGuard.slnx                 # Solution .NET 10 (AccessGuard, SiteX, TrafficAnalyzer)
├── AccessGuard/                     # Application Web IAM, passerelle SSO et console SOC
│   ├── Controllers/                 # AuthController, AccountApiController, WorkspaceController, PartnerController, PortalController, HomeController
│   ├── Data/                        # AppDbContext, AppDbFactory, migrations EF Core
│   ├── Models/                      # Modèles de requêtes et vues d’erreur
│   ├── Security/                    # Permissions (RBAC), ProtectedUserStore, ClientIpMiddleware, SearchText
│   ├── Services/                    # AuditService, BruteForceProtection, AuditIncidents, IncidentWorkflow, TrafficRegulator, PartnerGateway, SecurityAnalytics
│   ├── Views/                       # Vues Razor (Portal, Partner, Home, Shared/_Layout)
│   └── wwwroot/                     # Assets statiques (logo, CSS, JS, polices IBM Plex, qrcode.min.js)
├── SiteX/                           # Client partenaire local de démonstration (flux PKCE sur http://127.0.0.1:5292)
├── TrafficAnalyzer/                 # Outil CLI autonome d’analyse du trafic horaire et de vérification
└── tests/                           # Suite de tests d’intégration Playwright/Node (backend.cjs, brute-force.cjs) & PartnerFlow (.NET)
```

### Pipeline de sécurité HTTP

```mermaid
flowchart LR
    A["Client / Cloudflare Tunnel"] --> B["ClientIpMiddleware (CF-Connecting-IP / XFF)"]
    B --> C["TrafficRegulator & RateLimiter adaptatif"]
    C --> D["ASP.NET Identity & Antiforgery (CSRF)"]
    D --> E["RBAC (PermissionHandler) & BruteForceProtection"]
    E --> F["SQLite (AppDbContext) + Data Protection (DPAPI)"]
```

---

## Fonctionnalités principales

### 1. Gestion des identités & RBAC serveur
- **Trois rôles prédéfinis** : `Administrateur`, `Auditeur`, `Employé`.
- **Six permissions granulaires** : `users.read`, `users.write`, `roles.assign`, `audit.read`, `audit.export`, `roles.write`.
- **Vérification systématique côté serveur** via `PermissionHandler` sur chaque requête API et page du portail (le statut actif du compte et ses droits courants sont évalués en base).
- **Garde-fous d’administration** :
  - Impossible de supprimer ses propres droits d’administrateur ou de désactiver/rétrograder le dernier administrateur actif.
  - Concurrence optimiste via `ConcurrencyStamp` lors de l’édition des comptes.
  - Invalidation immédiate des sessions (`SecurityStampValidator` à intervalle nul) dès qu’un compte est désactivé ou que son rôle change.

### 2. Authentification forte & Chiffrement
- **ASP.NET Core Identity** : unicité d’e-mail, politique de mot de passe robuste ($\ge 12$ caractères, majuscule, minuscule, chiffre et caractère spécial).
- **Double authentification (2FA TOTP)** : compatibilité Google Authenticator, génération locale de QR code côté client, **10 codes de récupération à usage unique**.
- **Chiffrement au repos (`ProtectedUserStore`)** : les secrets TOTP et les codes de récupération stockés dans SQLite sont chiffrés via ASP.NET Core Data Protection (protégé par **DPAPI** sous Windows).
- **Sessions & CSRF** :
  - Cookies de session `AccessGuard.Session` (`HttpOnly`, `SameSite=Lax`, expiration glissante de 30 minutes, `Secure` imposé hors développement).
  - Protection antiforgery via `X-CSRF-TOKEN` (`AccessGuard.Csrf`, `SameSite=Strict`), aucun secret ni mot de passe dans `localStorage`.

### 3. Détection SOC & Défense anti-brute-force
- **Verrouillage Identity de compte** : `5` échecs consécutifs $\rightarrow$ verrouillage temporaire de `15` minutes (`900s`).
- **Brute force par IP** : `10` échecs depuis une même IP dans une fenêtre de `300s` $\rightarrow$ blocage de l’IP pour `900s` (HTTP `429` + en-tête `Retry-After`) et création d’une alerte.
- **Brute force distribuée** : `4` échecs ciblant le même compte depuis $\ge 3$ adresses IP distinctes dans la fenêtre $\rightarrow$ verrouillage automatique du compte + alerte critique.
- **Password spraying suspecté** : $\ge 5$ comptes distincts visés depuis une même IP dans la fenêtre $\rightarrow$ blocage IP + alerte.
- **File d’incidents & Triage (`/Portal/Audit`)** :
  - Vue sur 7 jours UTC (connexions réussies, refus, alertes, couverture 2FA des comptes et des administrateurs).
  - Suivi des blocages actifs avec compte à rebours temps réel, filtrage par statut (`nouveau`, `en-cours`, `resolu`) et gravité (`faible`, `moyenne`, `elevee`, `critique`).
  - Affectation, note obligatoire à la résolution, contrôle de concurrence et historique immuable dans `IncidentReviews`.

### 4. Analyseur de trafic & Régulateur adaptatif de débit
- **`TrafficRegulator` & `TrafficAnalyzerHostedService`** :
  - Combine le trafic HTTP temps réel et l’historique SQLite `AuditEvents` (sur `14` jours par défaut), actualisé toutes les `30` secondes, par tranche horaire locale (`00h`–`23h`).
  - Identifie automatiquement l’heure de pic, les heures chargées et les heures calmes.
- **Régulation dynamique du `RateLimiter`** :
  - Ajuste les limites à la volée selon le niveau horaire : `Faible` (`30` req/min), `Normal` (`60` req/min), `Élevé` (`60–120` req/min), `Pic` (jusqu’à `180` req/min) pour la politique `authentication`, et $\times 2$ pour le `GlobalLimiter`.
  - Tant que le volume observé est inférieur à `20` échantillons (`MinSamplesForAdaptive`), applique un profil horaire par défaut (`17h–21h` chargé/pic, `09h–16h` faible).
  - Expose les en-têtes HTTP `X-RateLimit-Limit`, `X-Traffic-Tier` et `X-Traffic-Peak-Hour`.
- **Visualisation & CLI** :
  - Graphique SVG interactif sur 24h (barres de volume + courbe de débit autorisé) intégré dans la Vue d’ensemble (`/`) et le Centre de sécurité (`/Portal/Audit#traffic-panel`).
  - Programme console autonome `TrafficAnalyzer` pour auditer la base, simuler des heures précises ou exécuter des scénarios de démonstration.

### 5. Journal d’audit & Résolution d’IP réelle
- **Journal en ajout seul** : `AppDbContext.SaveChangesAsync` bloque toute modification ou suppression sur `AuditEvent` et `IncidentReview` au niveau applicatif.
- **Consultation & Export** : recherche normalisée (acteur, action, ressource, IP), filtrage par statut et plage UTC, plafond à `500` résultats à l’écran et `10 000` lignes à l’export CSV (avec neutralisation anti-injection de formules Excel).
- **Résolution d’IP réelle (`ClientIpMiddleware`)** :
  - Lorsque la connexion provient d’un proxy de confiance (`TrustLoopbackProxies`, `TrustPrivateNetworkProxies` ou `TrustedProxies`), extrait l’IP cliente selon la priorité : `CF-Connecting-IP` $\rightarrow$ `True-Client-IP` $\rightarrow$ `X-Forwarded-For` $\rightarrow$ `X-Real-IP`, et restaure `X-Forwarded-Proto`.
  - Les requêtes directes depuis une IP publique non approuvée ne peuvent pas usurper ces en-têtes.
- **Formatage complet (`IpAddressFormatter`)** :
  - Affiche `127.0.0.1` accompagné de l’IPv6 complète (`0000:0000:0000:0000:0000:0000:0000:0001`) pour `::1`, et développe intégralement toute adresse IPv6 sur 8 groupes de 4 chiffres hexadécimaux.

### 6. Passerelle SSO partenaire (PKCE) & Site X
- **`PartnerController` & `PartnerGateway`** exposent le flux `/connect/authorize`, `/connect/password`, `/connect/factor` et `/connect/exchange` :
  - Vérification par preuve PKCE (`challenge = base64url(SHA256(verifier))`), paramètre `state` aléatoire, codes d’autorisation en mémoire valables `60` secondes à usage unique, et validation stricte des URL de retour enregistrées.
- **`SiteX`** fournit un client partenaire prêt à l’emploi (voir [SiteX/README.md](SiteX/README.md)).

---

## Démarrage rapide (PowerShell)

### Prérequis
- **SDK .NET 10**
- **Node.js** *(optionnel, uniquement pour les tests Playwright dans `tests/`)*
- **cloudflared** *(optionnel, pour l’exposition publique HTTPS via Cloudflare Tunnel)*

### 1. Lancer AccessGuard et initialiser l’administrateur
```powershell
dotnet run --project .\AccessGuard\AccessGuard.csproj --launch-profile http
```
- Portail HTTP (utilisé par Site X et `cloudflared`) : `http://localhost:5291`
- Profil HTTPS alternatif (`--launch-profile https`) : `https://localhost:7165`
- Au premier lancement (base vide), ouvrir `/Portal/Initialize` pour créer le premier compte `Administrateur`, puis associer Google Authenticator dans `/Portal/Setup2FA` et sauvegarder les 10 codes de récupération.

### 2. Lancer Site X (passerelle partenaire)
Dans un deuxième terminal PowerShell (AccessGuard doit tourner sur le profil `http` / port `5291`) :
```powershell
dotnet run --project .\SiteX\SiteX.csproj --launch-profile http
```
- Ouvrir `http://127.0.0.1:5292` et cliquer sur **Se connecter**.

### 3. Lancer l’analyseur de trafic CLI (`TrafficAnalyzer`)
```powershell
# Analyser les événements réels de la base SQLite
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release

# Démonstration avec pic de trafic à partir de 17h et trafic calme en journée
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --demo-peak-17h --hour 17

# Simuler la décision du régulateur pour une heure précise (ex. 11h)
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --hour 11
```

### 4. Exposer AccessGuard via Cloudflare Tunnel (HTTPS)
Dans un autre terminal PowerShell pendant qu’AccessGuard tourne sur `http://localhost:5291` :
```powershell
# Si cloudflared est installé via WinGet/MSI sous Windows :
& "C:\Program Files (x86)\cloudflared\cloudflared.exe" tunnel --url http://localhost:5291

# Ou directement s’il est dans le PATH :
cloudflared tunnel --url http://localhost:5291
```
Ouvrez l’URL `https://....trycloudflare.com` affichée dans le terminal depuis un appareil externe pour observer les adresses IP publiques réelles dans `/Portal/Audit`.

---

## Configuration & Stockage

### Fichiers persistés
- `AccessGuard/App_Data/accessguard.db` : base SQLite (migrations EF Core appliquées automatiquement au démarrage).
- `AccessGuard/App_Data/keys/` : trousseau de clés ASP.NET Core Data Protection (protégé par DPAPI sous Windows).
> **Important :** sauvegardez toujours la base SQLite **et** le dossier `keys/` ensemble ; les clés DPAPI sont liées au compte Windows exécutant l’application.

### Variables d’environnement
| Variable | Rôle |
| --- | --- |
| `AccessGuard__DataPath` | Déplace le répertoire contenant `accessguard.db` et `keys/`. |
| `ConnectionStrings__Default` | Chaîne de connexion SQLite personnalisée. |
| `Bootstrap__Email`, `Bootstrap__Password`, `Bootstrap__Name` | Initialise le premier administrateur par configuration (obligatoire en production si la base est vide ; l’écran `/Portal/Initialize` est désactivé hors développement). |

### Sections `appsettings.json` (`AccessGuard:*`)
```json
{
  "AccessGuard": {
    "Proxy": {
      "TrustLoopbackProxies": true,
      "TrustPrivateNetworkProxies": true,
      "TrustedProxies": []
    },
    "BruteForce": {
      "MaxFailures": 10,
      "WindowSeconds": 300,
      "BlockSeconds": 900,
      "DistributedMaxFailures": 4,
      "DistributedMinIps": 3,
      "SprayMinAccounts": 5
    },
    "TrafficRegulator": {
      "WindowSeconds": 60,
      "MinPermitLimit": 30,
      "BasePermitLimit": 60,
      "HighPermitLimit": 120,
      "MaxPermitLimit": 180,
      "LookbackDays": 14,
      "RefreshIntervalSeconds": 30,
      "MinSamplesForAdaptive": 20,
      "DefaultPeakStartHour": 17,
      "DefaultPeakEndHour": 21,
      "DefaultLowStartHour": 9,
      "DefaultLowEndHour": 16
    },
    "Sites": {
      "site-x": {
        "Name": "Site X",
        "Callback": "http://localhost:5292/connexion/retour",
        "UserIds": [],
        "AllowDevelopmentAccounts": true
      }
    }
  }
}
```

---

## Surface API principale

| Domaine | Endpoints | Accès / Protection |
| --- | --- | --- |
| **Session & Auth** | `GET /api/auth/session`, `POST /api/auth/bootstrap`, `POST /api/auth/login`, `POST /api/auth/twofactor`, `POST /api/auth/logout` | Anonyme (sauf `logout`) · Rate limiter `authentication` · CSRF |
| **Compte personnel** | `POST /api/account/profile`, `POST /api/account/twofactor/prepare`, `POST /api/account/twofactor/enable`, `POST /api/account/twofactor/disable` | Authentifié · Confirmation mot de passe / TOTP · Rate limiter `authentication` |
| **Utilisateurs & RBAC** | `GET /api/workspace`, `POST /api/users`, `PUT /api/users/{id}`, `PUT /api/roles` | Authentifié · Policies `users.write`, `roles.assign`, `roles.write` |
| **Audit & SOC** | `GET /api/audit`, `GET /api/audit/incidents`, `GET /api/audit/incidents/{id}`, `GET /api/audit/incidents/accounts/{id}`, `GET /api/audit/queue`, `POST /api/audit/incidents/{id}/review`, `GET /api/audit/metrics`, `GET /api/audit/export` | Policies `audit.read`, `audit.export`, rôle `Administrateur` pour le triage |
| **Trafic & Débit** | `GET /api/audit/traffic`, `POST /api/audit/traffic/refresh`, `GET /api/audit/traffic/simulate?hour=0..23` | Policy `audit.read` |
| **Passerelle SSO** | `GET /connect/authorize`, `POST /connect/password`, `POST /connect/factor`, `POST /connect/exchange` | Anonyme · PKCE SHA-256 · Rate limiter `authentication` |

---

## Tests & Vérifications

Les tests utilisent des bases SQLite temporaires isolées et ne modifient pas `AccessGuard/App_Data/accessguard.db`.

```powershell
# 1. Auto-vérification de l’analyseur de trafic, du régulateur horaire et de ClientIpMiddleware
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --verify

# 2. Flux partenaire PKCE complet (autorisation, 2FA, blocage IP, audit, échange à usage unique)
dotnet run --project .\tests\PartnerFlow\PartnerFlow.csproj -c Release

# 3. Suite d’intégration Backend + Navigateur (Playwright) et tests anti-brute-force
dotnet build .\AccessGuard\AccessGuard.csproj
npm install --prefix tests
npm test --prefix tests
npm run test:brute-force --prefix tests
```
*(Sous Windows, Playwright utilise Brave par défaut ou l’exécutable défini via `BROWSER_PATH` ; les rapports sont générés dans `tests/results`.)*

---

## Limites connues & Prérequis avant production

- **Mono-instance uniquement en l’état** : SQLite, le cache de tickets SSO (`PartnerGateway` en `MemoryCache`) et les compteurs horaires temps réel de `TrafficRegulator` sont locaux au processus. Un déploiement multi-instances nécessite une base serveur partagée et un store distribué (ex. Redis).
- **Messagerie & récupération** : pas d’envoi d’e-mails ni de réinitialisation de mot de passe par e-mail.
- **Politique 2FA** : la double authentification est disponible et mesurée dans le tableau de bord SOC, mais n’est pas encore forcée obligatoirement pour tous les rôles.
- **Conformité & Supervision** : le journal SQLite est en ajout seul dans EF Core, mais ne fournit pas de scellement cryptographique externe ni de transfert SIEM automatisé ; prévoir une sauvegarde chiffrée régulière de la base et de `App_Data/keys/`.

---

## Crédits & Références

- Documentation ASP.NET Core Identity (QR codes TOTP) : https://learn.microsoft.com/aspnet/core/security/authentication/identity-enable-qrcodes
- Protection Anti-Request Forgery (CSRF) : https://learn.microsoft.com/aspnet/core/security/anti-request-forgery
- Provider EF Core SQLite : https://learn.microsoft.com/ef/core/providers/sqlite/
- Polices **IBM Plex** : licence SIL OFL ([AccessGuard/wwwroot/fonts/OFL.txt](AccessGuard/wwwroot/fonts/OFL.txt)).
- Générateur QR **node-qrcode / dijkstrajs** : licence MIT ([AccessGuard/wwwroot/js/vendor/qrcode.LICENSE.txt](AccessGuard/wwwroot/js/vendor/qrcode.LICENSE.txt)).
