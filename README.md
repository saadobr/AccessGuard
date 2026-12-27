# AccessGuard

**AccessGuard** est une plateforme de gestion des identités et des accès (**IAM**), une passerelle d'authentification fédérée (**SSO PKCE**) et une console d'opérations de sécurité (**SOC**) intégrant un module de **scoring de risque IA (ONNX)**, développée en **ASP.NET Core (.NET 10)**, **Entity Framework Core** et **SQLite**.

> **Périmètre documenté** : ce README décrit le dépôt [`saadobr/AccessGuard`](https://github.com/saadobr/AccessGuard) (socle IAM/RBAC, centre SOC anti-brute-force, scoring de risque IA ONNX embarqué, régulateur adaptatif de trafic `TrafficAnalyzer`, passerelle SSO PKCE, client partenaire `SiteX` et livrables `Docs/`).

---

## Sommaire

1. [Contexte](#contexte)
2. [Objectifs du projet](#objectifs-du-projet)
3. [Besoins](#besoins)
   - [Besoins fonctionnels](#besoins-fonctionnels)
   - [Besoins non-fonctionnels](#besoins-non-fonctionnels)
4. [Les acteurs et leurs rôles](#les-acteurs-et-leurs-rôles)
5. [Les technologies choisies](#les-technologies-choisies)
6. [Diagrammes UML & Modélisation](#diagrammes-uml--modélisation)
   - [Diagramme de cas d'utilisation (Use Case)](#diagramme-de-cas-dutilisation-use-case)
   - [Diagramme de classes](#diagramme-de-classes)
   - [Diagramme de séquence](#diagramme-de-séquence)
7. [Diagramme de Gantt](#diagramme-de-gantt)
8. [Architecture de la solution](#architecture-de-la-solution)
9. [Documentation & Livrables (`Docs/`)](#documentation--livrables-docs)
10. [Surface API principale](#surface-api-principale)
11. [Démarrage local & Tests (PowerShell)](#démarrage-local--tests-powershell)

---

## Contexte

Les organisations exposent un nombre croissant d'applications internes et partenaires, ce qui multiplie les risques liés à la gestion des identités et des accès :

- **Prolifération et mauvaise gouvernance des comptes** : attribution manuelle ou excessive des privilèges, comptes désactivés encore capables de maintenir une session active.
- **Vulnérabilité des mécanismes d'authentification** : mots de passe faibles, absence de second facteur (2FA) et exposition aux attaques automatisées (force brute par IP, attaque distribuée, *password spraying*).
- **Manque de traçabilité et de visibilité opérationnelle** : journaux dispersés, altérables ou inexploitables en cas d'incident, difficulté à qualifier rapidement le risque d'une tentative suspecte et à identifier la véritable adresse IP cliente derrière un reverse proxy.
- **Intégration non maîtrisée des applications tierces** : nécessité de fédérer l'authentification vers des sites partenaires sans partager les identifiants des utilisateurs ni exposer de jetons longs.

**AccessGuard** répond à ce contexte via une approche *Defense-in-Depth* réunissant au sein d'une même solution .NET 10 la gouvernance IAM/RBAC, la défense active anti-brute-force, l'évaluation du risque IA (ONNX), la régulation adaptative de débit, la journalisation d'audit en ajout seul et la fédération SSO sécurisée par PKCE.

---

## Objectifs du projet

- **Centraliser la gestion des identités et des accès** : unifier le cycle de vie des comptes utilisateurs et appliquer un contrôle d'accès granulaire basé sur les rôles (**RBAC**) vérifié systématiquement côté serveur.
- **Renforcer l'authentification** : imposer une politique de mots de passe robustes, proposer la double authentification **TOTP** avec codes de récupération à usage unique et chiffrer ces secrets au repos.
- **Détecter et bloquer activement les attaques d'authentification** : neutraliser en temps réel les attaques par force brute (par IP et distribuée) et le *password spraying*, tout en outillant le triage et la résolution des incidents dans une console **SOC**.
- **Évaluer et simuler le risque par IA embarquée (ONNX)** : calculer un score de risque sur les événements d'audit récents et permettre la simulation interactive de scénarios à l'aide du modèle `accessguard_model.onnx` (`AiRiskScoringService`).
- **Réguler dynamiquement le trafic HTTP** : analyser les habitudes horaires de trafic (temps réel et historique d'audit) pour ajuster automatiquement les quotas de requêtes avec `TrafficRegulator` et `TrafficAnalyzer`.
- **Fédérer l'authentification de manière sécurisée** : fournir une passerelle **SSO** reposant sur **PKCE (SHA-256)** et des codes d'autorisation à usage unique, illustrée par l'application partenaire `SiteX`.
- **Garantir une traçabilité intègre et exploitable** : conserver un journal d'audit en ajout seul, résoudre de façon fiable l'adresse IP cliente derrière proxy de confiance, et permettre la recherche avancée et l'export CSV sécurisé.

---

## Besoins

### Besoins fonctionnels

#### 1. Gestion des identités (IAM) & Contrôle d'accès (RBAC)
- Initialisation sécurisée du premier compte `Administrateur` (en développement local via `/Portal/Initialize` ou par configuration `Bootstrap__*` hors développement).
- Création, consultation, modification (nom, rôle, statut `Actif` / `Désactivé`) des utilisateurs via le portail et l'API.
- Gestion dynamique de la matrice **3 rôles × 6 permissions** (`users.read`, `users.write`, `roles.assign`, `audit.read`, `audit.export`, `roles.write`).
- Garde-fous d'administration : interdiction de retirer ses propres droits d'administrateur ou de désactiver/rétrograder le dernier administrateur actif.

#### 2. Authentification forte & Gestion du compte personnel
- Connexion par e-mail unique et mot de passe robuste ($\ge 12$ caractères, majuscule, minuscule, chiffre, caractère spécial).
- Double authentification **2FA TOTP** compatible Google Authenticator, génération locale de QR code côté client et **10 codes de récupération** à usage unique.
- Espace personnel permettant à chaque utilisateur authentifié de consulter/modifier son profil et d'activer ou désactiver sa 2FA après confirmation par mot de passe / TOTP.

#### 3. Centre de sécurité SOC & Défense anti-brute-force
- **Verrouillage Identity de compte** : `5` échecs consécutifs $\rightarrow$ verrouillage temporaire de `15` minutes (`900s`).
- **Brute force par IP** : `10` échecs depuis une même IP sur `300s` $\rightarrow$ blocage IP `900s` (HTTP `429` + en-tête `Retry-After`) + alerte.
- **Brute force distribuée** : `4` échecs ciblant le même compte depuis $\ge 3$ IP distinctes dans la fenêtre $\rightarrow$ verrouillage automatique du compte + alerte critique.
- **Password spraying suspecté** : $\ge 5$ comptes distincts visés depuis une même IP dans la fenêtre $\rightarrow$ blocage IP + alerte.
- Console SOC (`/Portal/Audit`) : synthèse sur 7 jours UTC, couverture 2FA, suivi des blocages actifs, file d'incidents filtrable (`nouveau`, `en-cours`, `resolu` / gravité `faible` à `critique`), affectation (`claim`/`release`), note obligatoire à la résolution et historique immuable des revues (`IncidentReviews`).

#### 4. Scoring de risque IA (ONNX)
- Inférence locale via `Microsoft.ML.OnnxRuntime` (`1.32.0`) sur le modèle `AccessGuard/Models/AI/accessguard_model.onnx` (RandomForest entraîné via `AI/train_accessguard_model.ipynb`), avec mode **fallback heuristique** automatique si le modèle est absent.
- Analyse de 6 caractéristiques contextuelles : `HourOfDay`, `IsWeekend`, `FailedAttempts15m`, `IsNewIp`, `RolePrivilegeLevel` et `TwoFactorEnabled`.
- Consultation des scores de risque sur les événements d'audit récents (`GET /api/audit/ai-insights`) et simulation interactive de menaces (`POST /api/audit/ai-simulate`).
- *Module complémentaire d'entraînement hors-ligne* (`AI/train_accessguard_model.ipynb`) : jeu de données synthétique de `3 000` événements (`68 %` normaux / `32 %` suspects selon 4 profils de menaces + `~2,5 %` de bruit), découpage `80/20` stratifié, `RandomForestClassifier` (`n_estimators=120`, `max_depth=8`, `min_samples_leaf=4`, `class_weight="balanced"`), export ONNX (opset `15`, `zipmap=False`) et contrôle de parité `< 1e-5` — aucun serveur Python requis à l'exécution.

#### 5. Analyse du trafic & Régulation adaptative
- Agrégation continue (rafraîchissement toutes les `30` secondes) du trafic HTTP temps réel et de l'historique SQLite `AuditEvents` sur `14` jours par tranche horaire (`00h`–`23h`).
- Classification horaire automatique (`Faible` : `30` req/min, `Normal` : `60` req/min, `Élevé` : `60–120` req/min, `Pic` : jusqu'à `180` req/min pour la politique `authentication`, et $\times 2$ pour le `GlobalLimiter`).
- Visualisation SVG interactive sur 24h dans le portail et outil CLI autonome `TrafficAnalyzer` (audit, simulation horaire, scénario `--demo-peak-17h`, auto-vérification `--verify`).

#### 6. Journal d'audit & Export
- Enregistrement systématique des actions d'authentification, d'administration, de sécurité et de fédération SSO.
- Recherche normalisée (acteur, action, ressource, IP y compris correspondance IPv4/IPv6 loopback `127.0.0.1` / `0000:0000:0000:0000:0000:0000:0000:0001`), filtrage par résultat et plage de dates UTC.
- Export CSV des événements filtrés.

#### 7. Passerelle SSO partenaire (PKCE) & `SiteX`
- Exposition des points d'entrée `/connect/authorize`, `/connect/password`, `/connect/factor` et `/connect/exchange`.
- Validation stricte des clients enregistrés et de leurs URL de callback, vérification de la preuve PKCE (`challenge = base64url(SHA256(verifier))`) et du paramètre `state`, émission de codes d'autorisation en mémoire valables `60` secondes à usage unique.
- Démonstration complète via l'application partenaire locale `SiteX` (`http://127.0.0.1:5292`).

### Besoins non-fonctionnels

| Catégorie | Exigences clés |
| --- | --- |
| **Sécurité & Confidentialité** | Chiffrement au repos des secrets TOTP et codes de récupération (`ProtectedUserStore` + ASP.NET Core Data Protection / **DPAPI** sous Windows) ; cookies `AccessGuard.Session` (`HttpOnly`, `SameSite=Lax`, expiration glissante `30 min`, `Secure` hors développement) ; protection **CSRF** (`X-CSRF-TOKEN`, cookie `AccessGuard.Csrf` `SameSite=Strict`) ; aucun secret dans `localStorage` ; neutralisation anti-injection de formules lors de l'export CSV ; invalidation immédiate des sessions (`SecurityStampValidator` à intervalle nul) lors d'un changement de rôle ou de désactivation. |
| **Résolution d'IP anti-usurpation** | `ClientIpMiddleware` ne fait confiance aux en-têtes `CF-Connecting-IP`, `True-Client-IP`, `X-Forwarded-For`, `X-Real-IP` que lorsque le pair distant est un proxy explicitement approuvé (`TrustLoopbackProxies`, `TrustPrivateNetworkProxies` ou `TrustedProxies`). |
| **Intégrité & Fiabilité** | Journal d'audit et historique de triage strictement **en ajout seul** (`AppDbContext.SaveChangesAsync` interdit `Modified`/`Deleted` sur `AuditEvent` et `IncidentReview`) ; concurrence optimiste via `ConcurrencyStamp` (comptes) et numéro de version (`IncidentReview.Id`) dans des transactions SQLite sérialisées ; fallback heuristique automatique si le modèle ONNX est indisponible. |
| **Performance & Disponibilité** | Limitation de débit adaptative avec en-têtes de transparence (`X-RateLimit-Limit`, `X-Traffic-Tier`, `X-Traffic-Peak-Hour`) ; inférence IA ONNX locale embarquée sans latence réseau ; plafonds protecteurs (`500` résultats à l'écran, `10 000` lignes à l'export CSV) ; indexation EF Core sur `AuditEvent(Time, ActorId)` et `IncidentReview(AlertId, Id)` ; rafraîchissement asynchrone du profil de trafic toutes les `30s`. |
| **Maintenabilité & Testabilité** | Architecture claire séparant contrôleurs MVC/API, couche `Security`, `Services` métier et `Data` EF Core ; migrations automatiques au démarrage ; suite de tests reproductibles utilisant des bases SQLite temporaires isolées. |
| **Ergonomie & Accessibilité** | Interface Razor responsive, polices locales IBM Plex / Nunito, génération locale des QR codes (aucune dépendance externe), graphiques SVG 24h et compte à rebours temps réel des blocages actifs. |

---

## Les acteurs et leurs rôles

| Acteur | Type | Rôle et responsabilités |
| --- | --- | --- |
| **Administrateur** | Humain (rôle RBAC) | Détient les **6 permissions** (`users.read`, `users.write`, `roles.assign`, `audit.read`, `audit.export`, `roles.write`). Gère les comptes utilisateurs, attribue les rôles, configure la matrice RBAC, consulte l'audit, le trafic/SOC et les scores IA ONNX, et effectue le **triage complet des incidents** (prise en charge, libération, changement de gravité/statut, résolution avec note obligatoire). Soumis aux garde-fous de protection du dernier administrateur actif. |
| **Auditeur** | Humain (rôle RBAC) | Détient **3 permissions en lecture/export** (`users.read`, `audit.read`, `audit.export`). Consulte l'annuaire des utilisateurs, le journal d'audit, la vue d'ensemble SOC, l'analyseur de trafic 24h, l'analyse et simulation de risque IA ONNX, la file d'incidents (en lecture seule) et exporte les journaux au format CSV. Ne peut ni modifier les comptes ni trier les incidents. |
| **Employé** | Humain (rôle RBAC) | Ne détient aucune permission administrative. Accède à son espace personnel pour consulter/modifier son profil, configurer ou désactiver sa 2FA TOTP, et s'authentifie via la passerelle SSO vers les applications partenaires autorisées. |
| **Visiteur (non authentifié)** | Humain | Accède uniquement aux écrans publics d'authentification (`/Portal/Login`, `/api/auth/login`, `/api/auth/twofactor`), à l'initialisation initiale du premier administrateur (en développement local sur base vide via `/Portal/Initialize`) et à l'écran d'autorisation SSO (`/connect/authorize`). |
| **Application Partenaire (`Site X`)** | Système externe | Initie le flux d'authentification fédérée PKCE en redirigeant l'utilisateur vers `/connect/authorize` avec `client`, `state` et `challenge`, reçoit le code d'autorisation à usage unique sur son URL de callback enregistrée, puis appelle `POST /connect/exchange` (serveur-à-serveur) avec le `verifier` PKCE pour obtenir l'identité `{ subject, client }`. |

### Matrice RBAC par défaut

| Permission | Administrateur | Auditeur | Employé |
| --- | :---: | :---: | :---: |
| `users.read` (consulter l'annuaire) | ✅ | ✅ | ❌ |
| `users.write` (créer / modifier des comptes) | ✅ | ❌ | ❌ |
| `roles.assign` (attribuer un rôle supérieur) | ✅ | ❌ | ❌ |
| `audit.read` (audit, SOC, trafic 24h & IA ONNX) | ✅ | ✅ | ❌ |
| `audit.export` (export CSV du journal) | ✅ | ✅ | ❌ |
| `roles.write` (modifier la matrice RBAC) | ✅ | ❌ | ❌ |

*(Le triage d'incidents `POST /api/audit/incidents/{id}/review` requiert à la fois la policy `audit.read` et le rôle `Administrateur`.)*

---

## Les technologies choisies

| Couche | Technologies | Rôle / Justification |
| --- | --- | --- |
| **Backend & Framework** | **C# / .NET 10 (`net10.0`)**, **ASP.NET Core MVC & Web API** | Performances élevées, typage fort, pipeline middleware sécurisé et support natif des policies d'autorisation. |
| **Identité & Sécurité** | **ASP.NET Core Identity (`10.0.15`)**, **TOTP** (Google Authenticator), **Data Protection (DPAPI)** via `ProtectedUserStore`, **Antiforgery CSRF** (`X-CSRF-TOKEN`), **Rate Limiting** natif, **PKCE SHA-256** (`System.Security.Cryptography`), **`MemoryCache`** | Standard industriel .NET pour la gestion des utilisateurs/mots de passe/lockout, chiffrement au repos des secrets 2FA, défense CSRF/brute-force et gestion des tickets SSO éphémères. |
| **Intelligence Artificielle** | Exécution : **`Microsoft.ML.OnnxRuntime` (`1.32.0`)**, modèle **ONNX** (`accessguard_model.onnx`) · Entraînement hors-ligne : **Python 3**, **`scikit-learn`**, **`skl2onnx`**, **`onnxruntime`**, **`pandas`**, **`numpy`**, **`matplotlib`** (Google Colab, `AI/train_accessguard_model.ipynb`) | Scoring de risque contextuel embarqué 100 % natif .NET côté serveur (aucun serveur Python requis à l'exécution), avec repli heuristique automatique. |
| **Persistance & ORM** | **Entity Framework Core (`10.0.15`)**, **SQLite** (`Microsoft.EntityFrameworkCore.Sqlite`), **EF Core Migrations** | Stockage léger et autonome adapté au mono-instance, transactions sérialisées fiables pour la détection anti-brute-force et le versionnement des revues d'incidents. |
| **Frontend** | **Razor Views (`.cshtml`)**, **HTML5**, **CSS3**, **JavaScript natif (Vanilla JS)**, **Bootstrap 5**, **jQuery Validation**, **`qrcode.min.js`**, **SVG natif**, polices **IBM Plex / Nunito** | Rendu serveur maîtrisé, génération locale des QR codes TOTP sans fuite vers un service tiers, graphiques SVG 24h intégrés sans bibliothèque lourde. |
| **Applications compagnes** | **`SiteX`** (ASP.NET Core Web App .NET 10), **`TrafficAnalyzer`** (CLI .NET 10) | Démonstration de bout en bout du flux SSO PKCE et outil autonome d'audit/simulation du régulateur horaire. |
| **Tests & Qualité** | **`.NET` (`tests/PartnerFlow`)**, **Node.js**, **Playwright (`1.65.0`)**, **`jsqr` (`1.4.0`)**, **`pngjs` (`5.0.0`)** | Validation automatisée des flux API, du parcours PKCE, du scan QR code TOTP réel en navigateur et des scénarios anti-brute-force. |
| **Outillage & Versioning** | **Solution `.slnx`**, **Git / GitHub (`saadobr/AccessGuard`)** | Structuration multi-projets .NET 10 et suivi collaboratif des livrables. |

---

## Diagrammes UML & Modélisation

### Diagramme de cas d'utilisation (Use Case)

```mermaid
flowchart LR
    Visiteur["Visiteur (non authentifié)"]
    Employe["Employé"]
    Auditeur["Auditeur"]
    Admin["Administrateur"]
    SiteX["Application Partenaire (Site X)"]

    subgraph AccessGuard["Système AccessGuard"]
        UC_Init(["Initialiser le premier administrateur"])
        UC_Login(["S'authentifier (Login)"])
        UC_2FA(["Valider la 2FA TOTP / Code récupération"])
        UC_Guard(["Contrôler brute-force & débit adaptatif"])
        UC_Profile(["Gérer son profil & sa 2FA"])
        UC_SSO(["S'authentifier via SSO PKCE"])
        UC_Exchange(["Échanger le code PKCE (serveur à serveur)"])
        UC_UsersRead(["Consulter l'annuaire (users.read)"])
        UC_AuditRead(["Consulter audit, SOC & trafic 24h (audit.read)"])
        UC_AI(["Analyser & simuler le risque IA ONNX (audit.read)"])
        UC_Export(["Exporter l'audit en CSV (audit.export)"])
        UC_UsersWrite(["Créer / modifier utilisateurs (users.write)"])
        UC_Roles(["Attribuer rôles & matrice RBAC (roles.assign / roles.write)"])
        UC_Triage(["Trier & résoudre incidents SOC"])
        UC_Log(["Journaliser en ajout seul"])
    end

    Visiteur --> UC_Init
    Visiteur --> UC_Login
    Employe --> UC_Login
    Employe --> UC_Profile
    Employe --> UC_SSO
    SiteX --> UC_Exchange

    Auditeur --> UC_UsersRead
    Auditeur --> UC_AuditRead
    Auditeur --> UC_AI
    Auditeur --> UC_Export
    Auditeur -.->|"hérite de"| Employe

    Admin --> UC_UsersWrite
    Admin --> UC_Roles
    Admin --> UC_Triage
    Admin -.->|"hérite de"| Auditeur

    UC_2FA -.->|"«extend»"| UC_Login
    UC_Login -.->|"«include»"| UC_Guard
    UC_SSO -.->|"«include»"| UC_Guard
    UC_SSO -.->|"«include»"| UC_Log
    UC_UsersWrite -.->|"«include»"| UC_Log
    UC_Roles -.->|"«include»"| UC_Log
    UC_Triage -.->|"«include»"| UC_Log
```

### Diagramme de classes

```mermaid
classDiagram
    class IdentityUser {
        +string Id
        +string Email
        +string UserName
        +bool TwoFactorEnabled
        +string SecurityStamp
        +string ConcurrencyStamp
        +DateTimeOffset? LockoutEnd
    }

    class AppUser {
        +string FullName
        +bool IsActive
    }

    class IdentityRole {
        +string Id
        +string Name
    }

    class RolePermission {
        +string Role
        +string Permission
    }

    class AuditEvent {
        +long Id
        +DateTime Time
        +string ActorId
        +string Actor
        +string Action
        +string Resource
        +string Result
        +string Ip
        +string TargetId
        +string SearchText
        +DateTime? IncidentWindowStart
    }

    class IncidentReview {
        +long Id
        +long AlertId
        +DateTime Time
        +string Actor
        +string Status
        +string Severity
        +string? OwnerId
        +string? Owner
        +string Note
    }

    class PartnerSite {
        +string Name
        +string Callback
        +string[] UserIds
        +bool AllowDevelopmentAccounts
    }

    class AppDbContext {
        +DbSet~RolePermission~ RolePermissions
        +DbSet~AuditEvent~ AuditEvents
        +DbSet~IncidentReview~ IncidentReviews
        +SaveChangesAsync(CancellationToken) Task~int~
    }

    class ProtectedUserStore {
        -IDataProtector protector
        +SetTokenAsync(AppUser, string, string, string?) Task
        +GetTokenAsync(AppUser, string, string) Task~string~
    }

    class PermissionHandler {
        +HandleRequirementAsync(AuthorizationHandlerContext, PermissionRequirement) Task
    }

    class AuditService {
        ~string? ClientIp
        +WriteAsync(string action, string resource, string result, string target, string? actor) Task
    }

    class BruteForceProtection {
        -BruteForceOptions settings
        +GetActiveBlockAsync() Task~DateTime~
        +RecordFailureAsync(string action, string result, string target, string? actor) Task~DateTime~
    }

    class AuditIncidents {
        +GetOverviewAsync() Task~Overview~
        +GetAlertAsync(long id) Task~Detail~
        +GetAccountBlockAsync(string id) Task~Detail~
    }

    class IncidentWorkflow {
        +GetQueueAsync(string? status, string? severity, string? search, int page) Task~Queue~
        +GetReviewAsync(long id, bool highSeverity, string? userId, bool canManage) Task~Review~
        +UpdateAsync(long id, IncidentReviewRequest request, string userId, string actor) Task~ReviewResult~
    }

    class AiRiskScoringService {
        -InferenceSession? session
        -string inputName
        +GetStatus() AiModelStatus
        +Predict(AiRiskFeatures raw) AiRiskPrediction
        +AnalyzeRecentAuditEventsAsync(AppDbContext db) Task~AiInsightsSnapshot~
        +Dispose() void
    }

    class TrafficRegulator {
        -TrafficRegulatorOptions options
        -long[] liveHourlyCounts
        -TrafficSnapshot snapshot
        +RecordRequest(PathString path, DateTime? nowLocal) void
        +GetCurrentDecision(DateTime? nowLocal) TrafficDecision
        +GetSnapshot(DateTime? nowLocal) TrafficSnapshot
        +RecomputeFromMemory(DateTime? nowLocal) TrafficSnapshot
        +RefreshAsync(AppDbContext db, CancellationToken token) Task~TrafficSnapshot~
    }

    class PartnerGateway {
        -MemoryCache cache
        +Site(string id) PartnerSite?
        +Admits(PartnerSite site, AppUser user) bool
        +Token(string? value) bool
        +Challenge(string verifier) string
        +Issue~T~(string purpose, T data, TimeSpan lifetime) string
        +Take~T~(string purpose, string? key, Func~T,bool~? matches) T?
    }

    IdentityUser <|-- AppUser
    AppUser "*" -- "*" IdentityRole : UserRoles
    IdentityRole "1" -- "*" RolePermission : Role
    AppUser "0..1" -- "*" AuditEvent : ActorId
    AuditEvent "1" o-- "*" IncidentReview : AlertId

    AppDbContext --> AppUser : gère
    AppDbContext --> RolePermission : gère
    AppDbContext --> AuditEvent : ajout seul
    AppDbContext --> IncidentReview : ajout seul

    ProtectedUserStore --> AppDbContext : chiffre tokens 2FA
    PermissionHandler --> AppDbContext : vérifie droits
    AuditService --> AppDbContext : écrit
    BruteForceProtection --> AppDbContext : transaction
    BruteForceProtection --> AuditService : journalise alertes
    AuditIncidents --> AppDbContext : analyse
    IncidentWorkflow --> AppDbContext : versionne revues
    IncidentWorkflow --> AuditService : journalise triage
    AiRiskScoringService ..> AppDbContext : analyse AuditEvents
    TrafficRegulator ..> AppDbContext : lit AuditEvents
    PartnerGateway *-- PartnerSite : valide
    PartnerGateway ..> AppUser : Admits
```

### Diagramme de séquence

Le diagramme ci-dessous décrit le flux complet d'authentification fédérée **SSO PKCE** avec contrôle d'IP/débit, défense anti-brute-force, validation **2FA TOTP** chiffrée et journalisation d'audit :

```mermaid
sequenceDiagram
    actor Utilisateur
    participant SiteX as SiteX (Partenaire)
    participant Middleware as ClientIpMiddleware & TrafficRegulator
    participant Partner as PartnerController & PartnerGateway
    participant Security as Identity, ProtectedUserStore & BruteForceProtection
    participant AuditDB as AuditService & SQLite

    Utilisateur->>SiteX: Clique sur "Se connecter"
    SiteX-->>Utilisateur: Génère state + verifier PKCE et redirige avec challenge = base64url(SHA256(verifier))
    Utilisateur->>Middleware: GET /connect/authorize?client=site-x&state=...&challenge=...
    Middleware->>Middleware: Résout IP réelle (si proxy de confiance) & contrôle quota horaire
    Middleware->>Partner: Transmet la requête
    Partner->>Security: GetActiveBlockAsync()
    Security->>AuditDB: Vérifie blocage IP actif
    AuditDB-->>Security: Aucun blocage
    Partner->>Partner: Issue("login", PartnerRequest, 5 min)
    Partner-->>Utilisateur: Affiche page de connexion avec ticket "login"

    Utilisateur->>Middleware: POST /connect/password (ticket, email, password)
    Middleware->>Partner: Transmet la requête
    Partner->>Partner: Take("login", ticket) [usage unique]
    Partner->>Security: CheckPasswordSignInAsync(user, password, lockoutOnFailure=true)

    alt Échec d'authentification
        Security-->>Partner: Failed / LockedOut
        Partner->>Security: RecordFailureAsync(...)
        Security->>AuditDB: Transaction SQLite : écrit échec + vérifie seuils IP / distribué / spraying
        opt Seuil atteint
            Security->>AuditDB: Crée Alerte & bloque IP (900s) ou verrouille compte
            Partner-->>Utilisateur: HTTP 429 / 403 (accès bloqué)
        end
    else Identifiants valides
        Security-->>Partner: Succeeded
        opt 2FA TOTP activée sur le compte
            Partner->>Partner: Issue("mfa", PartnerProof, 5 min)
            Partner-->>Utilisateur: Demande le code 2FA (ticket "mfa")
            Utilisateur->>Middleware: POST /connect/factor (ticket, code)
            Middleware->>Partner: Transmet la requête
            Partner->>Partner: Take("mfa", ticket) [usage unique]
            Partner->>Security: VerifyTwoFactorTokenAsync (déchiffre secret via ProtectedUserStore / DPAPI)
            Security-->>Partner: Code valide & ResetAccessFailedCountAsync
        end
        Partner->>AuditDB: WriteAsync("Connexion") & WriteAsync("Accès partenaire accordé") [ajout seul]
        Partner->>Partner: Issue("grant", PartnerProof, 60s)
        Partner-->>Utilisateur: Redirection 302 vers Callback?code=...&state=...
    end

    Utilisateur->>SiteX: Transmet code & state au callback
    SiteX->>Partner: POST /connect/exchange { client, code, verifier }
    Partner->>Partner: Calcule SHA256(verifier) == challenge & Take("grant", code) [usage unique]
    Partner->>Security: VerifiedUser(proof, site) [vérifie IsActive, SecurityStamp, Lockout]
    Partner-->>SiteX: 200 OK { subject, client }
    SiteX-->>Utilisateur: Session partenaire ouverte
```

---

## Diagramme de Gantt

Planning calé sur la chronologie réelle du dépôt `saadobr/AccessGuard` (novembre – décembre 2026) :

```mermaid
gantt
    title Planification du projet AccessGuard (saadobr/AccessGuard)
    dateFormat YYYY-MM-DD
    axisFormat %d/%m

    section Analyse & Conception
    Cadrage contexte et besoins            :a1, 2026-11-05, 4d
    Conception BDD et matrice RBAC         :a2, after a1, 3d
    Modelisation UML Use Case Classe Seq   :a3, after a2, 3d

    section Socle IAM RBAC & Audit
    Projet ASP.NET Core et SQLite EF Core  :b1, 2026-11-11, 4d
    Identity et 2FA TOTP chiffre DPAPI     :b2, 2026-11-12, 3d
    RBAC serveur et garde-fous admin       :b3, 2026-11-13, 2d
    Journal audit en ajout seul            :b4, 2026-11-14, 1d
    Jalon Socle IAM v1                     :milestone, m1, 2026-11-15, 0d

    section Centre SOC & Anti-Brute-Force
    Defense brute force IP distribue spray :c1, 2026-11-16, 2d
    Workflow triage et IncidentReviews     :c2, 2026-11-17, 1d
    Tableau de bord SOC et export CSV      :c3, 2026-11-17, 1d
    Jalon Centre SOC                       :milestone, m2, 2026-11-18, 0d

    section SSO PKCE SiteX & Trafic
    Passerelle SSO PKCE et client SiteX    :d1, 2026-11-20, 12d
    ClientIpMiddleware et formatage IPv6   :d2, 2026-12-02, 7d
    TrafficRegulator et CLI TrafficAnalyzer:d3, 2026-12-09, 10d
    Tests PartnerFlow et suite Playwright  :d4, 2026-12-14, 6d
    Jalon SSO et Trafic                    :milestone, m3, 2026-12-20, 0d

    section IA ONNX & Documentation
    Module IA ONNX et livrables Docs       :e1, 2026-12-21, 6d
    Mise a jour finale README              :e2, 2026-12-27, 1d
    Jalon Livraison finale                 :milestone, m4, 2026-12-27, 0d
```

---

## Architecture de la solution

```text
AccessGuard/
├── AccessGuard.slnx                 # Solution .NET 10 (AccessGuard, SiteX, TrafficAnalyzer)
├── AI/
│   └── train_accessguard_model.ipynb # Notebook d'entraînement du modèle RandomForest ONNX
├── Docs/
│   ├── Rapport_Cahier_des_Charges.pdf # Cahier des charges du projet
│   ├── diagrams/                    # Diagrammes UML et matrice de confusion (PNG)
│   └── screenshots/                 # Captures d'écran de l'application (PNG)
├── AccessGuard/                     # Application Web IAM, passerelle SSO et console SOC
│   ├── Controllers/                 # AuthController, AccountApiController, WorkspaceController, PartnerController, PortalController, HomeController
│   ├── Data/                        # AppDbContext, AppDbFactory, migrations EF Core
│   ├── Models/
│   │   ├── AI/accessguard_model.onnx # Modèle IA embarqué pour le scoring de risque
│   │   └── Requests.cs              # Modèles de requêtes API
│   ├── Security/                    # Permissions (RBAC), ProtectedUserStore, ClientIpMiddleware, SearchText
│   ├── Services/                    # AuditService, BruteForceProtection, AuditIncidents, IncidentWorkflow, AiRiskScoringService, TrafficRegulator, PartnerGateway, SecurityAnalytics
│   ├── Views/                       # Vues Razor (Portal, Partner, Home, Shared/_Layout)
│   └── wwwroot/                     # Assets statiques (logo, CSS, JS, polices IBM Plex / Nunito, qrcode.min.js)
├── SiteX/                           # Client partenaire local de démonstration (flux PKCE sur http://127.0.0.1:5292)
├── TrafficAnalyzer/                 # Outil CLI autonome d'analyse du trafic horaire et d'auto-vérification
└── tests/                           # Suite d'intégration Playwright/Node (backend.cjs, brute-force.cjs) & PartnerFlow (.NET)
```

---

## Documentation & Livrables (`Docs/`)

Le dépôt inclut des ressources documentaires complémentaires dans `Docs/` :
- **Cahier des charges** : [Docs/Rapport_Cahier_des_Charges.pdf](Docs/Rapport_Cahier_des_Charges.pdf)
- **Diagrammes UML & IA** (`Docs/diagrams/`) : `01_use_case.png`, `02_class_diagram.png`, `03_sequence_auth_ai.png`, `04_sequence_sso_pkce.png`, `05_confusion_matrix.png`
- **Captures d'écran** (`Docs/screenshots/`) : `01_login_2fa_qr.png`, `02_roles_rbac.png`, `03_audit_soc.png`, `04_ai_threat_simulator.png`

---

## Surface API principale

| Domaine | Endpoints | Accès / Protection |
| --- | --- | --- |
| **Session & Auth** | `GET /api/auth/session`, `POST /api/auth/bootstrap`, `POST /api/auth/login`, `POST /api/auth/twofactor`, `POST /api/auth/logout` | Anonyme (sauf `logout`) · Rate limiter `authentication` · CSRF |
| **Compte personnel** | `POST /api/account/profile`, `POST /api/account/twofactor/prepare`, `POST /api/account/twofactor/enable`, `POST /api/account/twofactor/disable` | Authentifié · Confirmation mot de passe / TOTP · Rate limiter `authentication` |
| **Utilisateurs & RBAC** | `GET /api/workspace`, `POST /api/users`, `PUT /api/users/{id}`, `PUT /api/roles` | Authentifié · Policies `users.write`, `roles.assign`, `roles.write` |
| **Audit & SOC** | `GET /api/audit`, `GET /api/audit/incidents`, `GET /api/audit/incidents/{id}`, `GET /api/audit/incidents/accounts/{id}`, `GET /api/audit/queue`, `POST /api/audit/incidents/{id}/review`, `GET /api/audit/metrics`, `GET /api/audit/export` | Policies `audit.read`, `audit.export`, rôle `Administrateur` pour le triage |
| **Scoring IA (ONNX)** | `GET /api/audit/ai-insights`, `POST /api/audit/ai-simulate` | Policy `audit.read` |
| **Trafic & Débit** | `GET /api/audit/traffic`, `POST /api/audit/traffic/refresh`, `GET /api/audit/traffic/simulate?hour=0..23` | Policy `audit.read` |
| **Passerelle SSO** | `GET /connect/authorize`, `POST /connect/password`, `POST /connect/factor`, `POST /connect/exchange` | Anonyme · PKCE SHA-256 · Rate limiter `authentication` |

---

## Démarrage local & Tests (PowerShell)

### Prérequis
- **SDK .NET 10**
- **Node.js** *(optionnel, uniquement pour les tests d'intégration Playwright dans `tests/`)*

### 1. Lancer AccessGuard
```powershell
dotnet run --project .\AccessGuard\AccessGuard.csproj --launch-profile http
```
- Portail local : `http://localhost:5291` (profil HTTPS alternatif `--launch-profile https` sur `https://localhost:7165`).
- Au premier lancement sur base vide en développement, ouvrir `/Portal/Initialize` pour créer le premier `Administrateur`, puis activer la 2FA TOTP dans `/Portal/Setup2FA`.
- Les données persistées se trouvent dans `AccessGuard/App_Data/accessguard.db` (base SQLite) et `AccessGuard/App_Data/keys/` (clés Data Protection / DPAPI).

### 2. Lancer SiteX (démonstration SSO PKCE)
Dans un second terminal PowerShell pendant qu'AccessGuard tourne sur le port `5291` :
```powershell
dotnet run --project .\SiteX\SiteX.csproj --launch-profile http
```
- Ouvrir `http://127.0.0.1:5292` et cliquer sur **Se connecter**.

### 3. Lancer l'analyseur de trafic CLI (`TrafficAnalyzer`)
```powershell
# Analyse de la base SQLite réelle
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release

# Scénario de démonstration avec pic de trafic à 17h
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --demo-peak-17h --hour 17

# Simulation de la décision du régulateur à une heure précise (ex. 11h)
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --hour 11
```

### 4. Exécuter les tests automatisés
Les tests utilisent des bases SQLite temporaires isolées et ne modifient pas la base locale.

```powershell
# 1. Auto-vérification TrafficAnalyzer, TrafficRegulator et ClientIpMiddleware
dotnet run --project .\TrafficAnalyzer\TrafficAnalyzer.csproj -c Release -- --verify

# 2. Flux partenaire PKCE complet (autorisation, 2FA, blocage IP, audit, échange à usage unique)
dotnet run --project .\tests\PartnerFlow\PartnerFlow.csproj -c Release

# 3. Suite d'intégration Backend + Navigateur (Playwright) et tests anti-brute-force
dotnet build .\AccessGuard\AccessGuard.csproj
npm install --prefix tests
npm test --prefix tests
npm run test:brute-force --prefix tests
```

### 5. Ré-entraîner le modèle IA (optionnel)
Le modèle pré-entraîné est déjà embarqué dans le dépôt. Pour le régénérer, exécutez `AI/train_accessguard_model.ipynb` dans Google Colab (ou en local avec Python), puis placez le fichier produit `accessguard_model.onnx` dans `AccessGuard/Models/AI/accessguard_model.onnx`.
