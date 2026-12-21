Project Wallet — File Structure
I recommend a monorepo architecture containing independent React Native and WinUI 3 applications, with a common backend, security specifications, data contracts and cryptographic test vectors.
1. Root project structure
Project-Wallet/
│
├── apps/
│   ├── mobile/                 # React Native + TypeScript
│   └── desktop/                # WinUI 3 + C#
│
├── backend/
│   └── supabase/               # Authentication, database, sync
│
├── shared/
│   ├── contracts/              # Shared data schemas
│   ├── crypto-spec/            # Encryption protocol
│   ├── crypto-test-vectors/    # Cross-platform crypto testing
│   └── design-tokens/          # Common design system
│
├── security/
│   ├── threat-model/
│   ├── test-evidence/
│   └── incident-runbooks/
│
├── docs/
│   ├── architecture/
│   ├── security/
│   ├── requirements/
│   └── development/
│
├── scripts/
├── .github/
│   └── workflows/
│
├── .gitignore
├── .editorconfig
├── .env.example
├── SECURITY.md
├── CONTRIBUTING.md
└── README.md


2. Mobile application — React Native
Use a feature-based architecture, separating application features from the security and infrastructure layers.
apps/mobile/
│
├── android/
├── ios/
│
├── src/
│   ├── app/
│   │   ├── App.tsx
│   │   ├── navigation/
│   │   └── providers/
│   │
│   ├── features/
│   │   ├── onboarding/
│   │   ├── authentication/
│   │   ├── dashboard/
│   │   ├── vault/
│   │   ├── credentials/
│   │   ├── payment-cards/
│   │   ├── identity-cards/
│   │   ├── tickets/
│   │   ├── documents/
│   │   ├── search/
│   │   ├── backup/
│   │   ├── synchronization/
│   │   └── settings/
│   │
│   ├── core/
│   │   ├── security/
│   │   │   ├── CryptoBridge.ts
│   │   │   ├── VaultSession.ts
│   │   │   ├── KeyManagement.ts
│   │   │   ├── BiometricAuth.ts
│   │   │   └── AutoLock.ts
│   │   │
│   │   ├── database/
│   │   │   ├── Database.ts
│   │   │   ├── migrations/
│   │   │   └── repositories/
│   │   │
│   │   ├── network/
│   │   ├── storage/
│   │   ├── permissions/
│   │   └── errors/
│   │
│   ├── services/
│   │   ├── ocr/
│   │   ├── scanner/
│   │   ├── file-import/
│   │   ├── notifications/
│   │   └── sync/
│   │
│   ├── components/
│   │   ├── ui/
│   │   ├── forms/
│   │   └── layout/
│   │
│   ├── hooks/
│   ├── store/
│   ├── types/
│   ├── constants/
│   ├── utils/
│   ├── theme/
│   └── assets/
│       ├── icons/
│       ├── fonts/
│       └── images/
│
├── native/
│   └── wallet-security/
│       ├── android/            # Kotlin
│       ├── ios/                # Swift
│       └── src/                # TypeScript native bindings
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── security/
│
├── package.json
├── tsconfig.json
├── metro.config.js
├── babel.config.js
└── README.md


Individual feature structure
Each feature follows a consistent internal structure.

For example, the Ticket Management module:
features/tickets/
│
├── screens/
│   ├── TicketsScreen.tsx
│   ├── TicketDetailsScreen.tsx
│   ├── AddTicketScreen.tsx
│   └── EditTicketScreen.tsx
│
├── components/
│   ├── TicketCard.tsx
│   ├── TicketPreview.tsx
│   ├── BarcodeViewer.tsx
│   └── ImportOptions.tsx
│
├── services/
│   ├── TicketImportService.ts
│   ├── TicketOCRService.ts
│   └── TicketService.ts
│
├── repositories/
│   └── TicketRepository.ts
│
├── schemas/
│   └── TicketSchema.ts
│
├── types/
│   └── Ticket.ts
│
├── hooks/
│   └── useTickets.ts
│
└── index.ts


3. Desktop application — WinUI 3
Use Clean Architecture combined with MVVM to separate the Windows interface, business logic, cryptography and infrastructure.
apps/desktop/
│
├── Wallet.sln
│
├── src/
│   ├── Wallet.App/
│   │   ├── App.xaml
│   │   ├── App.xaml.cs
│   │   ├── MainWindow.xaml
│   │   ├── MainWindow.xaml.cs
│   │   │
│   │   ├── Views/
│   │   │   ├── Dashboard/
│   │   │   ├── Authentication/
│   │   │   ├── Credentials/
│   │   │   ├── PaymentCards/
│   │   │   ├── IdentityCards/
│   │   │   ├── Tickets/
│   │   │   ├── Documents/
│   │   │   └── Settings/
│   │   │
│   │   ├── ViewModels/
│   │   ├── Controls/
│   │   ├── Converters/
│   │   ├── Navigation/
│   │   ├── Resources/
│   │   ├── Themes/
│   │   ├── Assets/
│   │   └── Wallet.App.csproj
│   │
│   ├── Wallet.Domain/
│   │   ├── Entities/
│   │   │   ├── Vault.cs
│   │   │   ├── Credential.cs
│   │   │   ├── PaymentCardReference.cs
│   │   │   ├── IdentityCard.cs
│   │   │   ├── Ticket.cs
│   │   │   └── Document.cs
│   │   ├── Enums/
│   │   ├── ValueObjects/
│   │   └── Wallet.Domain.csproj
│   │
│   ├── Wallet.Application/
│   │   ├── Interfaces/
│   │   ├── UseCases/
│   │   ├── Services/
│   │   ├── Validators/
│   │   ├── DTOs/
│   │   └── Wallet.Application.csproj
│   │
│   ├── Wallet.Security/
│   │   ├── Cryptography/
│   │   │   ├── AesGcmEncryption.cs
│   │   │   ├── Argon2KeyDerivation.cs
│   │   │   ├── HkdfKeyDerivation.cs
│   │   │   └── EncryptionEnvelope.cs
│   │   ├── Keys/
│   │   ├── Authentication/
│   │   ├── Session/
│   │   ├── DeviceAuthorization/
│   │   ├── Recovery/
│   │   └── Wallet.Security.csproj
│   │
│   ├── Wallet.Infrastructure/
│   │   ├── Database/
│   │   │   ├── SqlCipherDatabase.cs
│   │   │   ├── Migrations/
│   │   │   └── Repositories/
│   │   ├── Supabase/
│   │   ├── SecureStorage/
│   │   ├── FileStorage/
│   │   ├── Synchronization/
│   │   ├── OCR/
│   │   ├── Barcode/
│   │   ├── FileImport/
│   │   └── Wallet.Infrastructure.csproj
│   │
│   └── Wallet.Platform.Windows/
│       ├── WindowsHello/
│       ├── KeyProtection/
│       ├── Clipboard/
│       ├── Notifications/
│       └── SystemIntegration/
│
└── tests/
    ├── Wallet.Domain.Tests/
    ├── Wallet.Application.Tests/
    ├── Wallet.Security.Tests/
    ├── Wallet.Infrastructure.Tests/
    └── Wallet.Interop.Tests/


Desktop project responsibilities
Project	Responsibility
Wallet.App	XAML interface and ViewModels
Wallet.Domain	Entities and business rules
Wallet.Application	Use cases and service interfaces
Wallet.Security	Encryption, keys and vault sessions
Wallet.Infrastructure	Database, storage and cloud services
Wallet.Platform.Windows	Windows-specific native capabilities
Wallet.Tests projects	Unit, integration and security testing
4. Backend — Supabase
backend/supabase/
│
├── functions/
│   ├── _shared/
│   │   ├── authentication.ts
│   │   ├── authorization.ts
│   │   ├── device-proof.ts
│   │   ├── validation.ts
│   │   └── errors.ts
│   │
│   ├── vault-sync/
│   ├── device-enrollment/
│   ├── device-approval/
│   ├── device-revocation/
│   ├── encrypted-backup/
│   ├── attachment-upload/
│   └── account-deletion/
│
├── migrations/
│   ├── 0001_create_vaults.sql
│   ├── 0002_create_devices.sql
│   ├── 0003_create_wrapped_keys.sql
│   ├── 0004_create_revisions.sql
│   ├── 0005_create_attachments.sql
│   ├── 0006_create_sync_metadata.sql
│   ├── 0007_security_policies.sql
│   └── 0008_storage_policies.sql
│
├── tests/
│   ├── authorization/
│   ├── row-level-security/
│   ├── device-enrollment/
│   └── synchronization/
│
├── config.toml
├── seed.sql
└── README.md


The backend is responsible for authentication, device authorization, encrypted data synchronization and storage. It must not be responsible for decrypting vault records.
5. Shared cross-platform resources
This directory is particularly important because React Native and WinUI use different programming languages.
shared/
│
├── contracts/
│   ├── schemas/
│   │   ├── vault.schema.json
│   │   ├── credential.schema.json
│   │   ├── payment-reference.schema.json
│   │   ├── identity.schema.json
│   │   ├── ticket.schema.json
│   │   ├── document.schema.json
│   │   └── encrypted-envelope.schema.json
│   │
│   ├── api/
│   │   └── openapi.yaml
│   └── error-codes.json
│
├── crypto-spec/
│   ├── WLT1-Protocol.md
│   ├── Key-Management.md
│   ├── Encryption-Envelope.md
│   ├── Device-Authorization.md
│   └── Backup-Format.md
│
├── crypto-test-vectors/
│   ├── aes-gcm.json
│   ├── argon2id.json
│   ├── hkdf.json
│   ├── record-encryption.json
│   ├── attachment-encryption.json
│   └── recovery-wrapper.json
│
└── design-tokens/
    ├── colors.json
    ├── typography.json
    ├── spacing.json
    └── radius.json


6. Application architecture
React Native
Android / iOS

WinUI 3
Windows


Presentation Layer
Screens, Views, ViewModels, Components


Application Layer
Features, Use Cases, Services


Domain Layer
Entities, Business Rules, Contracts


Security Layer
Encryption, Key Management, Authentication


Infrastructure Layer
SQLCipher, Files, Native Device APIs


Encrypted synchronization only
Supabase
Optional cloud synchronization

The diagram shows the conceptual layers, not a strict dependency chain. Domain logic should remain independent of infrastructure and UI frameworks.
7. Local runtime storage
User data must be stored outside the source-code repository, in the operating system's protected application storage.
WalletData/
│
├── database/
│   └── vault.db                # SQLCipher encrypted database
│
├── attachments/
│   └── [random-uuid].enc
│
├── backups/
│   └── [random-uuid].wallet
│
└── staging/
    └── [random-uuid].enc


Master passwords and unencrypted vault keys must never be saved as files in this directory. Device-bound key protection should use Android Keystore, iOS Keychain or appropriate Windows security APIs.
8. Development order
Development roadmap
0/7 phases
[ ] Phase 1 — Foundation
Monorepo, application scaffolding and shared contracts

[ ] Phase 2 — Security Engine
Encryption, key management and interoperability tests

[ ] Phase 3 — Local Vault
Encrypted database, authentication and session management

[ ] Phase 4 — Core Modules
Credentials, payment references, identity cards and documents

[ ] Phase 5 — Ticket Management
PDF, images, share-to-Wallet, QR and OCR

[ ] Phase 6 — Cloud Synchronization
Supabase, device authorization and encrypted sync

[ ] Phase 7 — Release
Security audit, testing and distribution


My recommendation: Start by creating the monorepo and the two application projects. Implement the security engine and local vault before developing the individual Wallet modules.

This is the proposed target file structure, not a requirement to create every directory immediately. Add files as each feature is implemented to avoid unnecessary complexity.