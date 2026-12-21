# Project Wallet – Secure Digital Wallet Application
**1. Project overview****Project Wallet** is a secure digital wallet application designed to store, manage and protect users' personal credentials, payment card information, identity documents, travel tickets and entertainment passes in a centralized platform.

The application will prioritize data privacy, advanced encryption, secure authentication and controlled access to sensitive information.

**2. Project objectives**- Provide a centralized digital vault for sensitive information.
- Protect personal data using strong encryption.
- Enable quick and secure access to stored records.
- Reduce dependency on physical cards and documents.
- Prevent unauthorized access and data leakage.
- Provide secure backup and recovery options.

**3. Core application modules****Credential Manager**

Website credentials, application logins, usernames, passwords, secure notes and recovery codes.

**Payment Wallet**

Credit cards, debit cards, prepaid cards, cardholder information, expiry dates and tokenized card references.

**Identity Wallet**

Aadhaar, PAN, driving licence, passport, voter ID, employee ID and insurance cards.

**Travel Wallet**

Flight tickets, railway tickets, bus tickets, boarding passes and hotel reservations.

**Entertainment Wallet**

Movie tickets, concert passes, event tickets, membership cards and coupons.

**Secure Document Vault**

Personal documents, PDF files, certificates, images and confidential records.

**5. Security architecture**Security should be the primary foundation of the Wallet application, rather than an additional feature.

Master password, biometrics and MFA**Layer 1 — User Authentication**

Session management and automatic locking**Layer 2 — Application Security**

Client-side AES-256-GCM encryption**Layer 3 — Encryption Engine**

Hardware-backed keystore and key derivation**Layer 4 — Secure Key Management**

TLS 1.3 encrypted communication**Layer 5 — Secure Communication**

Encrypted local database and optional cloud backup**Layer 6 — Encrypted Storage**

**Security requirements**| Security feature               | Proposed implementation                      |
| ------------------------------ | -------------------------------------------- |
| Data encryption                | AES-256-GCM                                  |
| Master password key derivation | Argon2id                                     |
| Network encryption             | TLS 1.3                                      |
| Biometric authentication       | Fingerprint / Face ID                        |
| Multi-factor authentication    | Passkeys / TOTP                              |
| Key storage                    | Android Keystore / Apple Keychain            |
| Cloud privacy                  | Zero-knowledge architecture                  |
| Session protection             | Automatic vault lock                         |
| Sensitive display              | Data masking                                 |
| Backup                         | End-to-end encrypted backup                  |
| Logging                        | Security events without sensitive data       |
| Screenshot protection          | Where supported by OS                        |
| Clipboard protection           | Automatic clipboard clearing where supported |

**6. Data storage architecture**![image.png](https://media.xtiles.app/38bf1d07f21348216c161331739a615b2e8b7de36fcaa5c2b9991a40e4818bd1036649d9e421a6cdb62899e049cd7137/image.png?downloadName=image.png)


**7. Recommended technology stack**| Component                  | Technology                      |
| -------------------------- | ------------------------------- |
| Mobile application         | Flutter                         |
| Android support            | Android SDK                     |
| iOS support                | Apple iOS SDK                   |
| Web application (optional) | React / Next.js                 |
| Backend                    | Node.js / NestJS                |
| API                        | REST API                        |
| Cloud database             | PostgreSQL                      |
| Local database             | SQLCipher                       |
| Encryption                 | Audited cryptographic libraries |
| File storage               | AWS S3 / Azure Blob             |
| Cloud infrastructure       | AWS / Azure                     |
| UI/UX design               | Figma                           |
| Version control            | GitHub                          |
| Deployment                 | Docker and CI/CD                |

**8. Functional requirements**| ID    | Requirement                          | Priority |
| ----- | ------------------------------------ | -------- |
| FR-01 | User registration and authentication | High     |
| FR-02 | Master password protection           | High     |
| FR-03 | Biometric login                      | High     |
| FR-04 | Save and manage credentials          | High     |
| FR-05 | Save payment card records            | High     |
| FR-06 | Save identity documents              | High     |
| FR-07 | Save travel and movie tickets        | High     |
| FR-08 | Upload images and PDFs               | High     |
| FR-09 | Search and categorize records        | High     |
| FR-10 | Encrypted backup and restore         | High     |
| FR-11 | QR code and barcode scanning         | Medium   |
| FR-12 | Expiry date notifications            | Medium   |
| FR-13 | Secure password generator            | Medium   |
| FR-14 | Multiple device synchronization      | Medium   |
| FR-15 | Offline access                       | High     |
| FR-16 | Secure data export and deletion      | High     |
| FR-17 | OCR-based document scanning          | Medium   |
| FR-18 | Duplicate record detection           | Low      |

**9. Compliance and data privacy**Since Wallet handles highly sensitive information, the application must consider applicable security and regulatory requirements.

| Standard / Regulation | Purpose                                          |
| --------------------- | ------------------------------------------------ |
| OWASP MASVS           | Mobile application security                      |
| PCI DSS               | Payment card data protection, where applicable   |
| RBI guidelines        | Applicable payment and card storage restrictions |
| DPDP Act, India       | Personal data protection                         |
| GDPR                  | Where applicable to European users               |
| ISO 27001             | Information security management                  |
| UIDAI requirements    | Applicable Aadhaar data handling restrictions    |

**Important payment card restrictions:** Wallet should preferably store masked card numbers, cardholder names, expiry dates and authorized tokenized references. It should not store CVV, ATM PINs or payment OTPs. Full card number storage should not be enabled without assessing applicable regulations and compliance requirements.

**Project development roadmap**![image.png](https://media.xtiles.app/8e24008a3c60e798e7fba15811b28f73f6f95ee5063cd697fa7f9d23871f612fe5f273c6e0d70255908d1a4369f50e2c/image.png?downloadName=image.png)


**Minimum Viable Product (MVP)**0/12 completed**MVP development checklist**

- [ ] Secure registration and login
- [ ] Master password and biometric authentication
- [ ] Credential manager
- [ ] Payment card record manager
- [ ] Identity card manager
- [ ] Travel and entertainment ticket manager
- [ ] Secure document storage
- [ ] Client-side data encryption
- [ ] Offline access
- [ ] Search and categorization
- [ ] Encrypted backup and recovery
- [ ] Security testing and vulnerability assessment

**12. Project scope and future enhancements**The initial version should operate as a **secure digital storage wallet**, rather than a financial transaction application. Future versions could introduce authorized payment integrations, DigiLocker integration, family vaults, secure sharing, smart expiry reminders and automatic ticket imports.

The proposed technology stack, mobile-first approach, optional cloud synchronization and 16-week timeline are planning assumptions. They have not yet been validated against your budget, development team, platform requirements or regulatory obligations. An independent security audit should be completed before storing real user credentials or identity records.

**Project name:** Wallet

**Project category:** Cybersecurity / Personal Data Management

**Product tagline:** One Wallet. Everything Secure.

**Project Wallet can save and manage digital tickets and passes**, similar to Apple Wallet and Google Wallet, including tickets from different booking platforms.

| Method                 | Implementation                                          | Difficulty |
| ---------------------- | ------------------------------------------------------- | ---------- |
| Upload PDF             | Import downloaded tickets                               | Easy       |
| Upload image           | Save ticket screenshots                                 | Easy       |
| Share to Wallet        | Import directly from other apps using the OS share menu | Medium     |
| QR scanning            | Scan existing ticket QR codes                           | Medium     |
| OCR scanning           | Automatically extract ticket information                | Medium     |
| Email import           | Import booking confirmation attachments with permission | Advanced   |
| PKPASS import          | Read compatible Apple Wallet pass files                 | Advanced   |
| Direct API integration | Connect with authorized booking platforms               | Advanced   |

**Proposed ticket interface**![image.png](https://media.xtiles.app/09655f3dae246dcb5fa1e86e3d5d16da9cc234dc57cc1258bd177de7a1170c82eeba848bc431854ca6d8948155ff6aa9/image.png?downloadName=image.png)


**Ticket processing workflow**![image.png](https://media.xtiles.app/03c129571543431d921422bd97aa90f190c83c93f054765ab0afb1a40f9527ee457011b50379a5d259c06312c240f54b/image.png?downloadName=image.png)


**Additional smart features**- Upcoming journey reminders.
- Movie showtime notifications.
- Offline ticket access without internet.
- Automatic ticket categorization.
- Expired ticket archiving.
- Calendar integration.
- Multiple passenger ticket management.
- Search using PNR or booking ID.
- Encrypted ticket backup.
- Screen brightness adjustment for QR scanning.

**3. Ticket information to be stored**| Field             | Description                               |
| ----------------- | ----------------------------------------- |
| Ticket ID         | Internal unique identifier                |
| Ticket name       | Name or title of the ticket               |
| Category          | Flight, train, bus, movie, event or other |
| Booking reference | PNR or booking number                     |
| Issuer            | Ticket provider                           |
| Passenger name    | Ticket holder                             |
| Date and time     | Journey or event schedule                 |
| Location          | Venue, origin or destination              |
| Seat number       | Allocated seat                            |
| QR / Barcode      | Original ticket code, where available     |
| Attachment        | Original PDF or image                     |
| Expiry date       | Ticket validity, if available             |
| Status            | Upcoming, expired or archived             |
| Created date      | Date added to Wallet                      |

All sensitive ticket information and attachments will be encrypted. Extracted fields can be manually corrected by the user.

4. Recommended technical librariesAssuming we use Flutter for Android and iOS:

| Functionality      | Technology                                |
| ------------------ | ----------------------------------------- |
| PDF import         | file_picker                               |
| Image import       | image_picker                              |
| Share to Wallet    | Native share intent / iOS Share Extension |
| QR scanning        | mobile_scanner                            |
| OCR scanning       | Google ML Kit Text Recognition            |
| PDF viewer         | pdfrx                                     |
| Data encryption    | AES-256-GCM                               |
| Secure key storage | flutter_secure_storage                    |
| Local database     | SQLCipher                                 |

**5. Development checklist**0/11 completed**Ticket module – V1**

PDF ticket import

Image ticket import

Share to Wallet functionality

QR and barcode scanning

OCR text extraction

Manual ticket information editing

Ticket categorization

Encrypted ticket storage

Original ticket viewer

Offline ticket access

Ticket expiry and archiving

**. Out of scope for V1**| Feature                         | Status   |
| ------------------------------- | -------- |
| Direct booking platform APIs    | Excluded |
| Automatic email ticket imports  | Excluded |
| Ticket purchasing               | Excluded |
| Ticket cancellation             | Excluded |
| Apple Wallet integration        | Excluded |
| Google Wallet integration       | Excluded |
| Live PNR tracking               | Excluded |
| Dynamic QR code synchronization | Excluded |

#### **7. Estimated development effort**

| Module                   | Estimated duration |
| ------------------------ | ------------------ |
| PDF and image import     | 2–3 days           |
| Share to Wallet          | 3–4 days           |
| QR scanning              | 2–3 days           |
| OCR implementation       | 3–5 days           |
| Ticket UI and management | 3–4 days           |
| Encryption and storage   | 3–4 days           |
| Testing and validation   | 3–5 days           |
| Total                    | 19–28 working days |

This estimate assumes one experienced developer and an existing Wallet application foundation. Library compatibility and platform-specific restrictions still need validation.

**Final scope:** Wallet V1 will function as a secure digital ticket storage and management application without dependency on third-party booking APIs. Static tickets can be stored and displayed offline, but tickets requiring live or rotating QR codes may still require the original issuer's application.

Yes. **React Native for mobile and WinUI 3 for Windows desktop** is a suitable technology combination for Project Wallet.Since Wallet handles highly sensitive information, native platform capabilities are particularly useful for authentication, encryption, secure key storage and operating system integration.


**. Technology architecture**


![download.svg](https://media.xtiles.app/bd01feff2aba2274cb7d6a95b9a3deaa28e4eff2a562c809e16b80d7adae34323b57fb981f1f5d9f71a9d872fcdcdf33/download.svg?downloadName=download.svg)


#### **. Application development stack**

[React Logo Icon Transparent Png - Stickpng React Logo Svg,Logo Icon Png - free transparent png images - pngaaa.com](https://images.openai.com/static-rsc-4/3KqGPLZNGvuWVkYQay_Fp1rye67g8SdjStuB2MT2iERReiulfrJpxHiItoxOJxsq-c7eUR6xEs-kC4LDmM1kSj_8UAmECE-WuSGWZ32MRAbMaOf-GUAK_T9qRjaVhS5UuJrBlK6ruB7lcYn4dt7vCV2XjwNLW_sv7Rm7HgeydUg?purpose=inline)

**Mobile application**

Android & iOS

- React Native
- TypeScript
- React Navigation
- Zustand
- Native modules
- SQLite

[WinUI 3 - Windows apps | Microsoft Learn](https://images.openai.com/static-rsc-4/PAYF1W5e_uYQ2jGHN9407iXexsks19MKHhgBsANZqoA1MMjiVO1kfcCkMnIY4nzpWxxdX4EFH9AlX4QGtRtPDsJtCGrBwLOKtpgF36LYeadLKnWzCvf1GIJOmQBba6fmOXYsXNWHDSHNPxV0o2q0uKHvrrHRmNoLLfoPRUCUEX8?purpose=inline)

**Desktop application**

Windows 10 & 11

- WinUI 3
- C# / .NET
- XAML
- Windows App SDK
- MVVM Toolkit
- SQLite

#### **3. Shared backend**

You do not need separate backend applications for mobile and desktop.

I recommend **Supabase** as the initial backend, particularly for reducing development time and infrastructure complexity.

| Component              | Technology               |
| ---------------------- | ------------------------ |
| Authentication         | Supabase Auth            |
| Database               | PostgreSQL               |
| File storage           | Supabase Storage         |
| Synchronization        | Supabase Realtime / REST |
| Access control         | Row Level Security       |
| Server-side operations | Edge Functions           |
| Local storage          | Encrypted SQLite         |
| API communication      | HTTPS                    |

Supabase should receive only encrypted sensitive records and attachments. Supabase authentication and database access policies alone are not sufficient to secure a password wallet.

#### **4. Cross-platform functionality**

| Feature                   | React Native          | WinUI 3                 |
| ------------------------- | --------------------- | ----------------------- |
| Credential manager        |                       |                         |
| Payment card records      |                       |                         |
| Identity documents        |                       |                         |
| Ticket management         |                       |                         |
| PDF import                |                       |                         |
| Image import              |                       |                         |
| Share to Wallet           |                       | OS integration required |
| QR scanning               | Camera                | Webcam / Image          |
| OCR scanning              | ML Kit / Native OCR   | Windows OCR             |
| Biometric authentication  | Fingerprint / Face ID | Windows Hello           |
| Offline access            |                       |                         |
| Encrypted synchronization |                       |                         |
| Drag and drop             | Limited               |                         |
| Automatic vault locking   |                       |                         |

#### **5. Security implementation**

This is the most important part of developing Wallet using two different frameworks.

| Security layer      | Mobile                          | Desktop                                               |
| ------------------- | ------------------------------- | ----------------------------------------------------- |
| Encryption          | Native cryptographic library    | .NET AesGcm                                           |
| Key derivation      | Argon2id                        | Argon2id                                              |
| Secure key storage  | Android Keystore / iOS Keychain | Windows DPAPI / TPM-backed protection where supported |
| Biometrics          | Native biometric APIs           | Windows Hello                                         |
| Database encryption | SQLCipher                       | SQLCipher                                             |
| Network security    | HTTPS / TLS                     | HTTPS / TLS                                           |
| Cloud encryption    | Client-side                     | Client-side                                           |
| Session security    | Automatic lock                  | Automatic lock                                        |

#### **Cross-platform encryption compatibility**

Both applications must follow the same encryption specification, including:

- Encryption algorithm: AES-256-GCM.
- Key derivation: Argon2id.
- Identical key derivation parameters.
- Unique nonce for every encryption under the same key.
- Consistent authentication tag format.
- Consistent binary encoding and serialization.
- Versioned encrypted record format.
- Secure vault key recovery mechanism.

This ensures that a credential encrypted on your mobile device can be decrypted securely on your Windows desktop after authorized vault unlocking.

Never store master passwords or unencrypted vault keys in the cloud.

#### **6. Recommended project structure**

Project-Wallet/

The shared directory contains common specifications, data schemas and test vectors rather than assuming TypeScript and C# can directly share application code.


```markdown
Project-Wallet/

│

├── apps/

│ ├── mobile/

│ │ ├── android/

│ │ ├── ios/

│ │ └── src/

│ │ ├── components/

│ │ ├── screens/

│ │ ├── features/

│ │ ├── security/

│ │ ├── database/

│ │ └── services/

│ │

│ └── desktop/

│ ├── Wallet.sln

│ ├── Wallet.App/

│ ├── Wallet.Core/

│ ├── Wallet.Security/

│ ├── Wallet.Data/

│ └── Wallet.Tests/

│

├── backend/

│ ├── supabase/

│ ├── migrations/

│ ├── functions/

│ └── policies/

│

├── shared/

│ ├── schemas/

│ ├── api-contracts/

│ ├── encryption-spec/

│ └── crypto-test-vectors/

│

├── docs/

│ ├── architecture/

│ ├── security/

│ └── requirements/

│

└── README.md
```

#### **7. Development phases**

#### **01**

**Phase 1 — Core Architecture**

Monorepo, React Native, WinUI 3, database schema and threat modelling.

#### **02**

**Phase 2 — Security & Encryption Engine**

Master password, key management, biometrics, encrypted database and cross-platform encryption testing.

#### **03**

**Phase 3 — Core Wallet Modules**

Credentials, payment card records, identity cards and secure documents.

#### **04**

**Phase 4 — Ticket Management**

PDF import, image import, share-to-Wallet, QR scanning and OCR.

#### **05**

**Phase 5 — Cross-Platform Synchronization**

Supabase integration, encrypted synchronization, device management and recovery.

#### **06**

**Phase 6 — Security Audit & Deployment**

Vulnerability testing, performance optimization, packaging and production release.

#### **8. Development considerations**

React Native and WinUI 3 are independent frameworks, so you will maintain two separate frontend codebases. However, you can share the backend, data models, security specifications and design system.

Your Windows development environment can support both Android and WinUI 3 development. For native iOS builds and testing, you will eventually need access to macOS and Xcode.

I recommend a **local-first architecture**, with cloud synchronization introduced only after the encryption engine is thoroughly tested. Supabase is a proposed choice, not a mandatory dependency. The specific library compatibility and security implementation still need validation.

#### **Final technology selection**

| Layer          | Selected technology                     |
| -------------- | --------------------------------------- |
| Project        | Wallet                                  |
| Mobile         | React Native + TypeScript               |
| Desktop        | WinUI 3 + C# + .NET                     |
| Backend        | Supabase                                |
| Database       | PostgreSQL                              |
| Local database | SQLite + SQLCipher                      |
| Encryption     | AES-256-GCM + Argon2id                  |
| Architecture   | Local-first + Zero-knowledge cloud sync |
| Repository     | GitHub monorepo                         |
| Design         | Figma                                   |

This combination gives Wallet a native Windows experience, cross-platform mobile support and a unified secure data ecosystem.

**Yes, React Native + WinUI 3 + Supabase can be a secure architecture for Project Wallet.** However, choosing secure technologies does not automatically make the application secure.

Since Wallet will store passwords, identity documents and payment card records, I would approach its development as a **security-first application**, similar to a password manager such as Bitwarden or 1Password.

1. Technology security assessment| Technology   | Assessment  | Consideration                                     |
| ------------ | ----------- | ------------------------------------------------- |
| React Native | Suitable    | Use native security APIs for sensitive operations |
| WinUI 3      | Suitable    | Supports Windows security infrastructure          |
| C# / .NET    | Suitable    | Built-in cryptographic APIs                       |
| Supabase     | Conditional | Must store client-side encrypted sensitive data   |
| PostgreSQL   | Suitable    | Requires strict access control                    |
| SQLCipher    | Suitable    | Requires secure database key management           |
| AES-256-GCM  | Strong      | Requires correct implementation and unique nonces |
| Argon2id     | Strong      | Requires appropriate key derivation parameters    |

I would retain your proposed mobile and desktop frameworks.

2. Recommended security architectureThe most important architectural decision is **zero-knowledge encryption** for cloud synchronization.

The server never receives the plaintext vault contents or unencrypted vault key.

Even if an attacker compromises your cloud database, they should only obtain encrypted records. However, weak master passwords, compromised devices and implementation vulnerabilities can still expose information.

3. What should Wallet store?| Data                               | Storage policy                                |
| ---------------------------------- | --------------------------------------------- |
| Website usernames                  | Encrypted                                     |
| Website passwords                  | Encrypted                                     |
| Recovery codes                     | Encrypted                                     |
| Personal notes                     | Encrypted                                     |
| Credit/debit card last four digits | Encrypted                                     |
| Full card number                   | Exclude from V1                               |
| Card expiry date                   | Encrypted                                     |
| CVV / CVC                          | Do not store                                  |
| ATM PIN                            | Do not store                                  |
| UPI PIN                            | Do not store                                  |
| Payment OTP                        | Do not store                                  |
| Aadhaar / PAN                      | Encrypted, subject to applicable requirements |
| Passport                           | Encrypted                                     |
| Travel tickets                     | Encrypted                                     |
| Movie tickets                      | Encrypted                                     |
| QR codes                           | Encrypted                                     |
| PDF documents                      | Encrypted                                     |

4. Major security risks| Risk                        | Prevention                                                  |
| --------------------------- | ----------------------------------------------------------- |
| Database breach             | Client-side encryption                                      |
| Stolen mobile or laptop     | Biometrics, vault locking and secure key storage            |
| Master password brute force | Argon2id and strong password requirements                   |
| API attacks                 | Authentication, RLS and rate limiting                       |
| Cross-user data access      | Strict authorization policies                               |
| Malicious dependencies      | Dependency auditing and version pinning                     |
| Memory extraction           | Minimize plaintext lifetime and use native security modules |
| Clipboard theft             | Timed clipboard clearing where supported                    |
| Screenshot leakage          | Platform-supported screen capture protection                |
| Malicious PDF imports       | Sandboxed rendering and file validation                     |
| OCR data leakage            | On-device OCR                                               |
| Temporary file leakage      | Encrypted storage and controlled temporary file handling    |
| Data loss                   | Encrypted backup and recovery mechanism                     |

5. React Native security considerationsReact Native is suitable for the interface and application logic. However, I would avoid keeping sensitive information in the JavaScript layer longer than necessary.

- Never store passwords in AsyncStorage.
- Never persist decrypted credentials in Zustand or Redux.
- Never include decrypted information in console logs or crash reports.
- Use audited native cryptographic libraries.
- Use Android Keystore and iOS Keychain for key protection.
- Perform QR scanning and OCR locally.
- Automatically lock the vault when the application enters the background, according to the user's security settings.

8. Security standards to follow| Standard                     | Purpose                                       |
| ---------------------------- | --------------------------------------------- |
| OWASP MASVS                  | Mobile application security                   |
| OWASP ASVS                   | Backend and API security                      |
| OWASP MASTG                  | Mobile security testing                       |
| NIST Cybersecurity Framework | Overall cybersecurity practices               |
| PCI DSS                      | Applicable payment card security requirements |

7. Security-first development strategyI would change the development order slightly. Build the security foundation before building the actual Wallet features.

**01**

Identify attack surfaces, trust boundaries and security requirements.**Phase 1 — Threat Modelling**

**02**

Encryption, key derivation, vault key management and cross-platform compatibility.**Phase 2 — Cryptographic Engine**

**03**

Encrypted database, authentication, biometrics and session protection.**Phase 3 — Local Secure Vault**

**04**

Credentials, identity cards, payment records, tickets and documents.**Phase 4 — Wallet Features**

**05**

Zero-knowledge synchronization, device authorization and encrypted recovery.**Phase 5 — Secure Cloud Sync**

**06**

Penetration testing, dependency auditing and independent security review.**Phase 6 — Security Validation**

9. My recommendation for Wallet| Architecture decision              | Recommendation                     |
| ---------------------------------- | ---------------------------------- |
| Mobile                             | React Native                       |
| Desktop                            | WinUI 3                            |
| Architecture                       | Local-first                        |
| Cloud                              | Supabase, optional synchronization |
| Encryption                         | End-to-end encryption              |
| Cloud trust model                  | Zero-knowledge                     |
| OCR processing                     | On-device                          |
| AI processing of sensitive records | Disabled                           |
| Advertisements and tracking SDKs   | Avoid                              |
| Custom cryptographic algorithms    | Avoid                              |
| Independent security audit         | Required before production         |

**The technology stack is suitable. The actual application cannot be considered secure until its implementation has been tested and audited.**

During development, use fictional passwords, sample identity documents and dummy payment cards rather than real sensitive information.

I would make the next development deliverable a formal **Wallet Security Architecture Specification**, defining how every password, document, encryption key and ticket is protected throughout its lifecycle.

6. WinUI 3 security considerationsWinUI 3 provides access to native Windows security mechanisms.

| Component          | Implementation                        |
| ------------------ | ------------------------------------- |
| Encryption         | .NET AesGcm                           |
| Key protection     | Windows DPAPI / TPM-backed protection |
| Authentication     | Windows Hello                         |
| Database           | SQLCipher                             |
| Architecture       | MVVM                                  |
| Distribution       | Digitally signed MSIX package         |
| Session management | Automatic vault locking               |
| File protection    | Encrypted attachments                 |

Neither Windows Hello nor biometric authentication should be treated as a replacement for proper cryptographic key management.

