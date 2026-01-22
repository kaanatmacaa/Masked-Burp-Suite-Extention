# Burp Suite Masked View Extension

A lightweight Burp Suite extension that allows you to safely view HTTP traffic by masking passwords, tokens, and other sensitive secrets in a dedicated Proxy tab, without modifying the actual traffic.

This extension is designed for demos, screen sharing, screenshots, and reporting, where exposing credentials would be risky.

---

## Features

- Masks sensitive values such as passwords, tokens, and secrets
- Adds a dedicated **Masked** tab under Burp Proxy
- View-only masking (does not alter requests or responses)
- Configurable list of keys to redact
- Live preview for testing masking rules
- Safe to use during active testing

---

## How It Works

- The extension creates a **Masked** tab inside Burp Proxy.
- Users define keys to redact (e.g. `password`, `token`, `Authorization`).
- When traffic is viewed in the **Masked** tab, matching values are replaced with a mask string.
- The original HTTP traffic remains unchanged and is sent to the server as-is.

This ensures sensitive data is never exposed visually, while maintaining full testing integrity.

---

## Screenshots

### Masked Tab – Configuration & Preview
<img width="1458" height="838" alt="resim" src="https://github.com/user-attachments/assets/9c0f01b8-766c-4b45-acd1-b0dfe6afad66" />

### Proxy Traffic – Original View
<img width="1240" height="726" alt="resim" src="https://github.com/user-attachments/assets/d95a8143-0ad0-4364-8a6e-6b13ad295ff6" />

### Proxy Traffic – Masked View
<img width="1240" height="746" alt="resim" src="https://github.com/user-attachments/assets/6ff0a5e7-60c7-493e-9d09-708f15f5f061" />
*The HTTP traffic sent to the target application is not modified.*


---

## Installation

1. Clone or download this repository
2. Open Burp Suite
3. Navigate to **Extensions → Installed → Add**
4. Load the .py file
5. Go to **Proxy → Masked** tab

---

## Use Cases

- Live penetration testing demonstrations
- Security trainings and workshops
- Recording or streaming Burp sessions
- Screenshots for reports and documentation
- Preventing accidental credential disclosure

---

## Compatibility

- Burp Suite Community Edition
- Burp Suite Professional
- Tested with recent Burp versions

---

## Contributing

Contributions, ideas, and pull requests are welcome.

---

## License

GPL-3.0 License
