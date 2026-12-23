# 🕵️ OSINT SpySchools

<p align="center">
  <img src="https://img.shields.io/badge/version-v2.0%202026-brightgreen?style=for-the-badge" />
  <img src="https://img.shields.io/badge/shell-bash-blue?style=for-the-badge&logo=gnu-bash" />
  <img src="https://img.shields.io/badge/license-MIT-orange?style=for-the-badge" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey?style=for-the-badge" />
</p>

<p align="center">
  Toolkit OSINT berbasis terminal untuk investigasi domain, IP, HTTP, dan metadata file — open source, ringan, dan siap pakai.
</p>

---

## 🔍 Tentang

**OSINT SpySchools** adalah toolkit open-source berbasis Bash untuk aktivitas intelijen sumber terbuka (OSINT). Dirancang untuk analis keamanan, peneliti, dan siapa saja yang ingin menggali informasi publik secara cepat dan efisien dari terminal.

---

## 🛠️ Tools yang Digunakan

| Kategori | Tools |
|---|---|
| 🌐 Domain & IP | WHOIS / RDAP |
| 🔎 DNS | Dig, nslookup |
| 📜 Sertifikat | crt.sh |
| 📸 Arsip Web | Wayback Machine |
| 🔒 Keamanan HTTP | Header HTTP |
| 🛡️ Enkripsi | Info TLS/SSL |
| 📷 Media | Analisis Foto |
| 📁 Metadata | Metadata File (EXIF, dll.) |

---

## ⚙️ Instalasi

```bash
$ git clone https://github.com/spyschools/osint-spyschools.git
$ cd osint-spyschools
$ chmod +x *
```

---

## 🚀 Penggunaan

### Mode Langsung (CLI)

```bash
# Analisis domain
$ ./osint_toolkit.sh domain example.com

# Analisis IP
$ ./osint_toolkit.sh ip 1.1.1.1

# Analisis header HTTP
$ ./osint_toolkit.sh http https://example.com

# Analisis metadata file / foto
$ ./osint_toolkit.sh file ./foto.jpg
```

### 🖥️ Mode Interaktif (Menu)

Jalankan tanpa argumen untuk masuk ke mode menu interaktif:

```bash
$ ./osint_toolkit.sh
```

## 📄 Output Laporan

Gunakan opsi `--md` di depan perintah untuk menghasilkan laporan Markdown:

```bash
$ ./osint_toolkit.sh --md domain example.com
```

> 📁 Hasil tersimpan otomatis ke file dengan timestamp, misalnya:
> `osint_report_20260101_090000.md`

---

## 📂 Struktur Proyek

```
osint-spyschools/
├── osint_toolkit.sh        # Toolkit versi utama
├── LICENSE.txt
├── README.md
└── reports/                # Folder output laporan (auto-generated)
```

---

## ⚠️ Disclaimer

> Tools ini dibuat **hanya untuk tujuan edukasi dan penelitian keamanan yang sah**.
> Penggunaan terhadap target tanpa izin adalah **ilegal dan tidak etis**.
> Pengguna sepenuhnya bertanggung jawab atas penggunaan toolkit ini.

---

## 👤 Author

**Fariz / Spy Schools**
- GitHub: [@spyschools](https://github.com/spyschools)

---

<p align="center">
  Made with ❤️ for the OSINT community
</p>
