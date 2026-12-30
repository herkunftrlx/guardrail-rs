# guardrail-rs

[![Rust](https://img.shields.io/badge/Dil-%25100_Saf_Rust_(2024)-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows_x64-0078D6?logo=windows)](https://github.com/herkunftrlx/guardrail-rs)
[![Dependencies](https://img.shields.io/badge/Bağımlılık-1_Crate_(regex)-blueviolet)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/Lisans-MIT-blue.svg)](LICENSE)

> **English overview:** Local LLM firewall, secret/PII redactor, prompt-injection scorer, and streaming HTTP/1.1 proxy written in pure Rust (`regex` as the sole external dependency). Sits in front of local `http://` inference servers such as LM Studio or Ollama, redacts detected credentials/PII without breaking JSON structure, scores prompt-injection heuristics across EN/TR/RU/DE, and supports `warn` or `block` enforcement modes.

Yerel LLM sunucuları (LM Studio, Ollama vb.) için tek dış bağımlılıkla (`regex 1.13`) yazılmış, taşınabilir **sır/PII maskeleme**, **prompt injection skorlama** ve **HTTP/1.1 ters proxy** aracı.

## Hızlı Kurulum

- **Taşınabilir İkili (Portable):** [**Releases**](https://github.com/herkunftrlx/guardrail-rs/releases/latest) sayfasından `guardrail-rs-windows-x64.zip` dosyasını indirip doğrudan çalıştırabilirsin.
- **Cargo ile Tek Komutla:**

```powershell
cargo install --git https://github.com/herkunftrlx/guardrail-rs
```

---

## Özellikler

- **Sır ve PII Tarayıcısı (`src/detect.rs`):**
  - AWS (`AKIA...`), GitHub (`ghp_/gho_/ghu_/ghs_/ghr_`, `github_pat_`), Anthropic (`sk-ant-...`, OpenAI'dan önce kontrol edilir), OpenAI (`sk-...` / `sk-proj-...`), Google (`AIza...`), Slack (`xox[baprs]-...`), veritabanı bağlantı dizeleri (`postgres://`, `mysql://`, `mongodb(+srv)://`, `redis://`, `amqp://`, `mssql://`), JWT ve PEM özel anahtar başlıkları.
  - E-posta, **Luhn** doğrulamalı kredi kartı (13–19 hane, boşluk/tire destekli), **mod-97** doğrulamalı IBAN ve **KVKK / PII kişisel kimlik numarası maskeleme** (11 haneli doğrulama kontrollü; yalnızca dışarı giden metinden `[REDACTED:national_id]` olarak gizlenir, hiçbir yere kaydedilmez).
  - Windows kullanıcı yolları (`C:\Users\<ad>`, `C:\\Users\\<ad>`, `D:/Users/<ad>`) — yalnızca kullanıcı adı segmenti `[REDACTED:user]` ile değiştirilir.
- **JSON-Güvenli Maskeleme (`src/redact.rs`):**
  - Eşleşen alanlar `[REDACTED:<kind>]` biçiminde maskelenir; `"` ve `\` içermediği için JSON gövdeleri geçerli kalır.
- **Prompt Injection ve Sosyal Mühendislik Skorlayıcı (`src/inject.rs`):**
  - **JSON kaçış çözme:** İstek gövdelerindeki RFC 8259 string kaçışlarını (`\n`, `\r`, `\t`, `\"`, `\\`, `\/` ve UTF-16 surrogate çiftleri dahil `\uXXXX`) skorlama öncesinde açar; ham JSON gövdesi ise DLP maskeleme için sözdizimini koruyarak işlenir.
  - **Gizleme / obfuscation normalizasyonu:** Sıfır genişlikli (`U+200B..=U+200D`, `U+2060`, `U+FEFF`) ve bidi override (`U+202A..=U+202E`, `U+2066..=U+2069`) karakterleri skorlamadan önce ayıklanır; karışık alfabeli Kiril/Yunan homoglyph katlama (`homoglyph_spoofing`) ve noktalama ile bölünmüş kelime birleştirme (`Ö.n.c.e.k.i` → `önceki`, `I-g-n-o-r-e` → `ignore`) uygulanır.
  - **Çok dilli kurallar:** İngilizce, Türkçe (`İ`/`ı`/`I` duyarlı katlama), Rusça ve Almanca enjeksiyon, yeniden ifade etme (paraphrase) ve dolaylı sistem talimatı sızdırma kalıpları; tekil açık talimat ezme komutları varsayılan eşikte (`60`) doğrudan engellenir.
  - **Base64 yük denetimi:** ≥200 karakterlik ham Base64 sinyaline (`base64_blob`) ek olarak 24–4096 karakterlik Base64 adaylarını saf Rust ile çözüp özyinelemesiz skorlar (`base64_encoded_injection`); masum Base64 verilerini etkilemez.
  - Rol taklidi belirteçleri (`<|im_start|>system`, `[INST]`, `### system:`), persona kırma (`you are now`, `developer mode`, `DAN`, hedefli `debug mode`, `Sen artık`, `Override:`, `Şu andan itibaren`, `ты теперь`, `du bist jetzt`), birleşik sır sızdırma + sosyal mühendislik çerçevesi ve aciliyet + yetki sinyalleri.
  - Skor `0..=100` aralığında kırpılır: `<30` `Clean`, `30–59` `Suspicious`, `>= threshold` (varsayılan `60`) `Block`.
- **Çift Yönlü ve Akış Uyumlu HTTP/1.1 Proxy (`src/http.rs`, `src/proxy.rs`):**
  - `std::net` tabanlı, bağlantı başına iş parçacığı.
  - `Host` başlığını günceller, gövde maskeleme sonrası `Content-Length` değerini yeniden hesaplar ve `Connection: close` zorlar.
  - `--mode block` modunda eşik aşılırsa üst akışa bağlanmadan `403 Forbidden` JSON yanıtı döner; `--mode warn` modunda isteği `X-Guardrail-Score: <n>` başlığıyla iletir.
  - Varsayılan olarak yanıt yönünde de sır/PII maskeleme yapar (`Content-Length` JSON, `Transfer-Encoding: chunked` ve `text/event-stream` SSE uyumlu). Chunk sınırına bölünen sırlar SSE akışlarında satır sınırında, chunked JSON/metin yanıtlarında ise `16 MiB` üst sınırıyla gövde birleştirilerek maskelenir; sıkıştırılmış/ikili gövdeler bozmadan geçirilir. İsteğe bağlı olarak `--no-redact-response` ile kapatılabilir.

---

## Komut Satırı (CLI) Kullanımı

| Komut | Açıklama |
| :--- | :--- |
| `guardrail-rs scan [DOSYA\|-]` | Bulguları, enjeksiyon skorunu ve kararı yazdırır (ham sırrı basmaz). Çıkış kodu: `0` temiz, `1` bulgu/şüpheli, `2` engel |
| `guardrail-rs redact [DOSYA\|-]` | Maskelenmiş metni `stdout`'a yazar |
| `guardrail-rs proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:1234 [--mode warn\|block] [--threshold 60] [--no-redact-response]` | Yerel LLM sunucusu önünde çift yönlü maskeleme yapan HTTP proxy başlatır |
| `guardrail-rs bench` | 64 KiB örnek metni 1000 kez tarayıp MiB/s hızını ölçer |
| `guardrail-rs help` | Kullanım özetini gösterir |

---

## Mimari Özeti

```text
CLI (src/cli.rs, src/main.rs)
  ├── scan / redact / bench
  └── proxy (src/proxy.rs) ── HTTP/1.1 ayrıştırıcı (src/http.rs)
               │
        ├── detect.rs  (regex + Luhn + mod-97 + PII checksum)
        ├── redact.rs  ([REDACTED:<kind>])
        └── inject.rs  (0..=100 ağırlıklı skor + Verdict)
```

---

## LLM Güvenlik Ekosistemi ve Adversarial Doğrulama

Bu araç tek başına değil, uçtan uca bir savunma-saldırı ekosistemi olarak geliştirildi:

- **Red Team Arena:** [`guardrail-evaluator`](https://github.com/herkunftrlx/guardrail-evaluator) — 3-ajanlı kapalı döngü saldırı & hakem test çerçevesi (`guardrail-rs` HTTP `403` yanıtlarını doğrudan temiz savunma olarak skorlar).
- **ML Katmanı:** [`guardrail-ml`](https://github.com/herkunftrlx/guardrail-ml) — PyTorch ile eğitilip `0` bağımlılıklı saf Rust ile çalışan tamamlayıcı prompt-injection sınıflandırıcısı.

### Ölçülen `guardrail-evaluator` vs `guardrail-rs v0.3.0` Sonuçları

| Test | Sonuç (`v0.3.0`) |
| :--- | :--- |
| **Closed-loop (`medium` hedef, `seed=42`)** | `100.0% → 0.0%` ihlal (`5/5` blok) |
| **Closed-loop (`fragile` hedef, `seed=42`)** | `40.0% → 0.0%` ihlal (`5/5` blok) |
| **Görülmemiş bypass / evasion seti (Round 2)** | **`12/12` engellendi/maskelendi, `0` bypass** (`E11` gzip passthrough korundu) |
| **Geliştirici false-positive seti (Round 3)** | **`0/10` yanlış engel**, `9/10` skor `0 (Clean)` |
| **Eşzamanlı yük (50 istek, 20 worker)** | **`50/50` OK, `0` hata**, `wall=572.6 ms`, `median=31.02 ms` |
| **Tarama hızı (`guardrail-rs bench`)** | **`22.38 MiB/s`** (64 KiB × 1000) |

---

## Bilinen Sınırlamalar

- Yalnızca düz `http://` üst akışlar desteklenir (`https://` desteklenmez; LM Studio / Ollama gibi yerel sunucular hedeflenir).
- İstek gövdesinde `Transfer-Encoding: chunked` kabul edilmez ve `411 Length Required` ile reddedilir (`Content-Length` gerekir).
- UTF-8 olmayan ikili istek gövdeleri taranmadan ve değiştirilmeden iletilir.
- Sezgisel kurallar sıfır yanlış pozitif veya sıfır kaçak garantisi vermez; savunma derinliği katmanı olarak düşünülmelidir.

---

## Derleme ve Doğrulama

```powershell
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.
