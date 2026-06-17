# Time-Based Blind SQLi — PCAPNG Reconstructor

Tool untuk mendeteksi dan me-reconstruct data dari **time-based blind SQL injection** yang terekam dalam file PCAPNG. Dirancang khusus untuk CTF kategori Network Forensics.

## Cara Kerja

Berbeda dengan boolean-based (yang membedakan TRUE/FALSE dari response size), time-based blind SQLi menggunakan **delay response** sebagai indikator:
- **Response lambat (delayed)** → kondisi TRUE, fungsi SLEEP terpicu
- **Response cepat** → kondisi FALSE, tidak ada delay

Tool ini otomatis:
1. Menghitung response time setiap request (delta timestamp request → response)
2. Mendeteksi pola bimodal (2 cluster: fast vs slow)
3. Mengklasifikasi TRUE/FALSE berdasarkan threshold delay

## Fitur

- **Auto-detect HTTP port** — scanning frekuensi `tcp.dstport` (support port 1–65535)
- **Timing extraction** — otomatis hitung response time dari timestamp frame
- **3 teknik time-based SQLi yang di-support:**
  - `IF(substr(col,pos,1)='c', SLEEP(N), 0)` — char comparison + sleep
  - `IF(unicode(substr(col,pos,1))>=N, SLEEP(M), 0)` — binary search + sleep
  - `IF(length(col)=N, SLEEP(M), 0)` — length enumeration + sleep
- **Delay functions terdeteksi:**
  - MySQL: `SLEEP()`, `BENCHMARK()`
  - PostgreSQL: `pg_sleep()`
  - MSSQL: `WAITFOR DELAY`
  - SQLite: `RANDOMBLOB()`
  - Oracle: `dbms_pipe.receive_message()`
- **Gap-based delay classification** — otomatis split fast/slow responses
- **Interactive parameter export** — pilih parameter & filter (TRUE/FALSE/both), export ke JSON
- **Flag auto-detection** — scan hasil reconstruct + raw strings di pcap

## Prasyarat

- **Python 3.8+**
- **tshark** (bagian dari Wireshark)
- **strings** (bagian dari binutils)

### Install Dependencies (Kali Linux / Debian)

```bash
sudo apt install tshark binutils python3
```

## Cara Pakai

### Basic Usage

```bash
python3 sqli_detector.py <file.pcapng>
```

### Interactive Mode

```bash
python3 sqli_detector.py
# Akan muncul prompt: Path to PCAPNG:
```

### Contoh Output

```
╔══════════════════════════════════════════════════════════════╗
║     Time-Based Blind SQLi — PCAPNG Reconstructor             ║
║     Extract data by response delay from capture files       ║
╚══════════════════════════════════════════════════════════════╝

[*] Scanning for HTTP port... 5000
[*] Extracting HTTP traffic with timing (bulk)... 1200 requests
[*] Scanning for time-based blind SQLi...

═══════════════════════════════════════════════════════════════
  TIME-BASED BLIND SQLi DETECTED
═══════════════════════════════════════════════════════════════

  Target  : 127.0.0.1:5000/api/search
  Payloads: 1200 blind requests

  ┌─ Timing Analysis ──────────────────────────────────┐
    Response time distribution:
      Min    : 0.002s
      Max    : 5.003s
      Median : 2.501s

    Classification method: gap-based clustering
    Threshold: 2.5s

    FAST  (FALSE) : avg 0.015s (max 0.052s)
    SLOW  (TRUE)  : avg 5.001s (min 4.998s)

    TRUE  (delayed) : 300 (condition matched → SLEEP)
    FALSE (fast)    : 900 (no delay)
  └───────────────────────────────────────────────────────┘

  ┌─ Data Extraction ───────────────────────────────────┐
    ┌─ password@users [table] (char_compare)
    │  WHERE: username='admin'
    │  [row 0] 300/1200 TRUE | chars: 1:'S' 2:'3' 3:'c' ...
    ├─ Reconstructed ────────────────────────────────────
    │  [row 0] → "S3cr3t_P4ssw0rd"  🚩 FLAG!
    └───────────────────────────────────────────────────────
  └───────────────────────────────────────────────────────┘
```

### Parameter Export

Setelah scan selesai, muncul menu interaktif:

```
[Parameter Export]
  Select parameter to export:
    [1] password@users (offset 0)  (char_compare)
    [2] api_key@admins (offset 0)  (binary_search)
    [0] Skip (no export)

  [?] Pick number [0-2]: 1
  [?] Filter: [1] TRUE  [2] FALSE  [3] Both → 1

  [✓] Exported 300 requests → challenge_export_password_offset0.json
```

### Format JSON Export

```json
{
  "target": "127.0.0.1:5000/api/search",
  "parameter": "password@users (offset 0)",
  "filter": "true",
  "total": 300,
  "parameters": [
    {
      "frame": "142",
      "method": "GET",
      "uri": "/api/search?q=' OR IF(substr(password,1,1)='S',SLEEP(5),0) -- ",
      "response_status": "200",
      "response_size": 18,
      "response_time": 5.003,
      "result": "true"
    }
  ]
}
```

## SQLi Patterns yang Di-support

| Teknik | Payload Pattern | Delay Function |
|--------|----------------|----------------|
| Char Compare | `IF(substr(col,pos,1)='c', SLEEP(N), 0)` | MySQL SLEEP |
| Binary Search | `IF(unicode(substr(col,pos,1))>=N, SLEEP(M), 0)` | MySQL SLEEP |
| Length Enum | `IF(length(col)=N, SLEEP(M), 0)` | MySQL SLEEP |
| Generic | `AND SLEEP(N)` / `pg_sleep(N)` / `WAITFOR DELAY` | Multi-DB |

## Perbedaan dengan Boolean-Based Version

| Aspek | Boolean-Based | Time-Based |
|-------|--------------|------------|
| Indikator TRUE | Response size berbeda | Response delay (lambat) |
| Indikator FALSE | Response size umum | Response cepat |
| Payload | `substr()='c' --` | `IF(substr()='c', SLEEP(N), 0)` |
| Klasifikasi | JSON parsing / frequency | Gap-based timing clustering |
| Output JSON | `response_size` | `response_time` |

## Catatan

- Tool ini **hanya** untuk time-based blind SQLi (bukan boolean, union, stacked)
- Delay classification otomatis via gap-based clustering atau statistical median split
- Response time dihitung dari delta timestamp frame request → response
- Support nested subquery dan table alias

## Lisensi

MIT
