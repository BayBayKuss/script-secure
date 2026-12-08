# VulnScan: Yerel LLM + RAG ile Backend Güvenlik Açığı Tarayıcı

## Grup ve teslim bilgileri

- Ders: Script Language
- Uygulama dili: Python (tarayıcı hedef kod dilleri: Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go ve Ruby)
- Grup numarası: **[GRUP NUMARASINI EKLEYİN]**
- Grup üyeleri: **[ÜYELERİN AD SOYADLARINI EKLEYİN]**
- Proje lisansı: MIT — ayrıntılar için [`LICENSE`](LICENSE)
- Ubuntu/WSL kurulum ve RAG çalıştırma rehberi: [`HOW_TO_RAG_UBUNTU_WSL.md`](HOW_TO_RAG_UBUNTU_WSL.md)
- RAG kalite/hız ölçüm ve iyileştirme kaydı: [`RAG_IMPROVEMENT_REPORT.md`](RAG_IMPROVEMENT_REPORT.md)
- Teslim arşivi: [`rag.zip`](rag.zip)

> Teslimden önce köşeli parantez içindeki grup/üye alanlarını doldurun. MIT lisansındaki hak sahibi satırını da ekip/grup bilgisiyle güncelleyin. Harici veri kaynaklarının lisansları ayrıca geçerlidir.

Bu repo, kaynak kodu tarayan RAG + lokal LLM aracını ve yeniden üretilebilir veri/indeksleme adımlarını içerir. Arşiv, `.git/` ve üretilmiş veri tabanı olmadan taşınabilir proje kopyasıdır; indeks tutorial'daki komutlarla yeniden oluşturulur.

Script Language dersi projesi. Kaynak kodu (Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go, Ruby)
**tamamen yerel** çalışan bir LLM ile analiz eder; bilinen açık sınıflarını (SQLi, XSS, komut enjeksiyonu,
deserialization, SSRF, XXE, path traversal ...) ve statik araçların göremediği **iş mantığı / "0-day" tarzı
açıkları** (IDOR, yetki eksikliği, race condition, istemciden gelen fiyata güvenme ...) bulmaya çalışır.
Kod hiçbir yere gönderilmez: model Ollama ile bilgisayarda çalışır.

> **Not: RAG "eğitilmez".** RAG'da modelin ağırlıkları değişmez; bilgi kaynakları parçalanıp vektörlere
> çevrilir ve bir vektör veritabanına **indekslenir** (`ingest`). Tarama sırasında ilgili parçalar bulunup
> prompt'a eklenir. Modelin ağırlıklarını değiştiren işlem **fine-tuning**'dir (yol haritasına bakın).

## Mimari

```mermaid
flowchart LR
    subgraph Veri["1) Veri seti (download + build)"]
        CWE[MITRE CWE XML<br/>956 zayıflık + kod örnekleri]
        OWASP[OWASP Cheat Sheets]
        NVD[NVD CVE API<br/>44 web CWE'si]
        KEV[CISA KEV<br/>aktif istismar edilen CVE'ler]
        CUR[Elle yazılmış<br/>açıklı/düzeltilmiş kod çiftleri<br/>7 backend dili]
    end
    subgraph RAG["2) RAG indeksi (ingest)"]
        EMB[qwen3-embedding:0.6b]
        DB[(ChromaDB<br/>knowledge / code_examples / cves)]
        BM25[BM25 anahtar kelime indeksi]
    end
    subgraph Tarama["3) Tarama (scan)"]
        SRC[Kaynak kod] --> CH[Satır numaralı parçalar]
        CH --> HINT[Regex sink ipuçları<br/>134 kural]
        CH --> RET[Hibrit arama + RRF]
        HINT --> RET
        RET --> LLM[Yerel LLM - Ollama<br/>thinking + JSON şeması]
        HINT --> LLM
        LLM --> REP[Rapor: Markdown / JSON / SARIF<br/>+ benzer gerçek CVE'ler]
    end
    Veri --> EMB --> DB
    DB --> RET
    BM25 --> RET
```

Tarama adımları:
1. Dosyalar bulunur, büyük dosyalar örtüşen satır numaralı parçalara bölünür (import satırları her parçaya bağlam olarak eklenir).
2. **Sink ipuçları:** 134 regex kuralı riskli API çağrılarını (`execute(`, `shell=True`, `unserialize(`, `Runtime.exec` ...) işaretler. Bunlar bulgu **değildir**; LLM'e "bu satırlara özellikle bak" denir.
3. **Hibrit retrieval:** her riskli satırın çevresi ve parçanın tamamı için yoğun vektör (dense) + BM25 araması yapılır, sonuçlar Reciprocal Rank Fusion ile birleşir. İpucundaki her zayıflık için en benzer açıklı kod örneği seçilir; ayrıca ilgili CWE açıklaması ve OWASP önerisi eklenir.
4. **LLM analizi:** model akıl yürütme (thinking) modunda kaynak, sink ve doğrulama zincirini izler. Cevabı Ollama'nın yapılandırılmış çıktı (JSON şeması) özelliğiyle verir: CWE, satır, önem, açıklama, exploit örneği, düzeltme ve güven.
5. Parçalar arası tekrarlar elenir. Her bulguya vektör aramayla **benzer gerçek CVE'ler** (CISA KEV işaretiyle) eklenir.

## Donanım ve model seçimi

Hedef makine: **RTX 3080 12 GB, 32 GB RAM, Ryzen 5 5600X**, Ollama 0.34.

| Rol | Model | Neden |
|---|---|---|
| **Ana analiz modeli** | `gemma4:12b-it-qat` (7.2 GB, kurulu) | 12 GB VRAM'e bağlamla birlikte tamamen sığıyor, thinking destekli, ~80 token/s, JSON şemasına uyumlu, CWE etiketleri tutarlı. Benchmark sonuçlarına bakın. |
| Hızlı ön tarama | `qwen2.5-coder:7b` (4.7 GB) | Thinking yok, dosya başına ~5 sn. RAG + ipucu ile F1 0.80, tek başına yalnızca 0.39. Büyük projelerde ilk geçiş için: `scan <klasör> --model qwen2.5-coder:7b` |
| Alternatif | `qwen3.5:9b` (6.6 GB, kurulu) | F1 0.89 ile gemma4'e yakın ama güvenli kodda çok uzun düşünüyor (~106 sn/dosya). Varsayılan `presence_penalty=1.5` JSON çıktısını bozuyor (VulnScan bunu 0'a çekiyor). |
| Embedding | `qwen3-embedding:0.6b` (639 MB) | Kodla da eğitilmiş, 32K bağlam, 1024 boyut; `nomic-embed-text`'ten daha iyi kod eşleşmesi. Sorgularda talimat (instruction) formatı kullanılıyor. |
| Daha büyük (yavaş, CPU offload) | `gemma4:26b` (MoE A4B, ~17 GB) veya `qwen3.6:35b` (MoE A3B, ~23 GB) | 12 GB'a sığmaz ama MoE olduğu için RAM'e taşmayla kabul edilebilir hızda çalışır. İkinci görüş / doğrulama için uygun, indirmek gerekir. |
| Önerilmez | `deepseek-coder-v2:16b`, `o3-mini:latest` | 2024 modeli, thinking yok. `o3-mini:latest` aslında deepseek-coder-v2'nin kopyası (aynı ID: `63fb193b3a9b`), OpenAI modeli değil. |

Kurulumda öğrenilenler (bunlar `vulnscan/analyzer.py` içinde uygulanıyor):
- Thinking modellerinde **düşük sıcaklık (0.2) döngüye sokuyor** ("Wait, I should check..." diye tekrar edip 16K token bütçesini bitiriyor). Sıcaklık modelin önerdiği varsayılanda bırakıldı.
- `presence_penalty > 0` JSON'daki tekrarlayan token'ları (tırnak, süslü parantez) cezalandırıp yapılandırılmış çıktıyı bozuyor, bu yüzden 0'a çekiliyor.
- Thinking kapatıldığında model 3-4 kat hızlanıyor ama daha az açık buluyor. Bu yüzden thinking varsayılan olarak açık.

## Veri seti

| Kaynak | İçerik | Kayıt | Lisans |
|---|---|---|---|
| [MITRE CWE](https://cwe.mitre.org/data/downloads.html) (XML) | Açıklama, sonuçlar, önlemler, gözlenen CVE'ler, gösterim kod örnekleri | 956 CWE → 2.244 doküman + 549 kod örneği | MITRE kullanım koşulları |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries) | Dil ve framework bazında güvenli kodlama, bölüm bölüm | Son yerel build'de 3.398 parça | CC BY-SA 4.0 |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | 44 web CWE'si için en yeni 120'şer CVE (açıklama, CVSS, ürün) | 3.785 | Kamu malı |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Sahada aktif istismar edilen CVE'ler | 1.766 (NVD ile birleşik toplam 5.534 CVE) | CC0 |
| **Elle yazılmış** (`data/curated/*.yaml`) | 7 backend dilinde, framework'e özgü açıklı ve düzeltilmiş kod çiftleri; açıklama, exploit ve düzeltme | 108 çift (Python 21, JS 16, Java 15, PHP 14, C# 14, Go 14, Ruby 14) | Proje |

**Kullanılmayan veri seti:** HuggingFace'teki popüler `CyberNative/Code_Vulnerability_Security_DPO`
bilinçli olarak dışarıda bırakıldı. Yayıncının kendi
[denetim notuna](https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO) (2026-10) göre
"güvenli" ve "açıklı" etiketleri doğrulanmamış model çıktısı. İncelenen 66 çiftin yalnızca 5'inde "güvenli"
kod gerçekten daha güvenli bulunmuş. Bu veriyle yapılan DPO eğitimi küçük bir modelin kodlama doğruluğunu
%59.8'den %21.5'e düşürmüş.

### Yerel hızlı build kaydı (2026-12-07)

Ubuntu 22.04 üzerinde CWE ve OWASP kaynaklarıyla `download --only cwe,owasp` ve `build` çalıştırıldığında
956 CWE, 5.642 bilgi parçası (2.244 CWE + 3.398 OWASP), 657 kod örneği (108 elle yazılmış + 549 MITRE)
oluştu. Bu hızlı kurulumda NVD ve CISA KEV indirilmediği için `cves.jsonl` 0 kayıt içerir. README'deki
3.785 NVD / 5.534 toplam CVE sayıları tam veri indirme için önceki veri görüntüsüne aittir; bu hızlı build
onları yeniden üretmez. Tam veri miktarı kaynakların güncel sürümüne ve indirme tarihine göre değişebilir.

Üretilen dosyalar (`build` ile):
- `data/processed/knowledge.jsonl`: CWE + OWASP bilgi parçaları
- `data/processed/code_examples.jsonl`: açıklı kod örnekleri (elle yazılmış + CWE)
- `data/processed/cves.jsonl`: NVD + KEV
- `data/processed/cwe_names.json`, `stats.json`
- `data/finetune/sft_train.jsonl`, `sft_val.jsonl`: fine-tuning için sohbet formatında örnekler (açıklı kod → bulgu, düzeltilmiş kod → boş liste); tarayıcının prompt formatıyla aynı

Yeni örnek eklemek için `data/curated/<dil>.yaml` dosyasına bir kayıt ekleyip açıklı satırın sonuna
`# VULN` veya `// VULN` yazmanız yeterli. İşaretler modele gösterilmeden önce silinir.

## Kurulum

Ubuntu/WSL için uçtan uca kurulum, model seçimi, kaynakları indirme, indeks oluşturma ve örnek tarama adımları [`HOW_TO_RAG_UBUNTU_WSL.md`](HOW_TO_RAG_UBUNTU_WSL.md) dosyasındadır. Hızlı bağımlılık kurulumu:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Windows PowerShell kullanıyorsanız sanal ortamı `.venv\Scripts\python -m pip install -r requirements.txt` ile kurabilirsiniz. `config.toml` içindeki `llm_model` ve `embed_model` bilgisayarınızda Ollama ile kurulu model etiketleriyle eşleşmelidir; depodaki varsayılan model etiketleri her makinede kurulu olmayabilir. Tutorial, daha küçük bir yerel analiz modeli seçme adımını içerir.

## Kullanım

Tüm komutlar proje kökünden `.venv\Scripts\python -m vulnscan <komut>` şeklinde çalışır.

| Komut | Ne yapar |
|---|---|
| `doctor` | Ollama, modeller, veri seti ve indeks durumunu kontrol eder |
| `download` | CWE, OWASP, CISA KEV ve NVD verisini `data/raw/` altına indirir (NVD anahtarsız ~10 dk; `NVD_API_KEY` ile hızlanır) |
| `build` | Ham veri + elle yazılmış örnekleri `data/processed/` ve `data/finetune/` altına dönüştürür |
| `ingest` | Her şeyi embedding'e çevirip ChromaDB'ye yazar (~3-4 dk) |
| `search "<sorgu>" -c knowledge\|code_examples\|cves` | RAG aramasını tek başına test eder |
| `context <dosya> [--prompt]` | Bir dosya için ipuçlarını ve RAG'ın getirdiği örnek ve bilgi parçalarını LLM'i çağırmadan gösterir. `--prompt` ile LLM'e giden prompt'un tamamını `reports/prompt_<ad>.md` dosyasına yazar |
| `scan <dosya-veya-klasör> [--lang tr] [--no-rag] [--no-hints] [--model ...]` | Tarama yapar; `reports/` altına `.md`, `.json` ve `.sarif` yazar |
| `bench [--model ...] [--no-rag] [--no-hints] [--only python/]` | Etiketli benchmark'ı çalıştırıp precision, recall ve F1 hesaplar |
| `compare` | Tüm benchmark koşularını tablo halinde karşılaştırır |

Örnek:

```bash
.venv\Scripts\python -m vulnscan scan benchmark\cases\php --lang tr
```

SARIF çıktısı VS Code'da "SARIF Viewer" eklentisiyle veya GitHub Code Scanning'de açılabilir.

Ollama gerektirmeyen birim testleri (işaretler, JSON kurtarma, ipuçları, puanlama, BM25):

```bash
.venv\Scripts\python -m unittest discover -s tests
```

## Benchmark

`benchmark/src/` içinde 7 dilde, aynı işi yapan **açıklı** ve **güvenli** gerçekçi backend dosyaları var
(toplam 47 etiketli açık). Etiketler `// VULN:CWE-89` gibi satır sonu işaretleri. `bench` komutu bu işaretleri
silip `benchmark/cases/` altına temiz kopyalar ve `benchmark/labels.json` üretir.

- Bir bulgu, doğru satırın ±4 satır yakınındaysa ve **aynı CWE ailesindeyse** doğru pozitif sayılır (`vulnscan/cwe_groups.py`; örneğin CWE-77 ile CWE-78 aynı aile).
- **Güvenli dosyalardaki her bulgu yanlış pozitiftir.** Bu dosyalar ipucu regex'lerini bilerek tetikleyen "neredeyse açık" kalıplar içerir: allow-list'li `ORDER BY`, `escapeHtml`'li `res.send`, güvenli ayarlanmış `DocumentBuilderFactory` gibi.
- "Konum recall'ı", CWE'den bağımsız olarak doğru satırın bulunup bulunmadığını ölçer.
- Benchmark'taki kodlar RAG'daki örneklerden farklı uygulamalardır (veri sızıntısı yok).

### Yerel doğrulama: Qwen2.5-Coder 7B (2026-12-08)

Bu klonda aynı **14 dosya / 47 etiketli açık** `qwen2.5-coder:7b` ile, aynı 7 dil ve aynı hints ayarları kullanılarak çalıştırıldı. RAG koşusu tam `knowledge` (5.642 kayıt) ve `code_examples` (657 kayıt) indeksini kullandı; embedding modeli `bge-m3:latest` idi. Geçici benchmark config'inde `num_ctx=8192`, `num_predict=2048`, `think=false`, `seed=42` ayarlandı; repo varsayılan `config.toml` değiştirilmedi.

| Koşul | Precision | Recall | F1 | TP / FP / FN | Güvenli dosyalardaki FP | Süre |
|---|---:|---:|---:|---:|---:|---:|
| Qwen2.5-Coder 7B + hints, RAG kapalı | 0.596 | 0.596 | 0.596 | 28 / 19 / 19 | 18 | 24 dk 58 sn |
| Qwen2.5-Coder 7B + RAG + hints | 0.689 | 0.660 | 0.674 | 31 / 14 / 16 | 11 | 49 dk 52 sn |

Bu tek koşuda RAG, bu benchmark'ta yanlış alarmları 19'dan 14'e düşürdü ve 5 FP azalttı; toplam süre yaklaşık iki katına çıktı. Tam benchmark ve sistem için yine de sınırlı bir veri kümesidir; sonuçları gerçek depolara, başka modellere veya ölçülmeyen diller/açık türlerine genellemeyin. Donanım bu klonda RTX 4060 Laptop GPU (8 GB), Ollama 0.18.2 idi. CVE koleksiyonu boş olduğundan bu koşuda CVE eşlemesi kullanılmadı.

Raporlar `reports/bench_qwen2.5-coder-7b_hints_20261208-034554.json` ve `reports/bench_qwen2.5-coder-7b_rag-hints_20261208-043552.json` dosyalarındadır; `reports/` Git ve teslim ZIP'i dışında tutulur. Aynı koşulları tekrarlamak için Ollama'da `qwen2.5-coder:7b` ve `bge-m3:latest` kurulu, indeksin BGE-M3 ile oluşturulmuş olması ve yukarıdaki geçici ayarların verilmesi gerekir:

```bash
python -m vulnscan bench --model qwen2.5-coder:7b --no-rag
python -m vulnscan bench --model qwen2.5-coder:7b
```

### Önceden alınmış benchmark sonuçları (RTX 3080 12 GB)

Aşağıdaki ölçümler proje yazarının RTX 3080 12 GB, Ollama 0.34 ve tabloda belirtilen model etiketleriyle
aldığı sonuçlardır. Bu klonda benchmark yeniden çalıştırılmadı. Tutorial'daki Qwen2.5-Coder modeliyle
aynı skorları beklemeyin.

14 dosya (7 açıklı + 7 güvenli), 47 etiketli açık, Ollama 0.34, modelin varsayılan örnekleme ayarları, thinking açık.

| Model | Mod | Precision | Recall | F1 | TP / FP / FN | Güvenli dosyada FP | sn/dosya |
|---|---|---|---|---|---|---|---|
| **gemma4:12b-it-qat** | RAG + ipucu | **0.95** | **0.87** | **0.91** | 41 / 2 / 6 | 2* | 76 |
| qwen3.5:9b | RAG + ipucu | 0.93 | 0.85 | 0.89 | 40 / 3 / 7 | 1 | 106 |
| gemma4:12b-it-qat | Sadece LLM | 0.84 | 0.68 | 0.75 | 32 / 6 / 15 | 4 | 72 |
| qwen2.5-coder:7b | RAG + ipucu | 0.88 | 0.74 | 0.80 | 35 / 5 / 12 | 1 | **5** |
| qwen2.5-coder:7b | Sadece ipucu (RAG yok) | 0.73 | 0.68 | 0.70 | 32 / 12 / 15 | 11 | 12 |
| qwen2.5-coder:7b | Sadece RAG (ipucu yok) | 0.67 | 0.51 | 0.58 | 24 / 12 / 23 | 0 | 4 |
| qwen2.5-coder:7b | Sadece LLM | 0.52 | 0.32 | 0.39 | 15 / 14 / 32 | 1 | 2 |

Yorum:
- **RAG'ın etkisi en çok küçük modelde görülüyor:** qwen2.5-coder:7b'nin F1'i 0.39'dan 0.80'e çıktı.
  Thinking modu olmayan bu model tek başına satır numaralarını ve CWE etiketlerini sık sık şaşırıyor
  (örneğin XSS için CWE-78). Bağlamdaki örnekler ve ipuçları onu doğru satıra ve CWE'ye yönlendiriyor.
- **Hangisi ne katıyor? (ablasyon, qwen2.5-coder:7b):** F1 sadece LLM ile 0.39, sadece RAG ile 0.58,
  sadece ipucuyla 0.70, ikisi birlikte 0.80. İpuçları modele nereye bakacağını gösterip recall'ı
  0.32'den 0.68'e çıkarıyor. Ama tek başına kullanıldığında güvenli dosyalarda 11 yanlış alarm çıkıyor,
  çünkü model her ipucunu açık sanıyor. Sadece RAG ile güvenli dosyalarda hiç yanlış alarm yok; muhtemel
  sebep, örneklerin düzeltilmiş (güvenli) sürümü de göstermesi. İkisi birlikte en iyi sonucu veriyor:
  güvenli dosyalarda 1 yanlış alarm, precision 0.88.
- **İki kademeli kullanım:** qwen2.5-coder:7b + RAG, dosya başına ~5 sn ile gemma4'ten 15 kat hızlı.
  Büyük bir projeyi önce bununla tarayıp riskli dosyaları gemma4 ile (~76 sn/dosya) derinlemesine
  incelemek pratik bir yol.
- **RAG + ipucu, gemma4'te F1'i 0.75'ten 0.91'e çıkardı** (precision 0.84 → 0.95, recall 0.68 → 0.87).
  Sadece-LLM koşusunda JS dosyası Ollama'nın "token repeat limit" hatasıyla kesildi; bunun için sonradan
  farklı seed ile yeniden deneme eklendi. JS hariç tutulsa bile RAG recall'ı 0.80'den 0.88'e çıkarıyor,
  yanlış alarmları 6'dan 2'ye indiriyor.
- RAG, CWE eşlemesini de düzeltiyor: sadece-LLM modu XXE'yi CWE-75 diye etiketledi; bağlama CWE özeti
  eklenince doğru CWE-611 geldi.
- **En zor sınıf IDOR** (sahiplik kontrolü eksikliği): gemma4 5 IDOR'un 3'ünü, qwen3.5 4'ünü kaçırdı.
  Go'daki kupon race condition'ı da kaçırılıyor. Bunlar regex ipucu olmayan, tamamen akıl yürütme gerektiren
  "0-day tarzı" açıklar. Fine-tuning ve doğrulama ajanı için ilk hedef bunlar.
- (*) gemma4'ün güvenli dosyadaki iki "yanlış alarmından" biri aslında **gerçek bir açıktı**:
  `profile_safe.php` içinde oturumda CSRF token'ı yoksa `hash_equals('', '')` true döndüğü için koruma
  atlanıyordu. Test dosyası düzeltildi.
- qwen3.5:9b güvenli dosyalarda 16K token sınırına kadar düşünüyor (4 dosyada kesildi), bu yüzden yaklaşık %40 daha yavaş.
- gemma4'ün RAG koşusu ipucu kurallarının ilk sürümüyle (%75 kapsama) yapıldı, qwen3.5 geliştirilmiş
  sürümle (%91). Karşılaştırma gemma4'ün aleyhine olduğu halde gemma4 önde. Tam temiz bir tekrar için
  `scripts\run_benchmarks.ps1` çalıştırılabilir (~1.5 saat).
- Bu benchmark "ders kitabı" tarzı, tek dosyalık açıklar içeriyor. Büyük kod tabanlarında ve dosyalar arası
  veri akışında başarı belirgin şekilde düşük olur (bkz. Sınırlamalar).

## Proje yapısı

```
vulnscan/            # paket: python -m vulnscan
  cli.py             # komutlar
  sources/           # cwe.py, owasp.py, nvd.py, kev.py, curated.py (indirme + ayrıştırma)
  dataset.py         # build: normalize, istatistik, fine-tune dışa aktarma
  ingest.py          # embedding + ChromaDB
  store.py           # ChromaDB + BM25
  retriever.py       # hibrit arama, RRF, sink-odaklı örnek seçimi, benzer CVE
  hints.py           # 134 regex sink kuralı (7 dil)
  prompts.py         # sistem prompt'u + JSON şeması
  analyzer.py        # LLM çağrısı, JSON ayrıştırma/kurtarma, doğrulama
  scanner.py         # tarama orkestrasyonu
  report.py          # Markdown / JSON / SARIF
  evaluate.py        # benchmark ve metrikler
data/curated/        # elle yazılmış açıklı/düzeltilmiş örnekler (YAML)
benchmark/src/       # etiketli test uygulamaları
tests/test_core.py   # birim testleri
scripts/run_benchmarks.ps1
config.toml
```

## Yol haritası (sonraki adımlar)

1. **CVE Docker (Vulhub) testleri:** [Vulhub](https://github.com/vulhub/vulhub) gerçek CVE'ler için hazır
   `docker compose` ortamları sunar. Plan: backend açıklarını içeren ortamları seçmek (ör. Django SQLi
   CVE-2022-34265, Spring4Shell CVE-2022-22965, Rails CVE-2019-5418), uygulamanın açıklı sürümündeki
   kaynak kodunu imajdan `docker cp` ile almak ya da upstream repodaki açıklı tag'den çekmek,
   `vulnscan scan` ile taramak, bulguyu çalışan konteynerde exploit ederek doğrulamak.
   **0-day simülasyonu için** modelin eğitim tarihinden *sonra* yayınlanmış CVE'ler seçilmeli; model bu açıkları ezberlemiş olamaz.
2. **Fine-tuning (QLoRA):** 12 GB VRAM 9-12B modelde 4-bit QLoRA için yeterli
   ([Unsloth](https://github.com/unslothai/unsloth); seq 2048, batch 1, gradient checkpointing).
   `data/finetune/sft_*.jsonl` hazır ama 216 örnek az. CVEfixes / CrossVul gibi **gerçek CVE düzeltme
   commit'lerinden** ve elle yazılmış örneklerin varyasyonlarından birkaç bin örneğe çıkmak gerekiyor.
   Eğitim sonrası model GGUF'a çevrilip `ollama create` ile eklenir ve aynı `bench` ile ölçülür.
   CyberNative deneyiminin gösterdiği gibi genel kodlama yeteneğini korumak için ayrı bir test seti şart.
3. **Doğrulama ajanı:** her bulgu için ikinci bir LLM çağrısı ("bu gerçekten exploit edilebilir mi?")
   ve Docker'da otomatik PoC denemesi. Yanlış pozitifleri azaltır.
4. **Bağımlılık taraması:** `requirements.txt`, `package.json`, `pom.xml` sürümlerini OSV/NVD ile eşleştirmek. Bilinen CVE'li kütüphaneler zaten indekste.
5. Daha büyük değerlendirme: OWASP Benchmark (Java), Juliet (C#/Java), gerçek açık kaynak projeler.

## Sınırlamalar

- LLM çıktısı deterministik değil (seed sabitlendi ama donanıma göre değişebilir); her bulgu doğrulanmalı.
- Küçük modellerin gerçek projelerdeki başarısı bu benchmark'tan düşük olur: [bir çalışmada](https://arxiv.org/abs/2606.21397)
  122B'lik Qwen 3.5 bile gerçek WordPress açıklarının yalnızca %35'ini buldu. Çalışma, açık sınıfını
  belirten "kapsamlı" prompt'ların açık uçlu prompt'lardan daha iyi sonuç verdiğini de gösteriyor;
  VulnScan'deki sink ipuçları bu fikre dayanıyor.
- LLM, Semgrep/CodeQL gibi statik analiz araçlarının yerine değil, yanında kullanılmalı.
