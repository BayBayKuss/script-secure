# VulnScan: Yerel LLM + RAG ile Backend Güvenlik Açığı Tarayıcı

## Grup ve teslim bilgileri

- Ders: Script Language
- Uygulama dili: Python (tarayıcı hedef kod dilleri: Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go ve Ruby)
- Grup numarası: **[GRUP NUMARASINI EKLEYİN]**
- Grup üyeleri: **[ÜYELERİN AD SOYADLARINI EKLEYİN]**
- Proje lisansı: MIT — ayrıntılar için [`LICENSE`](LICENSE)
- Ubuntu/WSL kurulum ve RAG çalıştırma rehberi: [`HOW_TO_RAG_UBUNTU_WSL.md`](HOW_TO_RAG_UBUNTU_WSL.md)
- RAG kalite/hız ölçüm ve iyileştirme kaydı: [`RAG_IMPROVEMENT_REPORT.md`](RAG_IMPROVEMENT_REPORT.md)
- RAG'i iyileştirmek için kapsam, veri ve deney yol haritası: [`RAG_IMPROVEMENT_PLAN.md`](RAG_IMPROVEMENT_PLAN.md)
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
3. **Hibrit retrieval:** riskli satır çevresi ve parçanın tamamı için dense + BM25 araması yapılır; sonuçlar Reciprocal Rank Fusion ile birleşir. Dev ablation'ında BM25'e 4x ağırlık daha iyi MRR verdi. Kod örnekleri ve CWE eşlemeli knowledge, statik CWE ipucu varsa seçilir. `paired` seçimi bir tarafı bulup eşini getirmediyse aynı dil/CWE ailesinde counterpart arar. CWE ile eşleşmeyen genel knowledge fallback'i varsayılan olarak kapalıdır; ipucusuz parçalara genel knowledge da eklenmez. OWASP Java trace'inde bu tür belgelerin CWE-79 gibi yanlış bağlam ekleyebildiği görüldü.
4. **LLM analizi:** model kaynak, sink ve doğrulama zincirini inceler. Cevabı Ollama'nın yapılandırılmış çıktı (JSON şeması) özelliğiyle verir: CWE, satır, önem, açıklama, exploit örneği, düzeltme ve güven.
5. Parçalar arası tekrarlar elenir. Her bulguya vektör aramayla **benzer gerçek CVE'ler** (CISA KEV işaretiyle) eklenir.

## Donanım ve varsayılan modeller

Bu klonda test edilen makinede **RTX 4060 Laptop GPU (8 GB VRAM)** var. Varsayılan analiz modeli `qwen2.5-coder:7b`, embedding modeli `bge-m3:latest`; `config.toml` test edilen 8K bağlam ve 2.048 çıktı tokenı sınırlarıyla eşleştirilmiştir. Bu iki model bu bilgisayarda kurulu ve mevcut Chroma indeksinin manifesti BGE-M3 kullanıyor.

Ollama, desteklenen NVIDIA GPU'yu otomatik kullanır; uygulama koduna ayrıca CUDA ayarı eklemiyoruz. Benchmark sırasında `ollama ps` Qwen 7B için `100% GPU`, `nvidia-smi` yaklaşık 5 GB GPU belleği gösterdi. Kendi makinenizde kontrol etmek için:

```bash
ollama ps
nvidia-smi
```

`ollama ps` içindeki `PROCESSOR` sütunu modelin CPU/GPU yerleşimini gösterir. `100% GPU`, modelin tamamının GPU'ya yüklendiğini ifade eder; anlık GPU kullanım yüzdesi değildir. Model bu karta sığmadığında Ollama CPU/GPU paylaşımı yapabilir ve tarama yavaşlar. Daha büyük modelleri varsayılan seçmeyin; önce `ollama ps` ve VRAM kullanımını kontrol edin.

Başka bir model denenecekse `config.toml` içinde `llm_model` değiştirilebilir. Embedding modeli değişirse mevcut indeks modeliyle eşleşmesi gerekir; farklı embedding ile `ingest` işlemini yeniden çalıştırın.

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
| `bench [--model ...] [--no-rag] [--no-hints] [--only python/] [--split dev|holdout|all]` | Etiketli benchmark'ı çalıştırıp precision, recall ve F1 hesaplar |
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

`benchmark/src/` içinde 7 dilde, aynı işi yapan **açıklı** ve **güvenli** backend test dosyaları var
(80 dosya, 80 etiketli açık). Etiketler `// VULN:CWE-89` gibi satır sonu işaretleri. `bench` komutu bu işaretleri
silip `benchmark/cases/` altına temiz kopyalar ve `benchmark/labels.json` üretir. `benchmark/splits.json`
dosya bazlı `dev` ve `holdout` bölümlerini tanımlar: dev 30 dosya/55 açık etiketi, holdout v2 50 dosya/25 açık etiketi ve 25 güvenli örnek içerir. Retrieval/bağlam ayarı için dev, son değerlendirme için holdout kullanılır. Holdout örnekleri kontrollü yazılmış fixture'lardır; farklı gerçek depolardan alınmış kod değildir. `benchmark/manifest.jsonl` her dosyanın marker satırları, dili, split'i, pair grubu, hash'i ve köken/etiket alanlarını kaydeder. Tüm 80 dosyanın marker/CWE, source/sink akışı, safe counterexample kontrolü, pair membership ve framework ipuçları incelenmiştir. Başlangıç commit'indeki 14 dosyanın dış kökeni bilinmiyor ve source group doğrulanamıyor; manifest bunu açıkça belirtir. `python scripts/benchmark_manifest.py validate` marker/manifest uyumunu, pair ve exact-copy split çakışmalarını denetler. Bu kontrollü repo fixture'ları bağımsız upstream repo-level test yerine geçmez.

- Bir bulgu, doğru satırın ±4 satır yakınındaysa ve **aynı CWE ailesindeyse** doğru pozitif sayılır (`vulnscan/cwe_groups.py`; örneğin CWE-77 ile CWE-78 aynı aile).
- **Güvenli dosyalardaki her bulgu yanlış pozitiftir.** Bu dosyalar ipucu regex'lerini bilerek tetikleyen "neredeyse açık" kalıplar içerir: allow-list'li `ORDER BY`, `escapeHtml`'li `res.send`, güvenli ayarlanmış `DocumentBuilderFactory` gibi.
- "Konum recall'ı", CWE'den bağımsız olarak doğru satırın bulunup bulunmadığını ölçer.
- `benchmark/manifest.jsonl` splitler arasında exact-copy XSS örneği buldu; dev kopyası farklı bir kod akışıyla değiştirildi. Validator exact-copy ve safe/vulnerable pair splitlerini denetler. Upstream kaynak/grup metadata'sı doğrulanana kadar repo/template düzeyinde leakage olmadığı iddia edilmez.

Kontrollü 80 dosyanın yanında, ayrı bir geliştirme değerlendirmesi için OWASP BenchmarkJava 1.2 kullanılabilir. Dataset'i `data/external/BenchmarkJava/` altına klonlayın. Hızlı pilot için `.venv/bin/python scripts/benchmark_owasp_java.py --per-class 5 --condition both`; 200 dosya için `--per-class 25`, 400 dosyalı eşleşmiş karşılaştırma için `.venv/bin/python scripts/benchmark_owasp_java.py --per-class 50 --condition both` kullanın. İlk RAG profili no-RAG'den düşük F1 verdi; ipucusuz parçalara ilgisiz CWE knowledge eklendiği trace ile görüldü. Bu bağlam bastırma ve pair fallback sonrasında aynı güncel 40 dosyada no-RAG ve RAG TP/FP/FN=18/19/2, F1=0,632 oldu; RAG 13.687 daha fazla prompt tokenı kullandı ve tek koşuda 77,5 sn uzun sürdü (§11 [RAG iyileştirme raporu](RAG_IMPROVEMENT_REPORT.md#11-owasp-benchmarkjava-dosya-seviyesi-geliştirme-pilotu)). Bu tek Java dataset'ine ait küçük, dosya-seviyesi geliştirme pilotudur; satır bulma veya genel başarı iddiası değildir. Kaynak dataset GPL-2.0 olduğundan harici dizinde kalır ve `rag.zip`'e eklenmez. Bu pilotun ardından aynı OWASP BenchmarkJava 1.2 kaynağında 400 dosyalı eşleşmiş GPU ölçümü no-RAG için F1 0,6042, paired RAG için 0,6219 verdi (+4 TP, -6 toplam FP, -4 FN); güvenli dosya FP 142/200’den 147/200’e yükseldi. Bu tek Java kaynağından geliştirme ölçümüdür, bağımsız holdout veya satır-bulma iddiası değildir. Ayrıntılar [RAG iyileştirme raporunun §15 bölümünde](RAG_IMPROVEMENT_REPORT.md#15-owasp-benchmarkjava-400-dosyalık-eşleşmiş-ölçüm). Aynı 400-vaka çalışmasının CWE-89 alt kümesinde Juliet tabanlı trusted-constant karşı-örneği 100 SQLi dosyasında safe-file FP’yi 48’den 46’ya indirdi, TP/FN’yi korudu; bu yalnız geliştirme adayıdır ve farklı template/source-group holdout doğrulaması bekliyor. Ham Juliet arşivi NIST public-domain suite #28 olup Git/ZIP dışında tutulur. Ayrıntı: [§17](RAG_IMPROVEMENT_REPORT.md#17-juliet-tabanlı-trusted-constant-sqli-karşı-örneği).

### Önceki yerel doğrulama: Qwen2.5-Coder 7B (2026-12-08)

Bu klonda aynı **14 dosya / 47 etiketli açık**, yedi dil ve aynı hints ayarlarıyla ölçüldü. Varsayılan `config.toml`, kurulu `qwen2.5-coder:7b` ve indeks manifestindeki `bge-m3:latest` ile eşleşir; `num_ctx=8192`, `num_predict=2048`, `think=false`, `seed=42` kullanır. Test sırasında `ollama ps`, analiz modelinin ve embedding modelinin `100% GPU` kullandığını gösterdi; `nvidia-smi` yaklaşık 6 GB / 8 GB VRAM raporladı.

| Koşul | Precision | Recall | F1 | TP / FP / FN | Güvenli dosyalardaki FP | Süre |
|---|---:|---:|---:|---:|---:|---:|
| Qwen 7B + hints, RAG kapalı (GPU) | 0.682 | 0.638 | 0.659 | 30 / 14 / 17 | 13 | 4 dk 14 sn |
| Qwen 7B + RAG + hints (GPU) | **0.714** | **0.745** | **0.729** | **35 / 14 / 12** | **13** | 4 dk 51 sn |

Bu eşleşmiş GPU koşusunda RAG beş ek açığı buldu; toplam ve güvenli dosya yanlış alarm sayısı aynı kaldı. RAG koşusu yaklaşık 37 saniye daha uzun sürdü; prompt tokenları 24.087'den 45.273'e çıktı. Önceki CPU'da çalışan no-RAG tekrarında F1 0.596 ve süre 28 dk 40 sn olmuştu; CPU ve GPU sürelerini doğrudan kıyaslamayın. Model çıktısı donanıma ve çalıştırmaya göre değişebileceğinden tek GPU koşusu da kesin başarı garantisi değildir.

Son rapor `reports/bench_qwen2.5-coder-7b_hints_20261208-154423.json` ve `reports/bench_qwen2.5-coder-7b_rag-hints_20261208-155022.json` dosyalarındadır; `reports/` Git ve teslim ZIP'i dışında tutulur. Aynı testleri varsayılan config ile çalıştırmak için `ollama pull` ile iki modeli kurun, indeksi BGE-M3 ile hazırlayın:

Bu tablo önceki 14 dosyalık ölçümdür. Güncel dev/holdout ayrımı, hata analizi ve eşleşmiş GPU ölçümleri için [RAG iyileştirme raporunun §9–10 bölümlerine](RAG_IMPROVEMENT_REPORT.md#9-yeni-holdout-v2-c-idor-ve-demo-doğrulaması) bakın. Yeni holdout beş CWE'den beşer açık etiketi içeriyor; bu kontrollü fixture seti genel ürün başarısı iddiası için yine sınırlıdır.

```bash
python -m vulnscan bench --model qwen2.5-coder:7b --no-rag
python -m vulnscan bench
python -m vulnscan bench --split dev
python -m vulnscan bench --split holdout --no-rag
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
