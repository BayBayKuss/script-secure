# VulnScan RAG: Ubuntu WSL Kurulum ve Çalıştırma Rehberi

Bu rehber, projeyi Ubuntu WSL içinde çalıştırıp kod güvenliği taramasında RAG'ın nerede devreye girdiğini göstermeyi anlatır. Proje bir web uygulaması değil, terminalden çalışan bir Python aracıdır.

## 1. Proje ne yapıyor?

VulnScan kaynak kodu dosyalarını tarar. İki önemli parçayı birlikte kullanır:

- **Lokal LLM:** Kaynak kodu inceleyip olası açığı, konumunu ve düzeltme önerisini üretir.
- **RAG:** CWE/OWASP güvenlik bilgileri ve benzer açıklı kod örnekleri arasından sorguyla ilgili parçaları bulup LLM'e verir.

RAG için model yeniden eğitilmez. Güvenlik kaynakları embedding modeline verilir, vektör olarak ChromaDB'ye yazılır ve tarama sırasında benzer parçalar aranır. Bu projede ilgili adım `ingest` komutudur.

Akış:

```text
Güvenlik kaynakları → download/build → ingest (embedding + ChromaDB)
Kaynak kod → dil/satır parçaları → güvenlik ipuçları → RAG retrieval
             → ilgili bağlam + kod → Ollama'daki lokal LLM → rapor
```

RAG iki koleksiyondan tarama bağlamı getirir: `knowledge` (CWE/OWASP bilgileri) ve `code_examples` (açıklı kod örnekleri). `cves` koleksiyonu bulgulara benzer CVE kayıtları eklemek içindir; temel kod analizi için şart değildir.

## 2. Gereksinimler

- Windows 10/11 ve WSL 2 ile Ubuntu veya yerel Ubuntu.
- Python 3.10 veya üzeri. Python 3.10'da TOML okuma için `tomli` geri uyumluluk paketi requirements dosyasından kurulur.
- Ollama.
- Model dosyaları için yeterli disk alanı ve belleğe sahip bilgisayar. Yerel model boyutları donanıma göre seçilmelidir.
- İnternet bağlantısı: ilk kurulumda yazılım/modelleri ve güvenlik kaynaklarını indirmek için gerekir.

WSL kurulu değilse Windows PowerShell'i yönetici olarak açın:

```powershell
wsl --install -d Ubuntu
```

Kurulum tamamlanınca Ubuntu'yu açın ve Linux kullanıcı adı/parolası oluşturun. Microsoft kurulum ve WSL sürümü adımlarını [resmi WSL yönergesinde](https://learn.microsoft.com/windows/wsl/install) açıklar.

## 3. Projeyi açma ve Python ortamı

Önerilen yol, repoyu WSL'nin Linux dosya sistemi içinde tutmaktır:

```bash
mkdir -p ~/projects
cd ~/projects
git clone https://github.com/BayBayKuss/script-secure.git
cd script-secure
```

Git yerine teslim edilen `rag.zip` dosyasını açıyorsanız arşivi `~/projects` içine çıkarın, sonra proje klasörüne girin. Zip'in içinde `script-secure/` klasörü bulunmalıdır.

Ubuntu paket listesini güncelleyin ve Python araçlarını kurun:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl unzip
```

Proje kökünde sanal ortam kurun ve bağımlılıkları yükleyin:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Terminali her yeniden açtığınızda proje klasörüne gidip sanal ortamı etkinleştirin:

```bash
cd ~/projects/script-secure
source .venv/bin/activate
```

## 4. Ollama ve modeller

Ubuntu/WSL terminalinde Ollama'yı resmi Linux yükleyicisiyle kurun:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Ollama servisi otomatik başlamazsa bir Ubuntu terminalinde şu komutu çalışır halde bırakın:

```bash
ollama serve
```

İkinci Ubuntu terminalinde model dosyalarını alın. Embedding modeli RAG indeksini oluşturur; kod modeli analiz yanıtını üretir:

```bash
ollama pull qwen3-embedding:0.6b
ollama pull qwen2.5-coder:7b
```

Bu tutorial'da yaygın boyutta bir kod modeli seçilmiştir. Qwen2.5-Coder için 7B ve daha küçük 3B varyantı Ollama kataloğunda bulunur: [Qwen2.5-Coder](https://ollama.com/library/qwen2.5-coder). Bilgisayarınız 7B modeli çalıştıramıyorsa `ollama pull qwen2.5-coder:3b` kullanın.

Model adlarının proje ayarlarıyla eşleşmesi için `config.toml` dosyasını açın:

```bash
nano config.toml
```

Bu alanları kontrol edin ve tutorial'daki model adlarını yazın:

```toml
[ollama]
llm_model = "qwen2.5-coder:7b"
embed_model = "qwen3-embedding:0.6b"
```

3B seçtiyseniz `llm_model` değerini `qwen2.5-coder:3b` yapın. Kaydedip çıkın. İki model de indirilmiş mi diye kontrol edin:

```bash
ollama list
```

Ollama Linux yükleme komutu ve modellerin boyut/tag bilgileri zamanla değişebilir; [resmi Ollama Linux sayfasını](https://ollama.com/download/linux) ve [model kataloğunu](https://ollama.com/library/qwen3-embedding) kontrol edin. Repo README'sindeki benchmark sonuçları RTX 3080 12 GB ve orada belirtilen model sürümleriyle alınmıştır; bu tutorial'da farklı model kullanırsanız aynı skorları beklemeyin.

## 5. RAG bilgi kaynaklarını hazırlama

Hızlı başlangıçta CWE ve OWASP bilgilerini indirin:

```bash
python -m vulnscan download --only cwe,owasp
```

Kaynakları ortak JSONL biçimine dönüştürün. `build`, depodaki elle hazırlanmış kod örneklerini de ekler:

```bash
python -m vulnscan build
```

Çıktıların üretildiğini görün:

```bash
python -m vulnscan stats
```

Bu adım `data/processed/knowledge.jsonl`, `data/processed/code_examples.jsonl` ve `data/processed/cves.jsonl` üretir. `data/raw/`, `data/processed/` ve embedding indeksi Git'e eklenmez; bunlar kaynaktan tekrar oluşturulur.

## 6. Embedding üretip ChromaDB'ye indeksleme

Aşağıdaki komut güvenlik bilgileri ve açıklı kod örneklerini embedding modeline gönderir; sonuçları yerel ChromaDB indeksine yazar:

```bash
python -m vulnscan ingest --only knowledge,code_examples
```

Komut sonunda iki koleksiyon indekslenmiş olur. İndeks klasörü `vectordb/` altındadır. Bu işlem RAG'ın bilgi tabanını hazırlama/indeksleme adımıdır; LLM ağırlıkları değişmez. Ollama embedding API'si metin girdisi için vektör üretir; ChromaDB bu vektörleri saklayıp benzerlik araması yapar.

İlk kez çalıştırırken indirilen kaynakların ve embedding işinin tamamlanmasını bekleyin. İlerleme sayacı durursa önce diğer terminalde `ollama serve` çalıştığını, iki modelin `ollama list` çıktısında göründüğünü ve diskte yeterli alan bulunduğunu kontrol edin.

## 7. RAG aramasını tek başına gösterme

Önce güvenlik bilgisinde anlamsal arama yapın:

```bash
python -m vulnscan search "untrusted input concatenated into SQL query" -c knowledge
```

Sonra benzer kod örnekleri arayın:

```bash
python -m vulnscan search "SQL query built by concatenating request input" -c code_examples
```

Terminalde sonuçların başlığını, CWE bilgisini ve kaynak alanını inceleyin. Aynı anlamı farklı kelimelerle tarif etmek de ilgili belgeyi buldurabilir; bu, vektör retrieval adımıdır.

Etiketli benchmark örneklerinde retrieval kalitesini analiz modelini çağırmadan ölçmek için:

```bash
python scripts/benchmark_retrieval.py --config config.toml --output reports/retrieval.json
python scripts/benchmark_retrieval.py --config config.toml --split dev --output reports/retrieval-dev.json
python scripts/benchmark_retrieval.py --config config.toml --split holdout --output reports/retrieval-holdout.json
python scripts/benchmark_retrieval.py --config config.toml --split holdout --include-safe-pairs --output reports/retrieval-holdout-pairs.json
```

Komut, `benchmark/src/` içindeki `VULN` işaretlerinden test sorguları üretir ve doğru CWE ailesinden kod örneği bulma başarısını dense, BM25 ve hibrit aramada `Recall@k` / MRR ile raporlar.

Aynı benchmarkta sorguyla aynı kodu, bilinen pair'i ve doğrulanmış source group'u dışlayıp ikinci retrieval görünümü almak için (yeni metadata alanlarının indekslenmesi amacıyla önce `ingest --only code_examples` çalıştırın):

```bash
python scripts/benchmark_retrieval.py --config config.toml --split dev --include-safe-pairs --exclusion-view all --output reports/retrieval-excluded.json
```

Bu seçenek tüm dil filtresinden geçen adayları arar, self/pair/source-group eşleşmelerini sıralamadan çıkarır ve top-k/RRF'i yeniden hesaplar. Bilinmeyen source-group'lar bağımsız kabul edilmez; doğrulanmış ortak grup yoksa source-group filtresi uygulanmaz. Bu yalnız retrieval teşhisidir ve scanner'ın varsayılan aramasını değiştirmez. `--include-safe-pairs`, manifestteki hedef CWE'si belli safe fixture'ları da sorgu olarak ekler; `target_kind_recall@k` doğru CWE ailesi yanında safe/vulnerable örnek türünün de eşleşmesini ister. Bu metadata proxy'si elle relevance judgement yerine geçmez. Dosya bazlı `dev`/`holdout` ayrımı `benchmark/splits.json` içindedir. RAG ayarını dev üzerinde karşılaştırın; holdout'a nihai ölçümden önce bakıp parametre seçmeyin. Çalıştırmadan önce config'teki embedding modelinin mevcut ChromaDB indeksini oluşturan modelle aynı olduğundan emin olun; uyuşmazsa `ingest` işlemini seçtiğiniz modelle tekrar çalıştırın. Bu, yalnızca retrieval katmanını ölçer; uçtan uca tarama benchmarkı yerine geçmez.

Uçtan uca dev/holdout taraması için:

```bash
python -m vulnscan bench --split dev
python -m vulnscan bench --split holdout
python -m vulnscan bench --split holdout --no-rag
```

Benchmark dosyalarının provenance/etiket manifestini ve split tutarlılığını doğrulamak için:

```bash
python scripts/benchmark_manifest.py validate
```

Komut marker ile metadata etiketlerini, dosya hash'lerini, safe/vulnerable çiftlerinin aynı split'te olmasını ve split'ler arası birebir dosya kopyalarını kontrol eder. Mevcut eski fixture'ların upstream depo/grup bilgisi doğrulanmış değildir; bu nedenle başarılı kontrol tek başına gerçek repo-level leakage olmadığını kanıtlamaz.

Güvenli ve zafiyetli curated örnekler ayrı kayıtlar olarak indekslenir; `context` çıktısında `Secure counterexample` ibaresi güvenli karşı örneği gösterir. Güvenli kod örneği tek başına kanıt değildir: model yine taranan kodun veri akışını ve yetkilendirme kontrollerini değerlendirmelidir.

## 8. Örnek kodda RAG bağlamını ve LLM analizini çalıştırma

Repodaki örnek Python dosyası SQL sorgusuna kullanıcı girdisi ekleme ve komut çalıştırma gibi birden fazla riskli örüntü içerir. Dosya analiz amacıyla kullanılır; **çalıştırmayın**.

Önce LLM'i çağırmadan statik ipuçlarını ve RAG'in getirdiği parçaları görün:

```bash
python -m vulnscan context benchmark/src/python/shop_api.py --lang tr
```

Ardından lokal LLM ile tam tarama yapın:

```bash
python -m vulnscan scan benchmark/src/python/shop_api.py --lang tr
```

Beklenen sonuç: terminalde tarama ilerlemesi; proje kökündeki `reports/` altında Markdown, JSON ve SARIF raporları. Bu klonda doğrulanmış örnek çalıştırma beş bulgu verdi (CWE-89, CWE-639, CWE-78, CWE-502, CWE-918); model sürümü/ayarları değişince bulgular da değişebilir. Sunumda `context` adımında getirilen örnekleri/kaynakları ve `scan` adımında üretilen raporu gösterin. Kod, aracı kullanırken işletim sistemi komutu veya web servisi olarak çalıştırılmaz; tarayıcı kaynak metnini okur.

## 9. Tam veri setini ve tüm RAG koleksiyonlarını hazırlama

CVE bağlamını da eklemek isterseniz tüm veri kaynaklarını indirin:

```bash
python -m vulnscan download
python -m vulnscan build
python -m vulnscan ingest
python -m vulnscan doctor
```

Tam indirme CISA KEV ve NVD verilerini de alır; NVD erişimi yavaş olabilir ve API hız sınırlarına takılabilir. Bu adım birkaç dakika veya daha uzun sürebilir. Tam `doctor` kontrolü, `knowledge`, `code_examples` ve `cves` koleksiyonlarının üçünü de arar. Hızlı başlangıçta sadece ilk iki koleksiyon kurulduysa `doctor` CVE koleksiyonu için uyarı verebilir; RAG'li kod taraması için esas gerekenler `knowledge` ve `code_examples`'tır.

## 10. Sık karşılaşılan sorunlar

- **`Ollama is not reachable`:** Başka terminalde `ollama serve` başlatın; ardından `ollama list` çalıştırın.
- **Model bulunamadı:** `config.toml` içindeki model adının `ollama list` çıktısındaki tag ile aynı olduğuna bakın.
- **Embedding modeli uyuşmuyor:** `config.toml` içindeki `embed_model` indeks kurarken kullanılan modelle aynı olmalı; değiştiyse ilgili koleksiyonları yeniden `ingest` edin.
- **`vector index is empty`:** Önce `download`, sonra `build`, ardından `ingest --only knowledge,code_examples` çalıştırın.
- **Embedding isteğinde Ollama HTTP 500 / `unsupported value: NaN`:** Güncel `ingest` kodu bu hatalı batch'i ikiye bölerek sorunlu kaydı bulur ve tek kayıt için `Title: ... / Content: ...` biçiminde yeniden dener. Başarılı fallback kayıt kimliği indeks manifestindeki `embedding_fallbacks` alanına yazılır. Koleksiyon, tüm kayıtlar için vektörler doğrulanmadan silinmez; başka bir embedding hatası oluşursa önceki koleksiyon korunur. Tek kayıt fallback ile de gömülemiyorsa hata mesajında collection ve kayıt kimliği görünür; Ollama servisi/model etiketi kontrol edilip hata kaydıyla birlikte yeniden denenmelidir. Fallback listesi manifestteyse ingestion başarıyla tamamlanmış ve bu kayıt farklı bir metin düzeniyle embedding almış demektir.
- **Bellek yetersiz/yavaş:** LLM'i 7B'den 3B'ye alın; `config.toml`'ı değiştirip modeli indirin. Embedding modeli ayrı çalıştığı için ilk indeksleme zaman alabilir.
- **İndirme kesiliyor:** İlgili `download --only ...` adımını yeniden çalıştırın. NVD kaynakları opsiyoneldir; temel RAG demo'sunda CWE + OWASP yeterlidir.
- **WSL içinden Windows Ollama kullanımı:** Bu rehber Ubuntu içine kurulan Ollama'yı anlatır. Windows tarafında Ollama zaten çalışıyorsa ikinci servis kurmak yerine `config.toml` içindeki `[ollama] host` değerini erişilebilir Windows Ollama adresine ayarlayın.

## 11. Teslim arşivi hakkında

`rag.zip`, proje kaynaklarını, `README.md`, `LICENSE`, bu tutorial'ı, `RAG_IMPROVEMENT_PLAN.md`, `RAG_IMPROVEMENT_REPORT.md`, `WORK_LOG.md` ve benchmark scriptlerini içermelidir. `.git/`, sanal ortam, ham kaynak indirmeleri, üretilmiş benchmark vakaları/raporları, işlenmiş veri ve ChromaDB indeksi arşive eklenmez; tutorial bu dosyaları yeniden üretme adımlarını verir.

Tutorial komutları örnek bir Ubuntu/WSL kurulumuna yöneliktir. Ekip bilgisayarında uçtan uca denenmeden kurulumun her WSL sürümünde doğrulandığı iddia edilmemelidir. Deneme ortamı ve sonuçları `WORK_LOG.md` içinde tutulur.

Dış güvenlik kaynaklarının lisansları proje kodunun MIT lisansından ayrı olabilir. CWE, OWASP, NVD ve CISA verilerini kullanırken kaynakların lisans/atıf bilgilerini README'de koruyun.

### NIST Juliet Java CWE-89 geliştirme adapter'ı

Bu isteğe bağlı benchmark, NIST SARD Juliet Java 1.1.1 suite #28 arşivini `data/external/JulietJava-1.1.1.zip` konumunda bekler. Arşiv 57 MB olduğundan normal kurulum/indeksleme adımına dahil değildir. Arşivin SHA-256'sı adapter'da doğrulanır; method-flow vakaları ve raporlar `reports/` altında üretilir ve ZIP'e eklenmez. NIST suite sayfası: https://samate.nist.gov/SARD/test-suites/28

```bash
mkdir -p data/external
# Resmi NIST SARD suite #28 arşivini indirip yukarıdaki dosya adına kaydedin.
.venv/bin/python scripts/benchmark_juliet_java.py --split dev --per-group 2 --condition both --output-dir reports
```

Holdout komutu yalnız dev tuning'i tamamlanınca, aday ayarlar sabitlenmişse bir kez çalıştırılmalıdır:

```bash
.venv/bin/python scripts/benchmark_juliet_java.py --split holdout --per-group 2 --condition both --output-dir reports
```

Her Juliet dosyası tek etikete indirgenmez: adapter `bad()` veya `good()` method path'ini reachable helper'larıyla ayrı method-flow vakası olarak çıkarır. Sonuç file/method-flow seviyesindedir; satır localization kanıtı değildir. Bu sentetik suite gerçek repository genellemesini tek başına göstermez. Görülmüş holdout grupları tuning'e geri alınmamalıdır.

## 12. İsteğe bağlı OWASP BenchmarkJava geliştirme deneyi

Bu deney, ana RAG kurulumunun parçası değildir. OWASP BenchmarkJava dosyalarını metin olarak tarar; uygulamayı derlemez veya çalıştırmaz. Dataset GPL-2.0 lisanslı olduğu için `data/external/` altında yerel tutulur; Git commit'ine ve `rag.zip` teslim arşivine eklenmez.

```bash
mkdir -p data/external
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git data/external/BenchmarkJava
git -C data/external/BenchmarkJava checkout cf1a3e951c25e07dee587d5d6f5474f22f81928c
python scripts/benchmark_owasp_java.py --per-class 25 --condition both
```

Komut dört CWE'den (22, 78, 79, 89) sınıf başına 25 açık ve 25 güvenli dosya seçer. `--condition no-rag` ve `--condition rag` koşulları da tek tek çalıştırılabilir. Bu ölçüm dosya seviyesinde expected-results CSV'sine göre skorlanır; doğru satır veya gerçek depolar arası genelleme ölçmez. Raporlar `reports/` altındadır ve büyük model çağrıları nedeniyle uzun sürebilir. Önce küçük smoke koşusu için `--per-class 1 --condition no-rag` kullanın.

## Kaynaklar

- Microsoft, [Install WSL](https://learn.microsoft.com/windows/wsl/install)
- Ollama, [Linux installation](https://ollama.com/download/linux)
- Ollama, [Qwen3 Embedding model](https://ollama.com/library/qwen3-embedding)
- Ollama, [Qwen2.5-Coder model](https://ollama.com/library/qwen2.5-coder)
- Proje komutlarının tam listesi ve mimari: [README.md](README.md)
