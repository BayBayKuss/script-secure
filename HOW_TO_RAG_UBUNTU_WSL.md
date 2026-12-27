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

Önce Ubuntu terminalinde gerekli araçları kurun. Temiz bir Ubuntu kurulumunda ZIP açmak için gereken `unzip` eksik olabilir.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl unzip
```

**Arşivle kurulum.** `rag.zip` dosyasını Windows'ta İndirilenler klasörüne kaydettiyseniz aşağıdaki yoldaki `KULLANICI` kısmını Windows kullanıcı klasörünüzle değiştirin. Linux'ta indirdiyseniz `ZIP="$HOME/Downloads/rag.zip"` kullanabilirsiniz. Arşivde dosyalar doğrudan kök dizindedir. Eski veri veya indeksle karışmaması için yeni bir dizin açın.

```bash
ZIP="/mnt/c/Users/KULLANICI/Downloads/rag.zip"
unzip -tq "$ZIP"
mkdir -p ~/projects
mkdir ~/projects/script-secure && unzip -q "$ZIP" -d ~/projects/script-secure
cd ~/projects/script-secure
ls config.toml requirements.txt demo/shop_api.py
```

Dizin zaten varsa yeni bir ad seçin ve aşağıdaki yollarda da aynı adı kullanın. ZIP yerine Git ile kurmak için yukarıdaki arşiv adımlarını atlayıp teslim sürümünü içeren dalı klonlayın.

```bash
mkdir -p ~/projects
git clone -b furkan/blind-evaluation-demo https://github.com/BayBayKuss/script-secure.git ~/projects/script-secure
cd ~/projects/script-secure
```

Proje kökünde sanal ortam kurun ve bağımlılıkları yükleyin:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -s tests
python scripts/benchmark_manifest.py validate
```

Terminali her yeniden açtığınızda proje klasörüne gidip sanal ortamı etkinleştirin:

```bash
cd ~/projects/script-secure
source .venv/bin/activate
```

## 4. Ollama ve modeller

Ubuntu terminalinde önce `ollama list` ile servisi kontrol edin. Yanıt alırsanız kurulum ve servis başlatma adımlarını atlayın. Komut bulunamazsa [Ollama Linux yükleyicisini](https://ollama.com/download/linux) kullanın.

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Ollama servisi otomatik başlamazsa bir Ubuntu terminalinde şu komutu çalışır halde bırakın:

```bash
ollama serve
```

İkinci Ubuntu terminalinde model dosyalarını alın. Embedding modeli RAG indeksini oluşturur; kod modeli analiz yanıtını üretir:

```bash
ollama pull bge-m3:latest
ollama pull qwen2.5-coder:7b
```

Depodaki `config.toml` bu iki etiketi zaten kullanır. [BGE-M3](https://ollama.com/library/bge-m3) ile [Qwen2.5-Coder](https://ollama.com/library/qwen2.5-coder) etiketlerini aynı Ubuntu terminalinde doğrulayın.

```bash
ollama list
grep -E '^(llm_model|embed_model) =' config.toml
```

`embed_model = "bge-m3:latest"` ve `llm_model = "qwen2.5-coder:7b"` görünmelidir. Bellek yetmezse `ollama pull qwen2.5-coder:3b` çalıştırıp yalnızca `llm_model` değerini `qwen2.5-coder:3b` yapın. Windows ve Ubuntu ayrı Ollama servisleri kullanıyorsa birine indirdiğiniz modeller diğerinin listesinde görünmeyebilir.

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
python -m vulnscan doctor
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

Terminalde kayıt kimliğini, CWE bilgisini ve başlığı inceleyin. Aynı anlamı farklı kelimelerle tarif etmek de ilgili belgeyi buldurabilir; bu, vektör retrieval adımıdır.

Güvenli ve zafiyetli curated örnekler ayrı kayıtlar olarak indekslenir; `context --prompt` ile kaydedilen mesajda `Secure counterexample` ibaresi güvenli karşı örneği gösterir. Güvenli kod örneği tek başına kanıt değildir: model yine taranan kodun veri akışını ve yetkilendirme kontrollerini değerlendirmelidir.

## 8. Örnek kodda RAG bağlamını ve LLM analizini çalıştırma

Etiketsiz `demo/shop_api.py` dosyası SQL sorgusuna kullanıcı girdisi ekleme ve komut çalıştırma gibi birden fazla riskli örüntü içerir. Dosya analiz amacıyla kullanılır; **çalıştırmayın**.

Önce LLM'i çağırmadan statik ipuçlarını ve RAG'in getirdiği parçaları görün:

```bash
python -m vulnscan context demo/shop_api.py --lang tr --prompt
```

`reports/prompt_shop_api.md` içinde **Code under review** bölümünde dosya adı ve satır numaralı etiketsiz kod bulunur. RAG referanslarında ve statik ipuçlarında CWE bilgisi görünmesi normaldir. Ardından yerel LLM ile tarayın.

```bash
python -m vulnscan scan demo/shop_api.py --lang tr
ls reports/scan_*
```

Beklenen sonuç: terminalde tarama ilerlemesi; proje kökündeki `reports/` altında Markdown, JSON ve SARIF raporları. Model sürümü ve ayarları değişince bulgular da değişebilir. Sonuçları geliştirici incelemesinden geçirin. Kod, aracı kullanırken işletim sistemi komutu veya web servisi olarak çalıştırılmaz; tarayıcı kaynak metnini okur.

## 9. İsteğe bağlı CVE koleksiyonu

Önceki adımlardan sonra CVE bağlamını da eklemek isterseniz yalnızca eksik kaynakları indirin. İlk iki koleksiyon aynı modelle hazır olduğu için sadece CVE kayıtlarını indeksleyin.

```bash
python -m vulnscan download --only kev,nvd
python -m vulnscan build
python -m vulnscan ingest --only cves
python -m vulnscan doctor
```

NVD erişimi yavaş olabilir ve API hız sınırlarına takılabilir. `doctor` çıktısında temel kurulum için `knowledge` ve `code_examples` dolu olmalıdır. CVE eklemediyseniz `cves.jsonl` için sıfır kayıt ve `OPTIONAL vector collection cves: 0` normaldir.

## 10. Sık karşılaşılan sorunlar

- **`Ollama is not reachable`:** Başka terminalde `ollama serve` başlatın; ardından `ollama list` çalıştırın.
- **Model bulunamadı:** `config.toml` içindeki model adının `ollama list` çıktısındaki tag ile aynı olduğuna bakın.
- **Embedding modeli uyuşmuyor:** `config.toml` içindeki `embed_model` indeks kurarken kullanılan modelle aynı olmalı; değiştiyse ilgili koleksiyonları yeniden `ingest` edin.
- **`vector index is empty`:** Önce `download`, sonra `build`, ardından `ingest --only knowledge,code_examples` çalıştırın.
- **Embedding isteğinde Ollama HTTP 500 / `unsupported value: NaN`:** Güncel `ingest` kodu bu hatalı batch'i ikiye bölerek sorunlu kaydı bulur ve tek kayıt için `Title: ... / Content: ...` biçiminde yeniden dener. Başarılı fallback kayıt kimliği indeks manifestindeki `embedding_fallbacks` alanına yazılır. Koleksiyon, tüm kayıtlar için vektörler doğrulanmadan silinmez; başka bir embedding hatası oluşursa önceki koleksiyon korunur. Tek kayıt fallback ile de gömülemiyorsa hata mesajında collection ve kayıt kimliği görünür; Ollama servisi/model etiketi kontrol edilip hata kaydıyla birlikte yeniden denenmelidir. Fallback listesi manifestteyse ingestion başarıyla tamamlanmış ve bu kayıt farklı bir metin düzeniyle embedding almış demektir.
- **Bellek yetersiz/yavaş:** LLM'i 7B'den 3B'ye alın; `config.toml`'ı değiştirip modeli indirin. Embedding modeli ayrı çalıştığı için ilk indeksleme zaman alabilir.
- **İndirme kesiliyor:** İlgili `download --only ...` adımını yeniden çalıştırın. NVD kaynakları opsiyoneldir; temel RAG demo'sunda CWE + OWASP yeterlidir.
- **WSL içinden Windows Ollama kullanımı:** Bu rehber Ubuntu içine kurulan Ollama'yı anlatır. Windows tarafında Ollama zaten çalışıyorsa ikinci servis kurmak yerine `config.toml` içindeki `[ollama] host` değerini erişilebilir Windows Ollama adresine ayarlayın.

## 11. Temiz kurulumda gözlenenler

27 Aralık 2026'da arşiv boş bir WSL 2 dizininde Ubuntu 24.04, Python 3.12, ChromaDB 1.5.9 ve Ollama 0.16.1 ile denendi. Çevrim içi kaynaklar güncellendikçe kayıt sayıları değişebilir.

| Kontrol | Gözlem |
|---|---|
| Kurulum | Ubuntu'da `unzip` eksikti. Windows'taki mevcut model listesi WSL'deki servisten farklıydı. Adım 3 ve 4 bu iki durumu kapsar. |
| Doğrulama | `pip check` ve 69 birim testi geçti. Manifest doğrulandı. 14 eski örneğin ilk kaynağı bilinmediği için uyarı alındı. |
| İndeks | 5.724 bilgi kaydı ve 774 kod vektörü yazıldı. 665 kaynak örneğe 109 güvenli karşı örnek eklendi. Bir bilgi kaydında alternatif metin biçimiyle tekrar deneme başarılı oldu. |
| Arama | İki aramanın da ilk sonucu CWE-89 ile ilgiliydi. |
| Demo | İncelenen 89 satırda cevap etiketi yoktu. İlk model yüklemesi yaklaşık 70 saniye sürdü. Altı bulgu içeren JSON, Markdown ve SARIF raporları üretildi. Model hatası veya kırpılan yanıt yoktu. |

Tarama komutunun tamamlanması tek başına geçerli bir rapor alındığını göstermez. JSON raporunda `errors` boş, `truncated_chunks` sıfır olmalıdır. Aşağıdaki kontrol son demo raporunu okur.

```bash
python - <<'PY'
import json
from pathlib import Path

report = max(Path("reports").glob("scan_shop_api.py_*.json"), key=lambda p: p.stat().st_mtime)
data = json.loads(report.read_text(encoding="utf-8"))
assert data["chunks"] > 0 and not data["errors"] and data["truncated_chunks"] == 0
assert all(report.with_suffix(ext).is_file() for ext in (".md", ".sarif"))
print(report, len(data["findings"]), "bulgu")
PY
```

## 12. Lisans ve arşiv içeriği

`rag.zip`, proje kaynaklarını, README'yi, MIT lisansını ve bu çalıştırma rehberini içerir. Model ağırlıkları, ham indirmeler, oluşturulmuş veriler, benchmark sonuçları ve ChromaDB indeksi arşive eklenmez; rehber temel CWE/OWASP bilgisini ve indeksi yerel olarak yeniden oluşturmayı anlatır.

Proje MIT lisanslıdır. CWE, OWASP ve diğer harici kaynaklar kendi lisans ve atıf koşullarına tabidir. Bu rehber, Ubuntu/WSL üzerinde yerel bir kurulum örneği sunar.
