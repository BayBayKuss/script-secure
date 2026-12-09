# VulnScan Ortak Çalışma Kaydı

Bu dosya proje çalışmaları için kronolojik kayıt tutar. Yeni kayıtları sona ekleyin; eski kayıtları silmeyin. Her kayıtta tarih/saat (Europe/Istanbul), iş/karar, değişen dosyalar, çalıştırılan komutlar ve sonuç, açık konular, sonraki adım yer alır.

## 2026-12-07 23:18 — Başlangıç durumu ve ortam incelemesi

- **İş/karar:** GitHub projesi ve teslim dosyaları incelendi; bu ortak kayıt başlatıldı.
- **Durum:** Repo `main` dalında `origin/main` ile aynı commit'te. README'de grup no/üye placeholder'ları var; MIT lisansında hak sahibi placeholder'ı var. `HOW_TO_RAG_UBUNTU_WSL.md` mevcut. `rag.zip` mevcut ve daha önce zip bütünlüğü kontrol edilmiş.
- **Önceden yapılan hazırlık:** Repo bu klasöre `script-secure/` altına klonlandı; tutorial, README teslim bölümü, MIT lisans taslağı ve zip hazırlanmıştı. Henüz GitHub'a push yapılmamıştı.
- **Komutlar/sonuç:** `git status --short --branch` → README değişik, tutorial/LICENSE/rag.zip untracked; `ollama list` → tutorial'ın istediği modeller kurulu değil; `python3 --version` → 3.10.12; `uname -a` → Ubuntu 22.04 yerel kernel, WSL değil; boş disk alanı yaklaşık 20 GB.
- **Doğrulama sınırı:** Bu ortamda tutorial'ı olduğu gibi WSL'de uçtan uca çalıştırmak mümkün değil. Python 3.11+, Ollama modelleri ve gerçek WSL kurulumu yok. Model indirme/kurulum henüz yapılmadı.
- **Açık konular:** Grup numarası/üyeler ve MIT copyright hak sahibi ekipten gelecek. README'deki RTX 3080 benchmark sonuçları bu ortamda yeniden üretilmedi. GitHub push yapılmadı.
- **Sonraki adım:** Eski proje planını mevcut repo gerçeklerine göre güncelle; tutorial/README/MIT/zip ve uygulama akışındaki tutarsızlıkları düzelt; yapılabilen yerel kontrolleri kaydet.

## Kayıt şablonu

### YYYY-MM-DD HH:MM — Kısa başlık

- **İş/karar:**
- **Dosyalar:**
- **Komutlar/sonuç:**
- **Açık konular:**
- **Sonraki adım:**

### 2026-12-07 23:29 — Yerel kapsam ve indeksleme denemesi

- **İş/karar:** Kaynak kodu mevcut dil kapsamı açısından kontrol edildi; plan belgesini depodaki gerçek durumla eşitledim. Python uygulama/backend dili, taranan dillerden ayrı tutuldu. Repo şu an Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go ve Ruby uzantılarını algılıyor; C/C++ mevcut değil. Proje planı kişi bazlı atama içermeyecek şekilde teslim akışına göre yenilendi.
- **Dosyalar:** `../proje_yol_haritasi.md` yeniden yazıldı. `HOW_TO_RAG_UBUNTU_WSL.md` Python 3.10+/tomli ve Ollama embedding hata giderme notu içeriyor. README'de 3.10 yerel hızlı build sayıları ve benchmark'ın yeniden çalıştırılmadığı açıklandı. `requirements.txt` ve `vulnscan/config.py` Python 3.10 TOML uyumluluğunu içeriyor.
- **Komutlar/sonuç:** `.venv` Python 3.10.12 ile oluşturuldu, gereksinimler kuruldu. `python -m vulnscan --help` çalıştı. Önceki kontrol: `python -m unittest discover -s tests` → 18 test başarılı. `download --only cwe,owasp` + `build` → 956 CWE, 5.642 bilgi parçası, 657 kod örneği, 0 CVE (NVD/KEV bu hızlı çalıştırmaya dahil edilmedi).
- **RAG denemesi:** Mevcut `bge-m3:latest` embedding modeliyle geçici config üzerinden ingestion 5.568/5.642 bilgi belgesine ulaştıktan sonra Ollama HTTP 500 `unsupported value: NaN` ile durdu. Bu nedenle tam indeks ve uçtan uca RAG taraması doğrulanmış sayılamaz. Tutorial'ın önerdiği `qwen3-embedding:0.6b` indirmesi bağlantı yavaşlığı nedeniyle 159/639 MB (%25) civarında durduruldu; model tamamlanmadı. Kısmi `vectordb/` gitignore altında kalıyor ve teslim arşivine alınmıyor.
- **Ortam sınırı:** Test ortamı yerel Ubuntu 22.04; gerçek WSL değil. WSL tutorial'ı ekipteki gerçek WSL üzerinde hâlâ denenmeli. README'deki önceden alınmış RTX 3080 benchmark sonuçları bu klonda yeniden üretilmedi.
- **Açık konular:** Grup/üye alanları ve MIT copyright sahibi ekip tarafından doldurulacak. Hoca ile “RAG eğitimi” ifadesinin beklentisi ve C/C++ kapsamı teyit edilecek. GitHub'a push yapılmadı.
- **Sonraki adım:** Çalışma planındaki teslim kontrol listesini takip et; ZIP'i güncel README/tutorial/lisans/kaynak/çalışma kaydıyla üret ve bütünlüğünü kontrol et.

### 2026-12-07 23:29 — README ve teslim arşivi kontrolü

- **İş/karar:** README kurulumunu Ubuntu/WSL tutorial'ına bağladım ve varsayılan modellerin her makinede kurulu olduğu izlenimini kaldırdım. ZIP'e çalışma kaydını ekledim.
- **Dosyalar:** `README.md`, `rag.zip`.
- **Komutlar/sonuç:** ZIP içinde 56 dosya var. `unzip -t` / Python `ZipFile.testzip()` → hata yok. README, LICENSE, tutorial, WORK_LOG ve `vulnscan/ingest.py` arşivde mevcut. `.git`, `.venv`, üretilmiş veri ve vektör indeksi dışarıda.
- **Açık konular:** Arşiv README değişikliğinden hemen önce üretildi; son README değişikliğini de içerecek şekilde yeniden üretip tekrar kontrol etmek gerekiyor. Ayrıca RAG ingestion hâlâ tamamlanmadı.
- **Sonraki adım:** Arşivi son README ile tekrar üret ve doğrula; teslim öncesi gerçek Ubuntu/WSL ve modelle uçtan uca yeniden dene.

### 2026-12-07 23:30 — Son arşiv üretimi

- **İş/karar:** README'nin son kurulum düzeltmesi ve bu kayıt dahil edilerek teslim ZIP'i yeniden üretildi.
- **Dosyalar:** `rag.zip`.
- **Komutlar/sonuç:** `rag.zip` Python zipfile ile yeniden oluşturuldu; bütünlük ve gerekli teslim dosyaları (README, LICENSE, HOW_TO_RAG_UBUNTU_WSL, WORK_LOG, kaynak kod) doğrulandı. Arşivde 56 dosya bulunuyor.
- **Açık konular:** Kullanıcı/ekip alanları hâlâ placeholder; yerel embedding denemesi tamamlanmadı; gerçek WSL'de doğrulama ve GitHub push yapılmadı.
- **Sonraki adım:** Takım eksik README/lisans alanlarını doldurduktan sonra son ZIP'i tekrar üretmeli, yerel WSL adımlarını denemeli ve GitHub teslim bağlantısını paylaşmalı.

### 2026-12-07 23:31 — Windows README komutu düzeltmesi

- **İş/karar:** README'deki PowerShell örnek yolundaki kaçış karakteri düzeltildi.
- **Dosyalar:** `README.md`, `rag.zip`.
- **Komutlar/sonuç:** ZIP güncel dosyalarla yeniden üretilecek; bütünlük kontrolü son adımda tekrarlanacak.
- **Açık konular:** WSL uçtan uca deneme ve gerçek RAG ingest hâlâ bekliyor.
- **Sonraki adım:** Arşiv bütünlüğü kontrolü.

### 2026-12-07 23:32 — Ingestion tekrar davranışı düzeltildi

- **İş/karar:** `vulnscan/ingest.py` kontrolünde seçilen koleksiyonun her ingestion başında `recreate` edildiği doğrulandı. Tutorial'daki NaN hata maddesini buna göre düzelttim: aynı `ingest` komutunu tekrar çalıştırmak koleksiyonu sıfırdan kurar.
- **Dosyalar:** `HOW_TO_RAG_UBUNTU_WSL.md`, `WORK_LOG.md`, `rag.zip`.
- **Komutlar/sonuç:** ZIP güncel tutorial ve kayıtla yeniden üretildi; bütünlük ile teslim dosyalarının varlığı kontrol edildi.
- **Açık konular:** Embedding HTTP 500 hatasının kök nedeni belirlenmedi ve Qwen modeli bu ortamda tamamlanmadı.
- **Sonraki adım:** Ubuntu/WSL'de Ollama embedding modeliyle RAG ingest'i ve örnek taramayı uçtan uca doğrula.

### 2026-12-07 23:59 — Kurulu küçük modeller ve kısmi RAG pilotu

- **İş/karar:** Kullanıcı sorusu üzerine bilgisayarda zaten kurulu modellerle küçük bir ön benchmark yapıldı; 7B+ model indirilmedi. Geçici `/tmp/vulnscan-local-test.toml` kullanıldı (`llm_model=phi4-mini:3.8b-q4_K_M`, `embed_model=bge-m3:latest`); proje varsayılan config'i değiştirilmedi.
- **RAG durumu:** BGE-M3 ile 657/657 code_examples embedding'i başarıyla tamamlandı. Knowledge koleksiyonu 5.568/5.642 kayıt; aynı embedding'le SQLi sorgusu doğru CWE-89/OWASP Query Parameterization sonuçlarını getirdi. Code-example sorgusu SQLi için Java JDBC, JPQL ve JavaScript örneklerini ilk üç sonuçta gösterdi. CVE koleksiyonu boş (0 kayıt). `doctor` knowledge ve code_examples koleksiyonlarını gördü.
- **Ön benchmark:** `bench --only python/` yalnızca iki dosya (shop_api.py ve notes_api_safe.py), toplam 6 etiketli açık üzerinde çalıştı; tüm koşularda hints açık.
  - `phi4-mini:3.8b-q4_K_M --no-rag`: precision 0.00, recall 0.00, F1 0.00; TP 0, FP 8, FN 6; 33.4 sn.
  - `qwen3:1.7b --no-rag`: precision 0.50, recall 0.67, F1 0.57; TP 4, FP 4, FN 2; 29.1 sn.
  - `qwen3:1.7b` RAG+hints: precision 0.38, recall 0.50, F1 0.43; TP 3, FP 5, FN 3; 34.9 sn.
  - `qwen3:0.6b --no-rag`: precision 0.25, recall 0.33, F1 0.29; TP 2, FP 6, FN 4; 18.5 sn.
- **Yorum/sınırlama:** Bu iki dosyalık mini pilot model seçimi veya RAG etkisi hakkında genelleme yapmaya yetmez; küçük modeldeki tek RAG koşusu bu örneklerde skoru düşürdü. RAG bağlamı yine de retrieval ile bulundu. Daha büyük ve code-specific bir 7B adayla aynı kapsamı tekrar ölçmek ve daha sonra bütün benchmark dillerini çalıştırmak gerekir.
- **Dosyalar/çıktılar:** Benchmark raporları `reports/` altında oluşturuldu; gitignore nedeniyle teslim ZIP'ine alınmıyor. `rag.zip` güncel WORK_LOG ile yenilendi.
- **Açık konular:** Qwen embedding modeli kurulu değil; BGE-M3 denemesi knowledge koleksiyonunda NaN hatasına uğramıştı. 7B aday henüz indirilmedi. WSL testi, C/C++ kapsam teyidi, grup/üye ve copyright alanları açık.
- **Sonraki adım:** Kaynak kod odaklı, 7B sınırındaki Qwen2.5-Coder modelini (Ollama kataloğundaki 7B varyantı yaklaşık 4.7 GB) aday olarak test edin; indirmeden önce diskteki 19 GB boş alanı ve %95 kullanım oranını göz önünde bulundurun. Aynı iki Python dosyasında önce no-RAG/hints, sonra RAG+hints çalıştırıp sonra tüm 7 dil benchmark'ına geçin.

### 2026-12-08 00:02 — Disk alanı salt okunur envanteri

- **İş/karar:** 7B model indirmesi öncesi disk kullanımı incelendi. Kullanıcı açıkça hiçbir şeyin silinmemesini istedi; yalnızca listeleme yapıldı, dosya/cache temizliği veya model indirmesi yapılmadı.
- **Komutlar/sonuç:** `df -h / /home/muhammed` → 366 GB disk, 329 GB kullanım, 19 GB boş (%95). `du` ve `find` ile en büyük klasör/dosyalar listelendi. Büyük alan adayları: pip ve rattler cache'leri (yaklaşık 11 GB + 11 GB), VS Code C/C++ browse DB (7.8 GB), NVIDIA SDK/indirilenleri (24 GB + 12 GB), Android SDK/emülatör verileri (21 GB + yaklaşık 9.4 GB), Hugging Face cache (6.6 GB), Gradle cache/wrapper (8.1 GB), Chrome profili/cache (8.5 GB).
- **Açık konular:** Cache temizliği paketleri/modelleri tekrar indirmeyi gerektirebilir; NVIDIA/Android/emülatör/profil verisi silinmesi kullanıcı verisini veya geliştirme ortamını etkileyebilir. Hiçbiri otomatik olarak silinebilir kabul edilmedi.
- **Sonraki adım:** Kullanıcı adayları görüp hangilerinin temizlenebileceğine karar versin; karar verilmeden hiçbir silme işlemi yapma.

### 2026-12-08 00:05 — Android alanı temizleme isteği ve engel

- **İş/karar:** Kullanıcı Android SDK/emülatör alanını silmemi istedi. Hedefleri inceleyince `~/Android/Sdk` 21 GB (NDK 16 GB, system-images 2.4 GB) ve `~/.android/avd` 9.4 GB görüldü. Android süreçleri çalışmıyordu. Toplu silme komutu otomatik güvenlik denetimi tarafından reddedildi; dosyaların hiçbirine dokunulmadı ve bu denetim atlatılmadı.
- **Araç kontrolü:** SDK altında `sdkmanager`/`avdmanager` bulunmadı; Android Studio snap kurulu. Kullanıcı verisi ve emülatör durumunun kaybolmaması için alternatif yıkıcı komut çalıştırılmadı.
- **Bölüm düzeni:** `lsblk` salt okunur çıktısı Windows NTFS bölümünü (`nvme0n1p3`, 557.2 GB), aradaki Windows Recovery bölümünü (`p4`, 1 GB) ve Linux ext4 root bölümünü (`p5`, 372.7 GB) gösterdi. Bölüm boyutlarına dokunulmadı.
- **Açık konular:** Android SDK/AVD temizliği Android Studio/Device Manager arayüzünden kullanıcı tarafından yapılabilir; Windows C: bölümündeki boş alan bilinmiyor. C:'yi küçültüp Linux root'u genişletmek aradaki Recovery bölümünü taşımayı gerektirebilir.
- **Sonraki adım:** Android SDK paketlerini ve Medium_Phone AVD'sini Android Studio'nun SDK Manager/Device Manager ekranlarından kaldır; Windows bölümünü küçültmeden önce yedek al ve bölüm düzeni için dikkatli, çevrimdışı GParted planı kullan.

### 2026-12-08 02:17 — Qwen2.5-Coder 7B indirildi ve pilot karşılaştırma yapıldı

- **İş/karar:** Kullanıcı onayıyla `qwen2.5-coder:7b` indirildi ve mevcut iki Python benchmark dosyasında aynı modelin RAG kapalı/açık koşuları çalıştırıldı. Repo `config.toml` değiştirilmedi; testte geçici `/tmp/vulnscan-qwen7b-pilot.toml` kullanıldı: BGE-M3 embedding, `num_ctx=8192`, `num_predict=2048`, `think=false`. Bu ayarlar uzun model yanıt süresini sınırlamak için pilot içindir.
- **Model:** `qwen2.5-coder:7b`, Ollama ID `dae161e27b0e`, model boyutu 4.7 GB. İndirme tamamlandı. Disk boş alanı model öncesi 19 GB iken son kontrolde 16 GB (disk kullanımı %96).
- **Veri ve indeks:** Benchmark Python filtresi iki dosya ve 6 etiketli açıktan oluşuyor. BGE-M3 ile knowledge 5.568/5.642, code_examples 657/657; CVE indeksi 0. RAG bağlamı retrieval ile başarıyla geldi.
- **Sonuç — RAG kapalı + hints:** Precision 0.44, recall 0.67, F1 0.53; TP 4, FP 5, FN 2; location recall 0.83; süre 320.7 sn.
- **Sonuç — RAG açık + hints:** Precision 0.80, recall 0.67, F1 0.73; TP 4, FP 1, FN 2; location recall 0.83; güvenli dosyalarda FP 0; retrieval 20 sn; toplam süre 448.2 sn.
- **Yorum/sınırlama:** Bu küçük Python pilotunda RAG yanlış alarmları azalttı, recall aynı kaldı; ancak 2 dosya/6 etiket model veya RAG başarısı hakkında genelleme için yeterli değil. Model taraması yavaş: bu ayarlarda iki Python dosyasının koşuları 5.3 ve 7.5 dakika sürdü. Tüm 14 dosyalı çok dilli benchmark belirgin şekilde daha uzun sürebilir. README'deki önceki RTX 3080 süreleri bu donanımı temsil etmiyor.
- **Raporlar:** `reports/bench_qwen2.5-coder-7b_hints_20261208-020946.json` ve `reports/bench_qwen2.5-coder-7b_rag-hints_20261208-021717.json`; reports gitignore altında ve ZIP'e alınmıyor.
- **Diğer deneme:** Qwen3 1.7B ile tüm benchmark komutu başlatıldı, fakat kullanıcı araya girip model indirme önceliğini belirttiği sırada koşu kesildi; tam benchmark sonucu yok.
- **Açık konular:** Qwen3 embedding modeli yerine BGE-M3 kullanıldı; knowledge indeksinin 74 kaydı eksik. C/C++ kapsamı, WSL uçtan uca doğrulaması ve teslim metadata alanları bekliyor.
- **Sonraki adım:** İndeksleme hatasını çöz veya tam knowledge indeksini çalışan embedding modeliyle oluştur; ardından 7B pilotunu diğer dil benchmark dosyalarında ölç. Sonuçları küçük örneklem sınırıyla raporla.

### 2026-12-08 13:38 — Gece to-do listesi teknik doğrulaması tamamlandı

- **İş/karar:** Kullanıcının istediği gece çalışma listesi tamamlandı. Qwen2.5-Coder 7B ve BGE-M3 ile tüm knowledge ve code_examples koleksiyonları indekslendi; retrieval/context doğrulandı; tam 14 dosyalı, 47 etiketli çok dilli benchmark RAG kapalı ve açık olarak tamamlandı.
- **İndeks:** Geçici `/tmp/vulnscan-local-test.toml` ile `ingest --only knowledge` başarılı: `knowledge=5642`, `code_examples=657`; BGE-M3 embedding. `doctor` iki koleksiyonu dolu gösterdi; `cves` boş (0 kayıt), çünkü NVD/KEV indirilmedi. SQLite sayımı da koleksiyon bazında doğrulandı.
- **Retrieval/context:** SQL injection sorgusu CWE-89/OWASP SQL Injection Prevention; shell komutu sorgusu CWE-78/OWASP OS Command Injection Defense; path traversal sorgusu CWE-26/path traversal kayıtları getirdi. `context benchmark/src/python/shop_api.py --lang tr` beş statik ipucu, Python kod örnekleri, ilgili CWE/OWASP kaynakları ve 11.284 karakterlik prompt bağlamı gösterdi.
- **Test:** `python -m unittest discover -s tests` → 18 test başarılı. `git diff --check` → temiz.
- **Tam benchmark ayarları:** `qwen2.5-coder:7b`; temp config `embed_model=bge-m3:latest`, `num_ctx=8192`, `num_predict=2048`, `think=false`, `seed=42`; hints açık; toplam 14 dosya/47 etiket, yedi hedef dil. Repo varsayılan `config.toml` değiştirilmedi.
- **No-RAG sonucu:** 1.497,7 sn; TP 28, FP 19, FN 19; precision=0,596, recall=0,596, F1=0,596; location recall=0,66; güvenli dosyada FP=18; hata/truncation yok. Rapor: `reports/bench_qwen2.5-coder-7b_hints_20261208-034554.json`.
- **RAG+hints sonucu:** 2.991,7 sn; TP 31, FP 14, FN 16; precision=0,689, recall=0,660, F1=0,674; location recall=0,766; güvenli dosyada FP=11; retrieval toplam 2:43; hata/truncation yok. Rapor: `reports/bench_qwen2.5-coder-7b_rag-hints_20261208-043552.json`.
- **Yorum/sınır:** Bu benchmark setinde RAG koşusu 5 daha az yanlış alarm, 3 daha çok doğru bulgu verdi; süre yaklaşık iki katına çıktı. Sonuç yalnızca bu 47 etiketli örnek ve bu tek model/ayar için geçerlidir; dış depolar veya genel başarı için kanıt değildir.
- **Dosyalar:** README'ye doğrulanmış yerel benchmark tablosu, koşul/ayarlar ve rapor adları eklendi. `WORK_LOG.md` güncellendi; `rag.zip` README ve kayıt dosyasının güncel kopyalarıyla yeniden üretildi.
- **Açık konular:** C/C++ desteği yok; C/C++ kapsam teyidi, WSL'de uçtan uca tekrar, grup/üye ve lisans hak sahibi placeholder'ları, CVE verisi/indeksi ve GitHub push henüz yapılmadı. Kullanıcı Android dosyalarının silinmesini istemiş olsa da otomatik güvenlik denetimi `rm -rf` komutunu reddetmişti; hiçbir dosya silinmedi.
- **Sonraki adım:** Grup/üye/hak sahibi bilgilerini teslimden önce doldurun; WSL'de tutorial'ı tekrarlayın; bu belirsiz kalan teslim konularını ve Android temizliğini tamamlayın. GitHub'a henüz push yapılmadı.

## 2026-12-08 — RAG kalite ve hız iyileştirme turu

- Kullanıcı isteği: altı adımlı RAG iyileştirme planını uygulamak ve her adım sonunda bulguları raporlamak.
- Mevcut RAG benchmark raporunun retrieval içeriği, 14 dosyalık benchmark etiketleriyle dosya/CWE ailesi bazında karşılaştırıldı. Açık içeren dosyalarda getirilen 28 örneğin 27'si dosyadaki etiketli CWE ailelerinden biriyle eşleşti (dosya bazında kaba ölçü); güvenli dosyalarda da dört örnek döndü. Bu metrik satır bazında ilişki kanıtlamaz.
- Veri kümesi denetimi: 14 dosya, 7 dil (her dilde bir güvenli ve bir güvenlik açıkları içeren dosya), 47 açık etiketi, 19 CWE. CWE dağılımı 1–7 örnek arasında dengesiz.
- `scripts/benchmark_retrieval.py` eklendi. Etiketli satır çevresinde dense/BM25/RRF retrieval'ı Recall@1/3/5 ve MRR ile karşılaştırır; analiz LLM'ini çağırmaz.
- İlk RAG iyileştirmeleri: code-example sorguları en fazla üç ayrı riskli bölge + chunk sorgusuyla sınırlandırıldı; dense sorgular Chroma'ya toplu gönderiliyor; benzer örnek seçiminde hedef dile öncelik veriliyor; knowledge bağlamı `top_k_knowledge` toplam sınırıyla kapatılıyor; OWASP sorguları bir istekte getiriliyor.
- Benchmark raporuna retrieval süresi, prompt token toplamı ve bağlam karakterleri eklendi. Skorlama kodu CWE başına yanlış pozitif sayısını da raporlayacak.
- Doğrulama: değişen Python dosyaları `py_compile` ile derlendi, `git diff --check` temiz.
- No-RAG tekrarı tamamlandı: aynı Qwen 7B ayarları ve 14/47 etiket ile F1 yine 0,596 (TP/FP/FN 28/19/19), konum recall 0,66; süre 1.719,8 sn (önceki koşu 1.497,7 sn). Kalite metrikleri tam eşleşti, süre ortam/CPU yüküne duyarlı. Rapor `reports/bench_qwen2.5-coder-7b_hints_20261208-143535.json` (gitignore nedeniyle yerel).
- Retrieval-only (47 sorgu) ilk karşılaştırma: BM25 R@1/3/5 0,702/0,830/0,872, MRR 0,775; dense 0,574/0,745/0,787, MRR 0,670; eşit RRF 0,617/0,830/0,872, MRR 0,729. BM25 ağırlığı 2x olan hibrit 0,681/0,830/0,872, MRR 0,766; 4x varyant 0,681/0,830/0,872, MRR 0,763. Bu nedenle uygulama RRF'de dense kanallara toplam 1, BM25'e 2 ağırlık veriyor; saf BM25 hâlâ ilk sıralamada az farkla daha iyi. Arama ve vektör sorgusu 0,28–0,30 sn; embedding 32,13 sn ilk soğuk koşuda, 6,28 sn ısınmış koşuda. JSON raporları gitignore nedeniyle `reports/retrieval_*.json` altında yerel.
- İlk iyileştirilmiş RAG tam benchmarkı: TP/FP/FN 34/18/13, F1 0,687, location recall 0,787, safe-file FP 17, süre 369,6 sn; retrieval/LLM 6,0/363,6 sn; prompt 47.703 token, bağlam 102.672 karakter. Ara sürümde güvenli dosya FP artınca context kaynakları tekrar denetlendi.
- Son RAG bağlam filtresi: ipucusuz chunk'ta kod örneği araması yok; yalnız CWE ipuçlarıyla eşleşen örnekler ekleniyor, boş örnek kotası doldurulmuyor. Ruby ipucusuz güvenli örneğinde context çıktısı 0 kod örneği doğrulandı.
- İlk tam tarama çıktısında per-CWE skor özetinin yanlış varsayılanı (`fp` anahtarı eksik) bulundu; `defaultdict` yapısı düzeltildi ve sentetik TP/FP/CWE skorlaması + tablo yazdırma smoke kontrolü geçti. Bu nedenle ilk tarama JSON üretmedi; düzeltilmiş sürümde aynı benchmark tekrarlandı.
- Son RAG benchmarkı (14 dosya/47 etiket): TP/FP/FN 35/14/12, precision 0,714, recall 0,745, F1 0,729; location recall 0,809; safe-file FP 13; süre 351 sn; retrieval 8,1 sn, LLM 342,9 sn; prompt 45.273 token, bağlam 92.935 karakter; 14 chunk, truncation/error yok. Rapor `reports/bench_qwen2.5-coder-7b_rag-hints_20261208-152339.json` (gitignore nedeniyle yerel).
- Sonucun no-RAG tekrarına göre TP +7 / FP -5 / FN -7, F1 +0,133; ilk RAG koşusuna göre F1 +0,055 ve safe-file FP +2. Eski koşuyla zaman kıyaslamasında GPU kullanımı farklı, ham süre doğrudan hızlanma oranı değildir.
- Dil kırılımında recall: C# 0,83; Go 0,71; Java 0,67; JavaScript 0,57; PHP 0,88; Python 0,67; Ruby 0,86. CWE-639 beş etiketin beşini de kaçırdı; CWE-22 beş TP yanında beş FP üretti. Tam kırılım `RAG_IMPROVEMENT_REPORT.md` içinde.
- Doğrulama: `python -m unittest discover -s tests -v` → 18 test başarılı; değişen Python dosyaları `py_compile` ile derlendi, `git diff --check` temiz. Tutorial'a retrieval benchmark kullanımı eklendi.

## 2026-12-08 — GPU varsayılanını doğrulama

- `TP` doğru eşleşen açık bulgusu; `FP` yanlış alarm; `FN` kaçırılan etiketli açık. 14 dosyadaki 47 etiket, 47 bağımsız test programı değildir: yalnızca 7 zafiyetli dosyaya kümelenmiştir; bu nedenle sonuçlar demo/ilk karşılaştırma için yararlı, genelleme için yetersizdir.
- Depo `config.toml`'ı daha önce bu klonda kurulu olmayan Gemma 12B + Qwen embedding'i seçiyordu ve yerel BGE indeks manifestiyle uyuşmuyordu. Varsayılan, kurulu `qwen2.5-coder:7b` + indeksle eşleşen `bge-m3:latest`, 8192 context, 2048 max output ve think=false olarak düzeltildi.
- `python -m vulnscan doctor`: analiz modeli ve embedding modeli kurulu; knowledge/code_examples indeks sayıları ve BGE manifesti eşleşiyor. CVE koleksiyonu boş ve temel tarama için opsiyonel. Doctor komutunun bunu hata saydığı görüldü; `OPTIONAL` durumuna çekildi ve artık core RAG hazırken exit 0 veriyor.
- GPU doğrulaması: no-RAG benchmark sırasında `ollama ps` Qwen için `100% GPU`; `nvidia-smi` yaklaşık 5,1 GB / 8 GB. RAG araması sırasında hem Qwen hem BGE `100% GPU`; VRAM yaklaşık 6,0 GB / 8 GB. GPU'da özel ayar gerekmedi; Ollama otomatik offload ediyor.
- Varsayılan config ile no-RAG GPU benchmark: 254,4 sn; TP/FP/FN 30/14/17; F1 0,659; safe-file FP 13; prompt 24.087 token.
- Varsayılan config ile RAG GPU tekrar benchmark: 291,1 sn; TP/FP/FN 35/14/12; F1 0,729; safe-file FP 13; retrieval/LLM 7,2/283,8 sn; prompt 45.273 token; 14 chunk; truncation/error yok. Önceki RAG GPU çalışması aynı TP/FP/FN değerlerini verdi (351 sn), kalite sayımları tekrarlandı.
- Paired GPU karşılaştırması: RAG +5 TP, aynı toplam FP, -5 FN; F1 +0,070; yaklaşık 36,7 sn daha yavaş. Prompt yaklaşık 88% büyüdü. Bu tek pair kesin istatistik değildir; sonuçları doğrulamak için 3–5 tekrar ve bağımsız geniş test seti gerekir.
- README ve RAG raporuna GPU doğrulaması, yeni default config ve CPU/GPU ölçüm ayrımı eklendi. Sonraki çalışma önerileri: daha büyük dosya/depo bazlı holdout; safe counterexample indeksleme; CWE-639 ve CWE-22 odaklı veriyi/hintleri geliştirme; dev setinde retrieval parametrelerini seçip holdout'u ayarlara dokunmadan ölçme; her koşulu en az üç GPU tekrarıyla raporlama.
- Değişiklik sonrası kontrol: `python -m vulnscan doctor` exit 0; 18 unit test, py_compile ve `git diff --check` geçti. `rag.zip` config, CLI ve güncel raporlarla tekrar paketlenip doğrulanacak.

## 2026-12-08 — RAG veri ayrımı, güvenli örnekler ve GPU paired benchmark

- Benchmark seti 14 dosya / 47 etiketli açıktan 30 dosya / 55 etikete genişletildi. `benchmark/splits.json` dosya bazında 20 dev dosyası (50 açık etiketi, 10 güvenli) ve 10 holdout dosyası (5 açık etiketi, 5 güvenli) tanımlıyor. `bench --split dev|holdout|all` ve retrieval benchmark scriptindeki `--split` eklendi.
- 8 yeni eşleşmiş güvenli/açık dosya çifti eklendi: dev'de Python IDOR, Python path traversal ve Java SQL enjeksiyonu; holdout'ta JavaScript IDOR, Java path traversal, JavaScript XSS, C# IDOR ve PHP SQL enjeksiyonu. Her çift ayrı güvenli ve zafiyetli dosyadır.
- Curated 108 güvenli `fixed_code` örneği ayrı `safe` belge olarak vektör indekse eklendi; `code_examples` sayısı 657 → 765. Güvenli/açık belge türü metadata ve LLM bağlam başlığında açıkça belirtiliyor. İndeksleme GPU'da yaklaşık 10 sn sürdü.
- Retrieval tuning yalnızca 50 dev sorgusunda yapıldı. BM25 4x RRF dev MRR'sini 2x ayarına göre 0,714'ten 0,738'e, Recall@1'i 0,620'den 0,660'a çıkardı. Uygulama ağırlığı güncellendi. Beş holdout sorgusunda BM25/hibrit Recall@3 1,000; örneklem çok küçük olduğu için tuning kararı olarak kullanılmadı.
- CWE-639 için Python/JavaScript/Java'da nesne kimliği lookup'ı sahiplik/tenant kontrolü için statik ipucu üretir; ipucu tek başına bulgu sayılmaz. Parametreli normal Python sorgu testi ve ownership filtreli sorgu testi eklendi.
- İlk dev bağlam deneyi tekil ve farklı varsayılan sıcaklıklarda olduğundan yeterli değildi. Ardından aynı seed/model/GPU/`temperature=0.0` ile kontrollü profiller karşılaştırıldı: 4/4/14.000 → TP/FP/FN 39/15/11, F1 0,750, context 118.854 chars, 54.790 token; 2/2/9.000 → 39/10/11, F1 0,788, context 63.960 chars, 42.363 token. Recall 0,780 korundu; bağlam %46 ve prompt tokenı %23 azaldı. Bu nedenle final default 2/2/9.000, temperature=0.0 oldu.
- İlk eski-profilli üç holdout pair'inde RAG F1 ortalaması 0,652, no-RAG 0,756 idi; bunlar tuning öncesi pilot sonuçlarıdır.
- Seçilen final profilde holdout üzerinde Qwen 7B + BGE-M3 + hints ile üç eşleşmiş seed (42/43/44) RAG/no-RAG GPU çalışması tamamlandı. İki koşul da her tekrarda TP/FP/FN 4/1/1, precision/recall/F1 0,800 verdi. No-RAG ortalama süre 27,5 sn (pop varyans 0,082 sn²), RAG 33,7 sn (0,202 sn²); RAG kaliteyi düşürmedi fakat 6,2 sn ekledi. Her koşuda C# CWE-639 kaçtı. Holdout sadece 5 etiket ve daha önce eski profil için incelendiğinden bağımsız kör final test değildir; daha büyük yeni holdout gerekir.
- GPU kontrolü: scan sırasında `ollama ps` Qwen/BGE `100% GPU`, RTX 4060 Laptop VRAM yaklaşık 6/8 GB. Sistem CPU'ya sabitli değil; GPU offload otomatik çalışıyor.
- Docs: README split komutları ve güncel kapsam; WSL tutorial retrieval+end-to-end split komutları; `RAG_IMPROVEMENT_REPORT.md` ölçüm, sınırlama ve sonraki işleri içeriyor.
- Doğrulama: 23 unit test başarılı; `doctor` exit 0, embedding model/manifest eşleşiyor, `code_examples=765`. Config/rapor değişikliklerinden sonra `rag.zip` yeniden üretildi ve `unzip -t` hatasız tamamlandı.

## 2026-12-08 — Yeni holdout v2, C# IDOR ve sunum akışı

- Split yenilendi: önceki v1 dosyaları dev'de (30 dosya, 55 açık etiketi, 15 güvenli); taze holdout v2'de 25 açık/güvenli çift (50 dosya), CWE-22/78/79/89/639 başına 5 ayrı açık örneği var. Toplam 80 dosya, 80 zafiyet etiketi, 40 güvenli dosya ve 7 dil. Yeni holdout çiftleri repo kaynaklı değil, kontrollü yazılmış fixture kodlarıdır; gerçek depo genellemesi için sonraki aşamada başka depolardan veri gerekir.
- C# IDOR inceleme ipucu `FindAsync(id)` / `FindById(id)` eklendi. Güvenli sahiplik filtreli lambda için ipucu üretilmediğine dair unit test yazıldı. Dev taraması `--split dev --only csharp/idor_`: 2 dosya/1 etiket, TP/FP/FN=1/0/0.
- Retrieval v2 (dev 55 sorgu): BM25 R@1/3/5 0,709/0,836/0,836 MRR 0,772; RRF BM25 4x 0,691/0,800/0,836 MRR 0,761. Bu nedenle dev'de seçilen 4x ağırlık korundu. Holdout v2 (25 sorgu): BM25 MRR 0,864; RRF 4x MRR 0,799. Holdout'a bakarak parametre değiştirilmedi.
- Yeni holdout v2 üzerinde final config ile üç eşleşmiş GPU tekrarı (seed42/43/44) tamamlandı. RAG her tekrarda 23/8/2 (TP/FP/FN), F1 0,821, recall 0,920 verdi; no-RAG 24/6/1, F1 0,873, recall 0,960 verdi. Ortalama süre RAG 208,2 sn (pop sd 10,2, varyans 104,20 sn²), no-RAG 168,2 sn (sd 3,2, varyans 10,50 sn²). RAG toplam FP'yi +2, FN'yi +1 artırdı, yaklaşık 40 sn daha yavaştı. CWE-639 recall RAG 3/5, no-RAG 4/5; Go IDOR iki koşulda, PHP IDOR RAG koşulunda kaçtı. Holdout'a göre kural değiştirilmedi; ileride bu diller için yeni dev örnekleriyle çalışılmalı. Tam çıktılar ignored `reports/` altında.
- Demo doğrulandı: `context benchmark/src/python/shop_api.py --lang tr` güvenli/açıklı retrieval örnekleri ve CWE bilgisini verdi; `scan ...` 5 bulgu üretti ve Markdown/JSON/SARIF raporu yazdı. Kaynak kod çalıştırılmadı.
- Geliştirme kontrolleri: 24 unit test başarılı. Split testleri 50 holdout dosya, 25 safe dosya ve her hedef CWE için 5 etiket doğruluyor.
- README, HOW_TO tutorial, RAG raporu ve bu çalışma kaydı yeni split ve gerçek ölçümle güncellendi; `rag.zip` ve GitHub push son teslim adımında yenilenecek.

## 2026-12-08 — Hata analizi ve prompt adayı değerlendirmesi

- Önceki holdout v2 raporlarındaki yanlış pozitif/negatifler dosya bazında sınıflandırıldı: güvenli allow-list/parametrik sorgu/framework kontrollerini atlama; güvenli komut argümanlarını riskli sayma; IDOR'u CWE-601 olarak sınıflandırma veya CWE-639'u kaçırma.
- Yalnızca geliştirme setindeki `python/` alt kümesinden (6 dosya, 8 açık etiketi) çıkan bulgularla bir prompt adayı denendi. Kaynak-sink akışını ve route içi kontrolleri doğrulamadan, riskli API adına bakarak bulgu üretmeme talimatı eklendi.
- Dev alt kümesi sonuçları: eski prompt no-RAG 6/3/2 (TP/FP/FN), F1 0,71; eski prompt RAG 6/4/2, F1 0,67; yeni aday no-RAG 5/1/3, F1 0,71; yeni aday RAG 6/1/2, F1 0,80. Bu küçük Python alt kümesinde RAG yanlış alarmları azaldı, fakat sonuç geniş başarı kanıtı değildir.
- Yeni prompt holdout'a göre ayarlanmadan sabitlendi; ardından aynı holdout v2 üzerinde üç seed eşleşmiş GPU çifti çalıştırıldı. Yeni aday no-RAG her seed'de 21/4/4, F1 0,840; RAG 23/9/2, F1 0,807 verdi. Ortalama süre sırasıyla 136,5 ± 3,0 sn ve 203,4 ± 6,2 sn; güvenli-dosya FP 2 ve 7; prompt tokenı 41.211 ve 71.085 oldu. Her iki model de GPU'da; hata/truncation yok.
- Aday prompt dev'de RAG kazancı gösterse de holdout'ta önceki prompt profilinden daha kötü F1 ve daha çok yanlış alarm üretti. Bu nedenle aday prompt geri alındı, uygulamada eski prompt korundu. Yeni holdout aynı setin önceden incelenmiş olması nedeniyle kör/bağımsız final test sayılmaz; bu sınırlama rapora eklendi.
- Sonraki doğru deney: yeni prompt varyasyonlarını holdout'tan bağımsız, daha çeşitli dev örneklerinde seçmek; final kararı yeni gerçek depo/proje kaynaklı, önceden görülmemiş test setinde bir kez ölçmek. Mevcut RAG bağlamı fazla token ve safe-file FP ürettiğinden context seçimi ve safe/vulnerable örnek eşleştirmesi dev'de ayrı ablation gerektiriyor.
- Kalan teslim işleri: test/doctor kontrolleri, güncel raporların ve çalışma kaydının `rag.zip` içine alınması, ZIP bütünlüğü ve git diff kontrolü.
- Tamamlama doğrulaması: 24 unit test geçti; `vulnscan doctor` OK (Ollama/model/index eşleşmeleri doğrulandı); güncel `rag.zip` 126 takipli proje dosyası içeriyor, zorunlu README/LICENSE/rapor/prompt dosyaları mevcut, `testzip` hatasız. Raporlar ve test kontrolleri ZIP'e konmadı; yerel generated benchmark JSON'ları `.gitignore` nedeniyle arşiv dışında. `git diff --check` temiz.

## 2026-12-08 — RAG geliştirme yol haritası

- Kullanıcının isteği üzerine mevcut RAG/dev/holdout durumuna dayalı, sıralı ve ölçülebilir iyileştirme planı hazırlandı.
- Plan; source-group leakage korumalı veri büyütme, vulnerable-safe eşleştirmesi, retrieval trace ve retrieval-only metrikleri, kontrollü ablation, context/token maliyeti, bağımsız holdout, lisans/provenance ve mevcut 7 dil ile C/C++ ek kapsam ayrımını içeriyor.
- Dış veri adayları OWASP Benchmark (Java/Python, GPL-2.0 lisans uyarısı) ve NIST Juliet (C/C++/Java, NIST sayfasında public domain; sentetik micro-fixture sınırlaması) olarak resmî kaynaklarla not edildi.
- Dosyalar: `RAG_IMPROVEMENT_PLAN.md`, README bağlantısı ve bu kayıt. RAG planı henüz uygulanmış bir kod değişikliği değildir; her fazın kabul kapıları tanımlandı.

## 2026-12-08 — RAG iyileştirme planı uygulama turu

- Kullanıcı, önceki kapsamlı RAG planını uygulamamızı istedi. Öncelik veri/split güvenilirliği, gözlemlenebilir retrieval, eşleşmiş RAG/no-RAG ölçümü ve context seçimidir; fine-tuning veya model büyütme bu aşamanın hedefi değildir.
- `scripts/benchmark_manifest.py` ile 80 fixture için JSONL manifest ve validator eklendi. Şema, marker, dosya hash'i, split, pair ve exact/normalized cross-split duplicate kontrolü var. Validator 30 dev dosyası (55 etiket, 15 safe) ve 50 holdout dosyası (25 etiket, 25 safe) sayımını doğruluyor. Sonraki turda 50 holdout v2 dosyası metadata bakımından elle gözden geçirildi; 30 legacy dev dosyası hâlâ köken/source-group incelemesi bekliyor.
- Validator'ın bulduğu exact kopya (dev JavaScript XSS ve holdout v2 JavaScript XSS) farklı route/HTML akışı kullanan dev fixture ile değiştirildi; etiket ve örnek sayısı korundu.
- Benchmark JSON raporlarına commit/dirty bilgisi, config/corpus/manifest hash'leri, split, dil ve CWE dağılımları eklendi. `--retrieval-trace` CLI seçeneği ve scanner'da chunk başına retrieval trace eklendi; dense/BM25/fused sıralar, seçilen örnekler/knowledge ve retrieval süresi kaydediliyor.
- `paired` mevcut örnek stratejisi varsayılan kaldı; `safe_only` yalnız deneysel seçenek. `python/notes_api_safe.py` tek dosya tanılamasında no-RAG 0 FP, paired RAG 3 FP, safe-only 3 FP üretti. `top_k=6` de aynı dosyada FP'yi azaltmadı. Tam Python dev'de safe-only TP/FP/FN=6/6/2, F1=0,60; eski paired RAG aynı alt kümede 6/4/2, F1=0,667; no-RAG 6/3/2, F1=0,706. Dolayısıyla safe-only varsayılan yapılmadı.
- OWASP BenchmarkJava 1.2 için yerel, dosya-seviyesi adapter eklendi: `scripts/benchmark_owasp_java.py`. Harici GPL-2.0 dataset `.gitignore` ile Git ve ZIP dışında tutuluyor; README/tutorial lisans ve sample/komut uyarılarını belirtiyor. Adapter 4 CWE'den dengeli sample alıyor ve `rag`, `no-rag`, `both` koşullarını destekliyor. 1-per-class no-RAG smoke koşusu çalıştı (8 dosya; TP/FP/FN=3/3/1, F1=0,60). 25-per-class/200 dosyalık ölçüm, uzun model çağrıları nedeniyle rapor oluşturmadan sonlandırıldı; bu yarım koşudan sonuç çıkarılmadı. Sınıf başına 5 (40 dosya) eşleşmiş pilot tamamlandı. No-RAG: TP/FP/FN=16/18/4, precision=0,471, recall=0,800, F1=0,593, safe-file FP=17, 291,5 sn, 62.484 prompt tokenı. RAG: TP/FP/FN=14/16/6, precision=0,467, recall=0,700, F1=0,560, safe-file FP=15, 225,9 sn, 81.562 token, 81.447 context karakteri. Fark: RAG iki FP azalttı fakat iki TP kaybetti, FN +2, F1 -0,033; CWE-22'de 2 TP kaybı, CWE-79'da 1 FP azalması, CWE-78/89 aynı. Hata/truncation yok. Süre tek koşu olduğundan hız kıyası sayılmaz. Sonuç ve metodolojik sınırlar `RAG_IMPROVEMENT_REPORT.md` §11'e eklendi; 5'er örnekli/dosya-seviyesi geliştirme pilotu genelleme veya satır bulma iddiası değildir.
- Doğrulama: manifest validator geçti; 28 unit test, compileall ve `git diff --check` başarılı. `vulnscan doctor` Ollama, Qwen 7B, BGE-M3 ve 5.642 knowledge / 765 code-example indeks kayıtlarını doğruladı; CVE koleksiyonu boş (bu proje taramasında opsiyonel). OWASP 40-vaka pilotu tamamlandı; README/tutorial ve çalışma kaydı güncellendi, `rag.zip` yeniden üretildi ve harici dataset/rapor/indeks/sanal ortam içermediği doğrulandı.
- Henüz tamamlanmamış plan çıktıları: 100 bağımsız çiftlik geniş dev seti, metadata/provenance insan incelemesi, 50-query integrated retrieval relevance seti, source-group dışlamalı retrieval ablation, tam dev üzerinde sistematik tek-değişkenli ablation ve bağımsız upstream holdout. Bu nedenle RAG iyileşti veya plan tamamlandı iddiası yok.
- Son paketleme: README, HOW_TO, RAG planı/raporu, çalışma kaydı, manifest, validator ve OWASP adapter dahil edilerek `rag.zip` yeniden üretildi. Arşiv içeriğinde `data/external/`, `reports/`, `.venv/` veya `vectordb/` bulunmaması ve ZIP bütünlüğü ayrıca doğrulandı.

## 2026-12-08 — Holdout v2 metadata incelemesi

- `benchmark/src/*/holdout_v2/` altındaki 50 dosya (25 vulnerable/safe çift) kod metni üzerinden CWE marker'ı, HTTP source, sink, mitigation/safe control, language/framework API ipucu ve pair membership bakımından elle gözden geçirildi.
- Beş CWE için source/sink/mitigation metadata'sı her finding'e yazıldı; safe dosyalara eşleşen hedef CWE ve gösterilen kontrol `safe_counterexample` olarak eklendi. Framework bilgisi API'den çıkarım olduğunda açıkça `inferred` olarak belirtildi.
- Bu sentetik fixture'ların `4291d90` commit'inde eklendiği doğrulandı. Manifestte provenance `team_authored_synthetic_fixture`, lisans `MIT (repository license; synthetic fixture)` ve source group `synthetic-pair:<pair id>` olarak kaydedildi. Bu source group doğrulaması sadece aynı holdout pair'ini doğrular; legacy dev ile farklı upstream repo'ya dayalı bağımsızlık iddiası değildir.
- `scripts/benchmark_manifest.py generate` artık bu reviewed metadata'yı tekrar üretir; `validate` marker satırlarını metadata'dan ayrı kıyaslar, reviewed finding/safe control alanlarının dolu olmasını denetler ve unverified eski dev kayıtlarını ayrıca uyarır. Manifest sonucu 50/80 reviewed; 30 eski dev fixture source-group/provenance incelemesi bekliyor.
- Bu inceleme sonrası 29 unit test ve manifest validator geçti; source-group uyarısı artık kalan 30 legacy dev kaydını doğru gösteriyor. Güncellenen manifest/validator/docs/ZIP için son paketleme ve yeni commit/push bekliyor.

## 2026-12-08 — İpuçusuz retrieval kaynaklı gürültü

- OWASP CWE-22 alt kümesinde 10 dosyalık RAG trace incelendi. Hiçbir dosyada statik hint yoktu; code-example query/fused sonuç/örnek seçimi boş kaldı. Buna rağmen knowledge semantic fallback'i CWE-79 XSS referansı (ilk örnek similarity 0,655) gibi konuyla ilişkisiz belgeleri seçti. İpuçusuz source snippet için Java code-example top hit'leri CWE-565/642 idi; CWE-22'ye uygun değildi.
- Tek değişkenli `top_k_knowledge=0` RAG koşusunda seçili 10 CWE-22 dosyası TP/FP/FN=3/3/2, F1=0,545 verdi; 40 dosya no-RAG pilotunun CWE-22 hücresi de 3/3/2'ydi. Default-RAG tekrarları 2/2/3 ve önceki tam pilotta 1/2/4 çıktı; sabit decoding'e rağmen bu subset'te çıktı sayımları değişti. Bu nedenle küçük bir tekrar farkından iyileşme iddiası yapılmadı.
- `rag.knowledge_without_hints=false` default eklendi. Hint yokken genel semantic security knowledge eklenmiyor; trace `suppressed_no_cwe_hint` kaydediyor. Hint yokken code examples da hâlâ alınmıyor; daha güvenli query/confidence stratejisi ayrı deney gerektiriyor.
- Yeni manifest metadata'sı için testte `case_group` simetrisi açığa çıktı: `server_safe.js` eşlenmişken base `server.js` eşlenmiyordu. Pair algılama iki taraftan da güvenli/vulnerable suffix araştıracak şekilde düzeltildi; validator yalnız CWE eşleşmiş v2 çiftlerini değil tüm gerçek pair gruplarını doğruluyor.
- Şu anki değişiklik sonrası 30 unit test geçti; validator holdout v2 metadata'sını ve split eşleşmesini doğruladı, 30 eski dev kaynağı için uyarı kaldı. Varsayılan no-hint politikasının 40 dosyalık tam RAG koşusu tamamlandı: no-RAG ile aynı TP/FP/FN=16/18/4 ve F1=0,593; per-CWE sayımların tümü aynı. Trace 30 no-hint chunk'ta bağlamın bastırıldığını, 10 hint'li chunk'ta retrieval yapıldığını doğruladı. RAG toplam prompt tokenı 70.568, context 36.741 karakter; no-RAG 62.484 token.
- Bu koşu sürerken `java-path` hint regex'inin `new java.io.FileInputStream(...)` fully-qualified biçimini kaçırdığı bulundu. Pattern package öneklerini tanıyacak şekilde genişletildi; birim test geçti ve OWASP `BenchmarkTest00001.java` CWE-22 hint'i veriyor. 40 dosyalık koşu değişiklikten önce başladığı için bu yeni Java hint'i o raporda değerlendirilmedi; şimdi aynı beş vuln/beş safe CWE-22 örneğinde `both` targeted eşleşmiş koşu başlatıldı.

## 2026-12-08 — CWE-22 retrieval teşhisi ve pair fallback

- Güncel Java fully-qualified path hint'i ile OWASP'tan aynı 10 CWE-22 dosyasında eşleşmiş no-RAG/RAG pilotu: her iki koşul TP/FP/FN=5/4/0, F1=0,714, safe-file FP=4 verdi. İlk RAG context CWE-22 summary yanında generic CWE-79 XSS dokümanı ekliyordu; `knowledge_semantic_fallback=false` ile yalnızca CWE-22 summary kaldı. Bu 10 dosyada metrik değişmedi, prompt context 31.571'den 27.147 karaktere indi.
- Fusion çoğu chunk'ta vulnerable CWE-23 örneğini buluyor ama aynı family safe örneğini ilk sıralarda bulamıyordu. `Retriever._paired_example` fallback'i eklendi: bir taraf seçilip diğer taraf yoksa indeks içinde önce aynı dilde, sonra çapraz dilde exact-CWE/family safe-vulnerable counterpart arıyor. Trace metadata'sı vulnerable kayıtların JSON'unda olmayan `example_kind` bilgisini indeks metadata'sından normalize ediyor.
- Pair fallback'li aynı 10 vaka koşusu yine TP/FP/FN=5/4/0, F1=0,714 çıktı; RAG 23.468 token / 31.701 context karakteri kullandı. Trace yedi hint'li chunk'ın tamamına vulnerable Java örneği ile `java-file-traversal:safe` karşı örneğini ekledi; üç hintsiz chunk context almadı. Safe pairing doğru şekilde görünür oldu ama modelin 4 safe FP kararını değiştirmedi.
- Tam güncel 40-dosya eşleşmiş OWASP koşusu tamamlandı. RAG ve no-RAG TP/FP/FN=18/19/2, precision=0,4865, recall=0,900, F1=0,6316 ve safe-file FP=18 verdi. Her CWE hücresi de aynıydı: CWE-22 5/4/0, CWE-78 5/5/0, CWE-79 3/5/2, CWE-89 5/5/0. RAG 76.539 token / 66.506 context karakteri / 312,0 sn; no-RAG 62.852 token / 0 context / 234,5 sn kullandı. RAG farkı 0 TP/FP/FN, +13.687 token ve tek koşuda +77,5 sn'dir; tek ölçümden hız sonucu çıkarılmamalı. Her iki raporda hata ve truncation yoktur.
- RAG trace 40 chunk'ın 17'sinde hint ve safe/vulnerable örnek çifti, 17'sinde knowledge bağlamı, kalan 23'ünde ipucu olmadığı için bağlam bastırıldığını gösteriyor. Böylece pair fallback'in seçim kapsamı doğrulandı fakat uçtan uca skor değişmedi. `RAG_IMPROVEMENT_REPORT.md` §11, `RAG_IMPROVEMENT_PLAN.md`, README bu tam sonuçla güncellendi. Bu yalnız tek upstream Java geliştirme pilotudur; bağımsız holdout veya başka dil genellemesi değildir.
- Sonraki doğrulama/paketleme adımı: tüm testler, manifest doğrulaması, derleme ve diff kontrolü; ardından kaynaklardan `rag.zip` yeniden üretilecek, içeriği incelenecek ve değişiklikler açıklayıcı commit ile push edilecek.

## 2026-12-09 — Safe/vulnerable retrieval değerlendirmesi

- `scripts/benchmark_retrieval.py` safe fixture sorgularını `--include-safe-pairs` ile ekleyebiliyor; safe hedef CWE'yi manifest counterexample metadata'sından, legacy çiftlerde ise paired vulnerable kayıttan alıyor. Ölçüm aynı CWE ailesi, exact CWE ve beklenen `example_kind` (safe/vulnerable) metriklerini; 4x-BM25 RRF için dil/CWE kırılımını ayrı veriyor.
- 25 vuln + 25 safe holdout sorgusunda (BGE-M3, top-k 10) target-kind Recall@1: dense 0,46; BM25 0,68; RRF 0,52; BM25-2x RRF 0,62; BM25-4x RRF 0,62. Aynı CWE-family Recall@1 sırasıyla 0,70 / 0,82 / 0,74 / 0,76 / 0,76. Bu metadata proxy'si olup human relevance judgement değildir; holdout önceki ölçümlerden bilindiği için konfigürasyon değiştirilmedi.
- `RAG_IMPROVEMENT_REPORT.md` §12, plan ve WSL tutorial yeni metrik/komut ve sınırlarıyla güncellendi. Arşiv bu değişikliklerden sonra yeniden üretilecek.
- Dev'de aynı araçla 63 sorgu (55 vulnerable, 8 paired-safe) çalıştırıldı. Hedef örnek türü R@1: BM25 0,667, 4x RRF 0,635; R@3: BM25 0,810, 4x RRF 0,778; family MRR: 0,801 ve 0,784. Sonuç tam tarama RAG başarısı değildir ve metadata proxy'sine dayanır. Ranker değiştirilmedi; sonraki deney full dev paired scan'de integrated kalite ve context maliyetini ölçmelidir.
- Ranking ağırlıkları config'e açıldı (varsayılan 0,5 language dense / 0,5 global dense / 4 BM25 korunuyor). Aynı 30 dev dosyasında no-RAG 42/15/13, F1 0,750; default RRF RAG 46/12/9, F1 0,814; BM25-only ana ranking RAG yine 46/12/9, F1 0,814 verdi. Safe-file FP 12'den 9'a düştü. RAG yaklaşık +14,7K prompt tokenı kullandı; context 66,6K karakter. BM25-only ölçümündeki tek koşu 35 sn daha kısa olsa da tekrar yok, bu yüzden hız iddiası yok. Ranking profili değiştirilmedi; metadata proxy'sinde görünen retrieve farkı uçtan uca bulgu sayımına yansımadı.
- Bu üç koşu uncommitted retrieval-metric/config-weight kodu mevcutken çalıştı; raporlardaki `git_tracked_tree_dirty=true` bunu belirtir. Ham model raporları `reports/` ignore altında durur. Sonraki iş: bu bulguların raporlanması, test/ZIP ve commit; sonra dev relevance manual labels, source-group review ve tekrarlı ablation.

## 2026-12-09 — Legacy dev provenance incelemesi

- 30 dev dosyasının Git geçmişi topluca kontrol edildi. 16 dosya, sekiz vulnerable/safe pair olarak `153d988480bbb18bfc736e5415c6618260c56a3f` takım commit'inde eklenmiş; source group `synthetic-pair:<pair>` ve MIT repo lisans/provenance kaydı oluşturuldu.
- Kalan 14 dosya başlangıç commit'inde `bd1bc746e683c9b1913346b6897df34dbc93bb55` eklendi. Commit author alanı `unknown`, dosyalarda dış upstream URL/template bilgisi yok. Manifest bunu açıkça kaydediyor; dış köken veya source group uydurulmadığı için `source_group_verified=false` kaldı.
- Manifest generator provenance review durumunu holdout ve dev için yeniden üretiyor. Validator uyarıları ayrıştırıldı: 30 dev dosyası code-flow metadata review bekliyor; 14 ilk-commit dosyası source group doğrulamasından yoksun. Provenance belgesi 80/80 kayıt için Git veya bilinmeyen köken olarak incelendi.
- Sekiz commit-traced dev safe/vulnerable pair'in kodu tek tek incelendi ve CWE-22/79/89/639 için source, sink, kontrol ve framework metadata'sı manifest generator'a eklendi. Bunlar `reviewed` oldu; kalan code-flow review sayısı 14.
- İlk commit'teki diğer 14 dosya da CWE marker'ları ve source/sink akışlarıyla tek tek incelendi. C#/Go/Java/JavaScript/PHP/Python/Ruby güvenli karşı örnekleri ile vulnerability fixture'ları yedi mantıksal case group'a eşlendi; çoklu güvenlik kontrolleri için `safe_counterexamples[]` manifest alanı eklendi. Python shop example'da CWE-22 marker'ı olmadığı için bu CWE safe target listesine yazılmadı; marker/ground truth uydurulmadı. Artık code-flow metadata review 80/80; provenance unknown nedeniyle 14 initial fixture source group doğrulanamıyor.
- Retrieval query generator çoklu safe CWE metadata'sından her biri için query üretiyor. Tam dev 109-query metadata-proxy denemesi: BM25 target-kind R@1/3=0,450/0,624 ve MRR=0,590; 4x RRF=0,422/0,587 ve MRR=0,577. BM25 farkı küçük ve manual relevance labels yok; full taramada iki profil aynı RAG skorunu verdiğinden varsayılan değişmedi.

## 2026-12-09 — İnsan relevance incelemesi hazırlığı

- 50 dengeli dev sorgusu (25 vulnerable, 25 safe; CWE-22/78/79/89/639) için dense, BM25 ve 4x RRF sonuçlarının birleşimi oluşturuldu. Örnekleme yalnız dev split'ini kullanıyor.
- `scripts/prepare_retrieval_judgements.py` kodlu aday önizlemesini ignore edilen `reports/retrieval_judgements_dev_candidates.jsonl` dosyasına, 0–3 mekanizma alaka puanı ve safe/vulnerable tür eşleşmesi alanları bulunan kodsuz şablonu `reports/retrieval_judgements_dev_sheet.jsonl` dosyasına yazar. Şablonda 361 aday bulunuyor; tüm puanlar boş ve `review_status=pending`.
- 50 sorgunun yalnız 8'inde source group doğrulanmış. Aynı dosya/pair ve bilinen kaynak grubu dışlama raporu, etiketler gözden geçirilip kaynak eşleşmeleri kontrol edilmeden tamamlanmış sayılmayacak. Bu tur retrieval benchmark sonucunu değiştirmedi ve relevance iyileşmesi iddia etmiyor.
- `RAG_IMPROVEMENT_PLAN.md`'ye bu anotasyon turu, completion gate ve küçük benchmark için büyütme karar yolu eklendi. `RAG_IMPROVEMENT_REPORT.md`'de eski 30-fixture provenance cümlesi doğrulanmış 14 unknown-source-group kaydına göre düzeltildi.
- Üretilen code-preview ve annotation sheet `reports/` altında ignore edilir; üçüncü taraf kod adayları teslim arşivine eklenmez. `.venv/bin/python -m unittest discover -s tests` ile 37 test geçti. Puanlama komutu boş etiket dosyasında 722 eksik label alanını sayıp beklenen şekilde durdu; henüz skor raporu yok.
- Anotasyon şablonu iki puanlayıcı ve uzlaştırılmış etiket alanlarını destekleyecek şekilde genişletildi. `scripts/score_retrieval_judgements.py` pooled top-5 aday havuzundan hit@k, MRR, nDCG, safe/vulnerable tür eşleşmesi ve Cohen kappa hesaplar; eksik etiketlerde varsayılan olarak çalışmayı reddeder ve korpus genelinde recall iddiası üretmez. Skorlayıcı için birim testi eklendi; çıktılar henüz boş puanlar nedeniyle üretilemez.
- Tam doğrulama: 37 test geçti; `compileall` ve `git diff --check` temiz. Boş judgement sheet ile skorlayıcı 722 eksik alanı sayıp beklenen biçimde durdu. `rag.zip` yeniden üretildi (132 dosya); zip bütünlüğü geçti, gerekli `data/curated/` kaynakları dahil, harici/üretilmiş data, `reports/`, indeks ve sanal ortam hariç.
- İki kişinin JSONL'i elle düzenleme yükünü azaltmak için `scripts/build_retrieval_review_ui.py` eklendi. Yerel HTML sayfası query/candidate kod akışını gösterir, reviewer_1/reviewer_2 puanlarını tarayıcıda saklar, JSONL içe/dışa aktarır ve uzlaştırılmış puanları ayrı toplar. Kod içeren HTML yalnızca ignore edilen `reports/retrieval_review.html` konumuna yazılır. Tek dosyadaki script enjeksiyonuna karşı JSON `<` karakterleri escape edilir; bu davranış için test eklendi.
- Son doğrulama: 38 test geçti; compileall ve diff check temiz. UI lokal olarak üretildi, ancak iki kişi henüz etiket girmediği için relevance skorlaması hâlâ beklemede.
- Tarayıcıda ilk yükleme kontrolü JavaScript sözdizimi hatasını ortaya çıkardı; düzeltildi. Üretilen inline script `node --check` ile geçti ve Chrome headless DOM çıktısında ilk sorgu, aday kodu ve puanlama kontrolleri render edildi. Bu nedenle UI doğrulaması yalnız Python birim testine dayanmıyor.

## 2026-12-09 — 200-vaka OWASP ve RAG context ablation'ı

- OWASP BenchmarkJava 1.2'nin revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c` sürümünden 4 CWE x 25 vulnerable + 25 safe = 200 aynı Java dosyasında eşleşmiş no-RAG ve paired-RAG taraması tamamlandı. Qwen2.5-Coder 7B ve BGE-M3 `ollama ps` ile %100 GPU offload olarak doğrulandı. 0 analiz hatası/truncation oldu.
- No-RAG: TP/FP/FN=79/75/21, F1=0,622, safe-file FP=67/100, 327.201 prompt tokenı, 1.125,8 sn. Paired RAG: 83/78/17, F1=0,636, safe-file FP=72/100, 391.162 token, 311.357 context karakteri, 1.221,9 sn. Artış +4 TP, +3 FP, -4 FN, +0,014 F1; CWE-22/78/79 hücreleri aynı, fark yalnız CWE-89'da.
- Aynı 25+25 CWE-89 dosyada safe-only=25/25/0, F1 0,6667, 25 safe-file FP; examples-only (`top_k_knowledge=0`) da aynı; knowledge-only (`top_k_examples=0`) 23/23/2, F1 0,6479, 23 safe-file FP verdi. Paired RAG'e source-to-sink yönergesi eklemek ve `source` alanını şemada zorunlu yapmak sonuç sayılarını değiştirmedi. Source zorunlu profilde 50 finding'in tümünde `source` doldu, fakat safe false positive'ler devam etti.
- `source` alanı varsayılan model çıktılarında 161/161 finding için boştu. Koda göre filtreleme simülasyonu hiçbir finding bırakmayıp tüm recall'ı sildi; bu post-filter kullanılmadı. Beş yeni SQLi safe-file false positive'in incelenen kodlarında model, mevcut input akışının sabit/korunan dallarda kesildiğini gözden kaçırdı.
- 50-vaka paired/safe-only/examples-only/knowledge-only ve prompt/schema profillerinin yerel JSON raporları ile 200 dosya trace'i `reports/` altında; GPL-2.0 veri, trace ve ham rapor Git/ZIP'e alınmaz. RRF veya pair-selection varsayılanı değiştirilmedi; retrieval relevance puanlaması hâlâ insan incelemesi bekliyor.
- Bu adımda grounding prompt ve source zorunluluğu için config/schema desteği eklendi; tam unit test paketi 40 testle geçti. Sonraki adım: report/plan güncel tut, ZIP'i yenile ve sadece yeniden üretilebilir kaynakları push et.
- OWASP adapter'i gelecek ölçümlerde merged config hash, proje commit/dirty durumu ve sabit örnek manifesti hash'ini otomatik raporlayacak şekilde genişletildi. 200-vaka ölçümünün gerçekleştiği commit/config/sample hash'i `RAG_IMPROVEMENT_REPORT.md`'ye geçmiş ölçüm kaydı olarak eklendi.

## 2026-12-09 — Java SQLi retrieval korpus deneyi

- CWE-89 retrieval trace'inde tek bir JDBC safe/vulnerable çiftin tekrarlandığı görüldü. Java curated korpusa sabit guard koşulunda request değerinin erişilemez kaldığı safe karşı-örnek ve eşleşmiş vulnerable branch örneği eklendi. Build sonrası 109 curated pair / 767 embedded code-example kaydı oluştu; index yeniden kuruldu.
- Trace, `java-jdbc-sqli-constant-guard` çiftinin SQLi vakalarında üst sıralara geldiğini doğruladı.
- Aynı 50 OWASP CWE-89 dev vakasında paired-RAG tekrarlandı: 22/20/3 TP/FP/FN, F1 0,6567, safe-file FP 20/25. Önceki paired-RAG 25/25/0, F1 0,6667 ve 25 safe FP; no-RAG 21/22/4, F1 0,6176 ve 20 safe FP idi.
- Vaka bazında beş safe yanlış alarm temizlendi, üç vulnerable doğru alarm kaybedildi. Bu nedenle örnek çeşitliliği / precision-recall tradeoff'u olarak raporlandı; varsayılan retrieval seçimi değiştirilmedi ve genel iyileşme iddiası yapılmadı.
- Sonraki kabul kapısı plana eklendi: güncel index ile eşleşmiş 200-file tekrar, vaka gerekçesi incelemesi ve bağımsız source-group SQLi ölçümü.

## 2026-12-09 — Guard çifti 200-vaka kabul ölçümü

- Guard çifti ekli güncel index ile 200 dosyalık paired-RAG benchmark GPU'da tamamlandı (993,9 sn; 397.058 prompt tokenı; 339.009 context karakteri).
- Sabit vaka manifest hash'i önceki no-RAG/RAG koşularıyla aynıdır: `c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691`; upstream revision aynı `cf1a3e951c25e07dee587d5d6f5474f22f81928c`.
- Güncel RAG 80/73/20 TP/FP/FN, F1 0,6324, safe-file FP 67 verdi. Önceki paired-RAG 83/78/17, F1 0,6360, safe-file FP 72; no-RAG 79/75/21, F1 0,6220, safe-file FP 67 idi.
- Sadece sekiz CWE-89 dosyası değişti: beş safe false positive kaldırıldı ve üç vulnerable true positive kaybedildi. Diğer CWE metrikleri aynı kaldı.
- Karar: aday örneklemenin varsayılanı değiştirmesine yetecek kanıt yok. Rapor ve plan, vaka bazında uzman incelemesi ile bağımsız source-group doğrulamasını sonraki kapı olarak belirtiyor.


## 2026-12-09 — Top-k ablation ve korpus adayını geri alma

- Yeni guard çiftiyle aynı 50 SQLi vakasında `top_k_examples=4` denendi. Sonuç top-2 ile aynı: 22/20/3, F1 0,6567, safe-file FP 20. Prompt tokenı 954 ve context 4.506 karakter arttı; üç kaçırılan vulnerable vaka geri gelmedi.
- Aday, 200-vaka paired-RAG F1'ini 0,6360'tan 0,6324'e indirdi ve üç önceki true positive'i kaybettirdi. Beş safe FP azaldı; ancak güvenlik tarayıcısı için recall kaybı kabul edilmedi.
- Bu nedenle örnek `data/curated/java.yaml` ana korpusundan çıkarıldı; deney sonuçları ve vaka listeleri RAG raporunda saklandı. Yerel vektör indeksi ana curated veriden yeniden kurulacak.

- Aday çift çıkarıldıktan sonra veri yeniden işlendi ve yalnız code-example index'i yeniden kuruldu: 108 curated pair / 765 embedded örnek. `vulnscan doctor` Ollama, modeller, JSONL sayımları ve iki Chroma koleksiyonunu doğruladı.
- Geri dönüş kontrolü: aynı 50 CWE-89 dosyasında paired-RAG tekrar 25/25/0, F1 0,6667 ve 25 safe-file FP verdi; önceki baseline ile aynı. Bu, candidate'ın recall düşüren etkisinin ana index'ten kaldırıldığını doğrular; safe FP halen açık iyileştirme konusudur.
- Top-k=4 ablation rapora eklendi: aynı 22/20/3 ve F1 0,6567, fakat +954 prompt tokenı ve +4.506 context karakteri; FN'ler geri kazanılmadı.

## 2026-12-09 — 400 dosyalık eşleşmiş OWASP değerlendirmesi

- Dört CWE × iki etiket hücresinde 50'şer dosya ile 400 vaka seçildi; aynı manifest üzerinde no-RAG ve paired-RAG GPU koşuları tamamlandı. Benchmark toplam yaklaşık 66 dk sürdü.
- Manifest SHA-256 `650b1e58cd942d5a0be6e7c41884b598fcfbc7eddf6de3549676ee4e892f0a46`; upstream dataset revision ve proje/config hash'leri raporda kayıtlı; her iki koşu aynı 400 vaka, aynı model ve aynı config'i kullandı.
- no-RAG 158/165/42, F1 0,6042, safe-file FP 142/200; RAG 162/159/38, F1 0,6219, safe-file FP 147/200. F1 +0,0177 ve TP +4 olurken güvenli dosya yanlış alarmı +5 oldu. CWE-89'da 3 ek TP ve 5 safe-file FP artışı; diğer hücrelerin çoğu sabit kaldı.
- Dokuz dosyanın sınıflandırması değişti: dört vulnerable miss RAG ile bulundu, beş safe dosyada yeni SQLi alarmı çıktı. 88 CWE-89 ipuçlu chunk'ın hepsine aynı JDBC safe/vuln pair seçildi.
- Karar: varsayılan retrieval profili değişmedi. Geniş örneklem RAG F1/recall kazanımını destekliyor fakat güvenli-dosya yanlış alarmlarını artırıyor; veriler tek GPL BenchmarkJava kaynağından geliştirme ölçümü, bağımsız holdout değil. Next gate: pooled relevance sheet'teki 361 adayı insan reviewers'ın değerlendirmesi ve source-group ayrımlı yeni holdout.

## 2026-12-09 — SQL grounding ve Juliet-derived safe constant deneyi

- Aynı 100 CWE-89 OWASP vakasında daha ayrıntılı PreparedStatement/source-to-sink prompt yönergesi denendi: 50/49/0, F1 0,6711, safe-file FP49. Default RAG 50/48/0, F1 0,6757, safe-file FP48. Bir false positive giderip iki yeni safe alarm yarattığı için prompt adayı reddedildi.
- NIST SARD Juliet Java 1.1.1 suite #28 resmî sayfasından indirildi; 57 MB arşivin SHA-256'sı `d49fa8086bbaa395df2ab912b948929e13b4317950fbcb648e973ca70aab2e68` ile eşleşti. Arşiv gitignored `data/external/` altında kalıyor. NIST suite public-domain ve 23.957 Java vakası/113 CWE içeriyor; kaynak suite bütünüyle ingest edilmedi.
- Juliet CWE89 baseline pattern'den esinlenen kısa trusted-constant vs request-controlled pair curated Java YAML'a eklendi, build/ingest tamamlandı: 109 curated pair, 767 indexed example. Aynı 100 case ID'li CWE89 cohort'ta 50/46/0, F1 0,6849 ve 46 safe-file FP verdi. Eski RAG'e göre TP/FN aynı, iki safe FP azaldı (BenchmarkTest00592, BenchmarkTest02089); aynı sample'da yeni safe alarm yok.
- Trace: 88 SQLi hinted chunk'ta aday çift 83 kez, eski JDBC çift 42 kez seçildi. Aday pair aynı OWASP dev setine göre ayarlanmış olduğundan independent holdout doğrulaması olmadan genel iddia yapılmayacak.

## 2026-12-09 — Juliet adapter source-group keşfi

- NIST Juliet Java suite #28 içinde CWE-89 klasöründe 3.722 Java dosyası bulundu. Yaygın adlandırma 60 source/sink template prefix'i verir; ek suffix/variant biçimleri ayrıca envanterlenmelidir.
- Test dosyaları çoğunlukla aynı class içinde vulnerable `bad()` ve safe `good()`/helper method'ları içerir. Bir dosyayı tek ground-truth etiketiyle tutmak karışık positive/negative akışları sayar; gelecekteki adapter bad/good path'leri method/helper call graph'ıyla ayırmalı ve tüm aynı template varyantlarını split boyunca tek group altında kilitlemelidir.
- Bu aşamada Juliet ham arşivi yerel/external olarak doğrulandı; tam benchmark adapter ve independent template-heldout ölçümü sonraki plandadır.

## 2026-12-09 — Juliet template-group holdout ölçümü ve RAG iyileştirme sırası

- `scripts/benchmark_juliet_java.py` eklendi. NIST SARD arşivini yerel SHA doğrulamasıyla okur, bad/good method-flow'ları reachable helper'larıyla ayırır, yorum ve etiket sızıntısını temizler, aynı 60 template grubunu deterministik biçimde 47 dev / 13 holdout olarak böler. Arşiv ve generated Java vakaları Git/teslim ZIP'ine dahil edilmez.
- Aynı 52 vaka (26 vulnerable, 26 safe), manifest SHA `7d4aab1b60fb242753a747a2b74797d43fd9a76d3fd6fb1a2b78dfd93ca3f388`, config SHA `97a0065cf2f215587e1304b6308157dc6032b2abfa4d3c803bd62be8ba88d8ee`: no-RAG TP/FP/FN 26/63/0, F1 0,4522; RAG 26/61/0, F1 0,4602. RAG iki false finding azalttı, ancak safe-file alarmı 26/26 olarak kaldı. Token maliyeti +68.208 (+20,6%), süre +78,7 sn oldu.
- Dört case'in finding sayısı değişti: iki güvenli case'de birer finding azaldı, bir güvenli case'de bir arttı, bir vulnerable case'de bir arttı. Hiçbir safe case temiz hale gelmedi. Bu 13 template grupluk sentetik subset bağımsız gerçek-repo başarısı değildir; holdout artık tuning için kullanılmayacak.
- RAG iyileştirme planı ve rapor, OWASP 400-vaka bulgusu ile bu Juliet ölçümünü birleştirerek güncellendi. Öncelik: retrieval trace + çift kör human relevance judgement, safe-flow hata taksonomisi, yalnız dev'de en fazla iki kontrollü ablation, ardından yeni source-group holdout. Default ayar/model değiştirilmedi.
- Çalıştırılan işlem veri benchmarkıdır; test suite eklenmedi veya çalıştırılmadı. Paketleme, doküman/doğrulama ve Git durumu sonraki adımlardır.

## 2026-12-09 — Juliet dev baseline ve RAG context ablation'ları

- 47 dev template grubundan birer vulnerable/safe method-flow (94 vaka) aynı manifest ve generated-source hash'leriyle no-RAG ve paired-RAG tarandı. No-RAG ve RAG iki koşulda da TP/FP/FN=47/54/0, F1=0,6351 ve safe-file FP=47/47 verdi. RAG +77.993 prompt tokenı (%24,0), +387.894 context karakteri ve +65,0 sn ekledi; vaka bazında bulgu listeleri birebir aynıydı.
- RAG trace: 176 chunk (99 CWE-hint, 77 hintsiz); 198 örnek seçimi yalnız dört Java SQLi kaydına yoğunlaştı. Juliet trusted-constant pair vulnerable/safe 74/51 kez; JDBC Statement pair 25/48 kez seçildi. Knowledge seçimi 149 kez üç belgeye dağıldı. Retrieval relevance insan tarafından henüz puanlanmadı.
- Dev-only sabit-boolean/source-to-sink yönergesi ablation'ı aynı üretilmiş 94 kod kaynağında TP/FP/FN=47/56/0, F1=0,6267 ve safe-file FP=47/47 verdi; baseline paired RAG F1=0,6351 idi. Aday reddedildi. Genel prompt değişikliği yapılmadı.
- Examples-only (`top_k_knowledge=0`) ablation'ı TP/FP/FN=47/54/0 ve F1=0,6351'i korudu; safe-file FP yine 47/47. Paired RAG'e kıyasla 33.435 prompt tokenı (%8,3), 166.491 context karakteri (%42,9) ve 52,8 sn (%7,1) azalttı. Bu yalnız Juliet CWE-89 dev maliyet kazanımıdır; kalite kazanımı değildir ve config default'u değiştirilmedi.
- Plan ve rapor, OWASP 400-vaka ölçümü ile Juliet holdout/dev ölçümlerine göre güncellendi. Sıradaki kapı: `top_k_knowledge=0` profilini aynı sabit çok-CWE OWASP dev sample'ında doğrulamak; retrieval judgement sheet'teki 361 adayı iki reviewer ile etiketlemek; sonra en fazla iki aday için dev paired ablation. Holdout tuning'e açılmayacak.
- Benchmarklar GPU'da çalıştı. Unit/test suite eklenmedi veya çalıştırılmadı.

## 2026-12-09 — Examples-only context profilinin OWASP doğrulaması

- Aynı 200 dosyalı OWASP BenchmarkJava stratified dev manifesti (`c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691`, CWE-22/78/79/89) paired RAG ve yalnız `top_k_knowledge=0` profiliyle tarandı. Dataset revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`; model Qwen 7B, BGE-M3 ve yerel GPU.
- Default paired RAG: TP/FP/FN 83/76/17, F1 0,6409, safe-file FP 70/100, 392.275 token, 320.606 context char, 999,8 sn. Examples-only aynı TP/FP/FN, F1, safe-file FP ve tüm CWE kırılımlarını verdi; token 369.591 (-22.684, -5,8%), context 211.973 (-108.633, -33,9%), süre 995,4 sn (-4,4).
- Juliet 94-dev context ablation'ı da kaliteyi değiştirmeden maliyeti düşürmüştü. Birlikte bu, knowledge belgelerini kapatmanın iki dev kaynağında context verimliliği kazancı olduğunu gösterir; tespit kalitesi yükselmedi, safe-file FP azalmadı ve bağımsız holdout kanıtı yok. Config default'u değiştirilmedi.
- Plan ve rapor güncellendi. Sonraki işler: 361 pooled retrieval adayının iki-bağımsız-reviewer etiketlemesi, OWASP safe-FP trace incelemesi, gerekirse daha önce görülmemiş repository/source-group ile final validation. Benchmarklar dış dataset'i repoya/ZIP'e kopyalamadan çalıştı; test suite çalıştırılmadı.

## 2026-12-09 — No-RAG karşılaştırması ve PreparedStatement pair kabul kararı

- Aynı sabit 200-vaka OWASP manifestinde güncel no-RAG koşusu tamamlandı: 79/75/21 TP/FP/FN, F1 0,6220, 67 safe-file FP, 327.201 prompt tokenı, 901,6 sn. Eşleşmiş ana RAG 83/76/17, F1 0,6409, 70 safe-file FP, 392.275 token, 999,8 sn verdi.
- RAG dört vulnerable vakayı buldu, üç safe vakada yeni alarm yarattı. Yedi değişen kararın hepsinde aynı trusted-constant/JDBC contrast pair seçilmişti.
- Kısmi SQL parametrizasyonu için authored safe/vulnerable çift yalnız `reports/` altındaki geçici indekste denendi. Ana RAG'e göre 83/77/17, F1 0,6385, safe-file FP 71 oldu; yalnız safe `BenchmarkTest01213` yeni alarm aldı ve hiçbir vulnerable vaka kazanılmadı. Pair reddedildi; ana korpus/index değişmedi.
- Aday index kurulurken BGE-M3 knowledge embedding'i NaN hatası verdi. Aday deneyi için mevcut knowledge koleksiyonu izole indekse kopyalandı ve yalnız code-example koleksiyonu yeniden gömüldü. Ham veri ve raporlar ignore edilen `reports/` altında kaldı.
- `RAG_IMPROVEMENT_PLAN.md`, `RAG_IMPROVEMENT_REPORT.md` ve bu çalışma kaydı güncellendi; `rag.zip` takipli 134 proje dosyasından yeniden üretildi. Zip bütünlüğü ve dışlama filtresi geçti. Test suite bu adımda çalıştırılmadı; benchmark ve build/ingest işlemleri yürütüldü.

## 2026-12-09 — Körlenmiş SQLi hata inceleme paketi

- No-RAG → ana RAG kararı değişen dört vulnerable hit ve üç safe false-positive vakası, ayrıca reddedilen partial-parameter pair'de yeni alarm alan bir safe vaka seçildi (toplam 8 vaka).
- İki bağımsız reviewer için aynı sırada olmayan, expected/model sonucu göstermeyen JSONL formları üretildi. Source-to-sink akışı, safe/vulnerable/uncertain değerlendirmesi, retrieval relevance (0–3) ve hata taksonomisi alanları hazırlandı. Yorumlar ve BenchmarkTest kimlikleri inceleme kopyalarından temizlendi; cevap anahtarı ayrı dosyada tutuluyor.
- Dosyalar `reports/sqli_error_review_dev_README.md`, `reports/sqli_error_review_dev_reviewer_{1,2}.jsonl` ve `reports/sqli_error_review_dev_answer_key.jsonl`; tümü ignore edilen yerel klasörde, ZIP/Git dışında. Bu hazırlık insan etiketlemesi değildir; sekiz vaka tek OWASP dev kaynağıdır, holdout sayılmaz.
- Plan ve rapor, paketin kullanım sırasını ve sınırlılığını kaydetti. Sonraki kapı: iki kişi bağımsız değerlendirsin, uyuşmazlığı uzlaştırsın, sonra cevap anahtarını açıp retrieval/model hatası nedenini sınıflandırsın.
- `scripts/merge_sqli_flow_reviews.py` eklendi: iki JSONL'i referanslar ve retrieved context kayıtları üzerinden eşleştirir; kategori Cohen kappa, ordinal relevance weighted kappa, exact agreement ve taxonomy Jaccard raporlar; ayrı answer key'i açmaz ve kararları otomatik uzlaştırmaz ve her retrieved örnek için iki puanın da bulunmasını doğrular. Reviewer formlarında her context örneği için puan alanları önceden eklendi, README çalıştırma komutunu içeriyor.
- İki form hâlâ boş; yalnız yapısal olarak hazırlandılar. Gerçek insan anotasyonu ve agreement metriği oluşmadı. Test paketi çalıştırılmadı.

## 2026-12-09 — BGE-M3 NaN embedding teşhisi ve güvenli ingest

- Önceki HTTP 500 `unsupported value: NaN` hatası aynı 5.642 satırlı knowledge verisinde yeniden üretildi. Batch bisection ile tek kaynak kayıt bulundu: `owasp-zero_trust_architecture_cheat_sheet-41`. Başlık/metin ayrı embedding alıyor, default birleşik kısa düzen hata veriyor; `Title: ...\nContent: ...` biçimi başarılı oldu.
- `vulnscan/ingest.py`: non-finite/NaN batch'i bisection ile ayırır; yalnız sorunlu tek dokümanda başlık/içerik etiketli fallback dener; başarırsa ID'yi manifestte saklar, tekrar başarısızsa collection+ID içeren açıklayıcı hata verir. Embedding vektörlerinde adet, boyut tutarlılığı ve finite değerler kontrol edilir.
- Mevcut collection, bütün vektörler hazırlanıp doğrulanana kadar `recreate` edilmez; Ollama embedding aşamasındaki başarısızlık eski collection'ı korur.
- İzole `reports/embedding_recovery_test.toml` ve Chroma index'iyle 5.642/5.642 knowledge belgesi ingest edildi. Manifest tek fallback ID'sini kaydetti; Chroma'daki vektör 1.024 boyut ve finite; RAG knowledge search ilgili kayıtı ilk sırada getirdi. Ana `vectordb/` değiştirilmedi.
- `HOW_TO_RAG_UBUNTU_WSL.md`, hata giderme davranışına göre düzeltildi. Plan ve rapora doğrulanmış sınırlı operational reliability sonucu eklendi. F1/precision/recall benchmarkı yapılmadı, test suite çalıştırılmadı.

## 2026-12-09 — Körlenmiş SQLi inceleme tarayıcı arayüzü

- `scripts/build_sqli_flow_review_ui.py` eklendi. Bir reviewer JSONL paketinden kodu ve retrieved safe/vulnerable örneklerini gösteren, flow assessment, source-to-sink notu, her örneğe 0–3 puan, taxonomy checkbox, local autosave ve JSONL import/export sunan self-contained HTML üretir.
- Reviewer 1 ve 2 için ayrı HTML `reports/sqli_error_review_dev_reviewer_{1,2}.html` oluşturuldu. Cevap anahtarı girdi olarak alınmaz veya HTML'e eklenmez; her form farklı localStorage namespace'i kullanır. Bu arayüz, iki kişinin insan değerlendirmesi yaptığı anlamına gelmez; formlar henüz boş.
- İlk arayüz önizlemesinde ingestion sırasında oluşturulan `:safe` kayıtları ham `code_examples.jsonl` içinden doğrudan id ile bulmanın mümkün olmadığı fark edildi. Paket aynı `example_doc` genişletme yoluyla yeniden üretildi; 8 vakada iki RAG koşulunun toplam 18 retrieved code-example varyantı (safe ve vulnerable türleri dahil) artık reviewer UI'da yer alıyor.
- JSON payload içine `<` escape edilir ve içerik DOM'a `textContent` ile eklenir. Python kaynak dosyası compile edildi; HTML dosyaları üretildi ve ignore edilen `reports/` altında kaldı. Browser test ve test suite çalıştırılmadı.
- Son incelemede merge kabul kriteri güçlendirildi: boş source-to-sink açıklaması, eksik context score, yinelenen context score referansı veya boş taxonomy varsayılan modda reddedilir. HTML tamamlanma sayacı assessment + source-to-sink + taxonomy + tüm context score'larını ister. Local autosave anahtarı reviewer ve packet hash'ini içererek stale draft'ın yeni içeriğe uygulanmasını önler.


## 2026-12-09 — Retrieval provenance exclusion diagnostic

- Code-example indexing now records normalized-code SHA-256, curated safe/vulnerable pair IDs, and source-group identifiers. MITRE CWE demo variants are grouped by stable CWE/demo ID; source-group exclusion only applies when both sides are explicitly marked verified.
- Retrieval benchmark gained `--exclusion-view self|pair|source-group|all`. It searches the full language-filtered pool for this diagnostic, filters before top-k, and recomputes dense/BM25/RRF rankings. Existing default benchmark top-k behavior and scanner defaults remain unchanged. Metadata-only dense queries avoid fetching documents for the diagnostic pool.
- Rebuilt only an isolated ignored index: 767/767 code-example records carried constructed provenance metadata; the main index was not touched. Re-ran the 109-query dev set. Exclusions were self=0, pair=0, source-group=0; 4x-BM25 RRF target-kind Recall@1/3/5 remained 0.422/0.587/0.688, matching the established baseline. Sixteen queries had verified group IDs; fourteen legacy query fixtures have unknown upstream provenance. This is only an identifier-based diagnostic, not proof of corpus-wide source independence.
- Updated the plan, report, tutorial, and delivery ZIP. Human relevance labels remain pending; no retrieval ranking/configuration was changed. `py_compile` and `git diff --check` passed; test suite and browser interaction checks were not run.


## 2026-12-09 — Retrieval review draft integrity

- Found that retrieval review UI imports replaced both reviewer objects wholesale, allowing blank ratings in an imported export to erase existing local ratings. Its storage key also used only row count, so a different 50-query packet could load a stale draft.
- UI now hashes canonical packet content into the localStorage namespace, validates query/candidate IDs before reusing a draft, and migrates the legacy draft only when the full ordered ID structure matches. Import rejects packet mismatches and merges only non-empty reviewer fields/notes and adjudicated values.
- The current on-disk 50-query worksheet still has 0 rated candidates. Existing browser drafts are not deleted; browser behavior itself was not manually tested. This fixes annotation workflow reliability but does not complete human relevance review or establish a RAG quality gain.


## 2026-12-09 — Judgement sheet regeneration safeguards

- `prepare_retrieval_judgements.py` now fingerprints query code and verifies the full query/candidate ID set plus candidate-code hashes before preserving reviewer labels during regeneration.
- Same-packet regeneration carries reviewer ratings, notes and adjudication fields forward. A changed packet with existing annotations fails before either preview or sheet is overwritten; an explicit `--force-overwrite` is required to discard labels. Old unannotated sheets can be regenerated, and preview/sheet paths cannot alias.
- Static compilation and diff checks passed. No retrieval scores or human labels changed; the current sheet remains a zero-rating pilot. Test suite/browser interaction was not run.


## 2026-12-09 — Cluster-aware relevance evaluation

- Audited the current local review sheet: 50 queries (25 vulnerable / 25 safe), initially 361 pooled candidates, and only 11 distinct `case_group_id` clusters. Language availability is uneven (Ruby has two queries, both CWE-639); scores will need per-cell counts and must not claim 50 independent examples. The sheet remains unannotated.
- `score_retrieval_judgements.py` now distinguishes unweighted and ordinal linear/quadratic weighted Cohen's kappa for mechanism relevance, and calculates binary kind-match kappa. For fully adjudicated sheets it will add deterministic paired method-difference intervals by resampling case groups; it suppresses those intervals while any labels are missing. The report explicitly limits these exploratory intervals to fixture-group uncertainty.
- `py_compile` and `git diff --check` passed. No human labels, rankings, model settings, or retrieval metrics were changed; tests were not run.


## 2026-12-09 — Review UI navigation shortcuts

- Added a reviewer-specific “Next unrated” action plus keyboard shortcuts (0–3 relevance, Y/N safe/vulnerable kind match, left/right navigation, U next unrated) to the 361-candidate review UI. Completion still requires both relevance and kind-match fields.
- Regenerated only ignored `reports/retrieval_review.html`; no annotation sheet or candidate packet was rewritten. Updated plan/report with the interaction instructions and scope. `py_compile` and `git diff --check` passed; browser interaction testing was not run. No retrieval metric changed.


## 2026-12-09 — Refreshed provenance-aware review packet

- The old local review packet was stale: it contained 361 pooled candidates from an earlier index, while current-index regeneration produced 360. Before replacing the HTML, kept local ignored backups of the old and intermediate UI so possible unexported browser drafts remain recoverable. The on-disk sheet had 0 ratings.
- Refreshed the standard candidate preview and 50-query rating sheet from the isolated 767-record index with provenance metadata. The 360 pooled candidate records have pair/source-group/code-hash metadata; the pooled candidates contain 91 unique pair IDs and 91 unique source-group IDs. Eight of the 50 query rows carry verified source-group provenance; 11 case groups and 36 unique normalized query-code snippets occur.
- Fresh output from the provenance index and active main index matched exactly on candidate IDs and dense/BM25/RRF ranks (0 differences). This confirms the metadata-only isolated rebuild preserved retrieval results; the main index itself remains unchanged and lacks provenance metadata.
- Regenerated the current local review UI. The refreshed annotation sheet is still empty; no relevance labels or RAG quality changes result. Reports remain ignored and excluded from Git/ZIP.


## 2026-12-09 — Blinded review packet for 400-case SQLi safe false positives

- Added `scripts/prepare_owasp_sqli_review.py`, which identifies the five safe CWE-89 cases with no-RAG finding and a main-RAG finding in the fixed 400-case reports, joins each with its actual retrieval trace, and reconstructs selected context from processed records. It rejects reports unless model, embedding, dataset revision, and case-manifest hash are paired.
- Generated separate reviewer JSONLs and HTMLs under ignored `reports/owasp_sqli_review_400/`; expected labels/model findings are separate in answer key. Reviewer code strips comments, BenchmarkTest names, and SQLi route tags; reviewer order differs.
- Verified each form has five unique references, ten retrieved examples, blank review fields, different order, and no BenchmarkTest identifier in blinded source. All five traces selected the same safe/vulnerable JDBC contrast pair.
- Existing packet JSONLs are protected from overwrite unless `--force-overwrite` is explicit. This packet concerns the same GPL-2.0 OWASP development sample, not an independent holdout; human annotations are still pending. Raw snippets and answer key were not committed.

### 2026-12-09 08:35 — RAG iyileştirme yol haritasının eylem sırasına çevrilmesi

- **İş/karar:** Kullanıcının RAG'i iyileştirmek için kapsamlı plan isteği üzerine mevcut uzun planın başına, eldeki deney sonuçlarına ve açık insan-review paketlerine göre sıralı ana yol haritası eklendi. Plan; hata teşhisi, bağımsız source-group çeşitliliğiyle veri büyütme, etiketli retrieval değerlendirmesi, tek değişkenli ablation, izole index kabulü ve kilitli holdout adımlarını ayrı karar kapılarıyla tanımlıyor.
- **Önemli metodoloji kararı:** 30 dev / 50 kontrollü holdout ile OWASP ve Juliet sonuçları küçük veya aynı aileye bağımlı; daha çok dosya tek başına çözüm değil. İlk ekleme hedefi kaynak grubu ve mekanizma çeşitliliği olacak. Ana retrieval/default ayarını insan etiketleri ve dev uçtan uca ölçümü olmadan değiştirmiyoruz.
- **Teslim yorumu:** Hocanın paylaşılan teslim mesajında GitHub linki, `rag.zip`, anlatımlı Markdown ve README bilgileri var; ayrı sunum/rapor talebi görünmüyor. `RAG_IMPROVEMENT_REPORT.md` ekip içi ölçüm ve kanıt kaydı olarak tutuluyor.
- **Dosyalar:** `RAG_IMPROVEMENT_PLAN.md`, `WORK_LOG.md`, `rag.zip`.
- **Doğrulama:** ZIP, Git tarafından takip edilen dosyalardan yeniden üretilecek; ham benchmarklar, yerel reviewer kodu, `reports/`, vektör indexi ve sanal ortam hariç tutulacak. ZIP açılabilirliği ve dışlama kuralları ayrıca kontrol edilecek.
- **Açık konular:** İki reviewer'ın SQLi flow formları ve 360 retrieval-candidate sheet'i hâlâ boş. Bu yüzden RAG relevance veya safe-FP iyileşmesi için yeni bir sonuç iddia edilmiyor.
- **Sonraki adım:** İnsan review etiketlerini tamamla; uzlaştırılmış hata taksonomisine göre en fazla iki retrieval adayı seçip yalnız dev'de ölç.

### 2026-12-09 08:43 — Chunk embedding'lerini toplu prefetch etme

- **İş/karar:** 400 OWASP BenchmarkJava geliştirme manifestinde tam query-string tekrar oranını ölçtüm; 363 code-example embedding girdisinin 72'si tekrar (%19,8), code + knowledge genelinde 539 embedding girdisinden 467'si benzersizdi. Sınırlı exact-query cache tek başına retrieval süresini yalnızca 59,06 sn'den 58,59 sn'ye düşürdüğü için yeterli görülmedi.
- **Uygulama:** `Retriever` artık ortak query builder üzerinden code/knowledge sorgularını 64 chunk'lık gruplarda Ollama'nın mevcut batch embedding API'siyle önceden üretip 512 girdilik sınırlı exact-query cache'ten servis edebiliyor. `embedding_cache_size=0` eski per-chunk yolunu kapatır; varsayılan 512. Scanner bu prefetch süresini retrieval toplamına ekliyor. Scan/evaluate, OWASP ve Juliet raporları prefetch zamanı ile cache hit/miss/eviction sayılarını kaydediyor.
- **Karşılaştırma:** Aynı 400 chunk, yerel BGE-M3 ve mevcut GPU koşulunda iki tekrar yapıldı; ikinci tekrarın koşul sırası ters çevrildi. Cache kapalı süreler 59,25 ve 59,74 sn (ortalama 59,50); prefetch süreleri 24,08 ve 24,25 sn (ortalama 24,17; retrieval-only %59,4 daha kısa). İki turda seçilen example ID'leri, knowledge seçimleri, ranking listeleri ve tam trace eşleşti. Bu uçtan uca LLM tarama süresi/tespit kalitesi kazanımı değildir.
- **Dosyalar:** `vulnscan/retriever.py`, `vulnscan/scanner.py`, `vulnscan/config.py`, `config.toml`, `vulnscan/evaluate.py`, `scripts/benchmark_owasp_java.py`, `scripts/benchmark_juliet_java.py`, `RAG_IMPROVEMENT_PLAN.md`, `RAG_IMPROVEMENT_REPORT.md`, `WORK_LOG.md`, `rag.zip`.
- **Doğrulama:** Değişen Python modülleri `py_compile` ile derlendi; `git diff --check` temiz. 400-case retrieval-only iki koşu eşleşti. Test suite çalıştırılmadı.
- **Açık konular:** Tam model taramasındaki toplam süre etkisi henüz benchmarklanmadı; detection metric'i değişmedi. Reviewer etiketleri hâlâ bekliyor.
- **Sonraki adım:** GPU'da tam tarama sırasında prefetch ve toplam süre alanlarını raporla; kalite değişikliği için insan etiketli retrieval değerlendirmesini tamamla.

### 2026-12-09 08:45 — Scanner seviyesinde embedding prefetch kontrolü

- **İş/karar:** Yeni prefetch yolu gerçek `Scanner` üzerinden aynı 8 OWASP dosyalı örneklemle cache kapalı/açık çalıştırıldı; raporlara prefetch ve cache istatistikleri yazıldığı doğrulandı.
- **Sonuç:** İlk cache-kapalı koşu 38,9 sn ve TP/FP/FN 4/2/0; aynı config ile tekrarı 31,5 sn ve 3/2/1; prefetch koşusu 31,3 sn ve 3/2/1 verdi. Tek değişen CWE-22 vulnerable dosyanın model bulgusuydu. Dolayısıyla sabit temperature=0, seed=42 ayarında bile bu küçük tam-tarama pilotu aynı sonucu tekrarlamadı; cache/prefetch kaynaklı kalite farkı denemez ve bu örneklem kalite/gerçek tarama hızı kazanımı göstermez. Rapor bu sınırı açıkça belirtiyor.
- **Doğrulama:** Cache kapalı aynı-config tekrarı prefetch çıktısıyla aynıydı; 400 chunk retrieval-only iki sırada da tam seçim/ranking/trace eşitliği verdi. Python modülleri `py_compile`, diff `git diff --check` ile doğrulandı. Unit/test suite çalıştırılmadı.
- **Dosyalar:** `RAG_IMPROVEMENT_PLAN.md`, `RAG_IMPROVEMENT_REPORT.md`, `WORK_LOG.md`, `rag.zip`.
- **Açık konular:** 8 dosyalı pilot küçük ve model kararı tekrarlanabilir değil; full-scan performansı iddiası yok. Retrieval relevance puanları ve iki-reviewer SQLi incelemesi hâlâ boş.
- **Sonraki adım:** İnsan review etiketlerini tamamlayıp retrieval kalite adaylarını dev'de seç; hız sonucunu retrieval-only olarak sınırla, kalite iddiasını bağımsız ve daha geniş kaynak grubu testine bırak.

### 2026-12-09 08:48 — Çok dilli dev kümesinde prefetch eşitliği

- **İş/karar:** Prefetch'i mevcut 30 kontrollü dev dosyasında, holdout'a dokunmadan ve yedi tarama dilinin (C#, Go, Java, JavaScript, PHP, Python, Ruby) hepsinde retrieval-only karşılaştırdım.
- **Sonuç:** 30 chunk'ta cache kapalı 6,337 sn; prefetch 2,668 sn (%57,9 kısa). Cache kapalı embedding 80 vektör aldı; prefetch 75 benzersiz vektör hesapladı ve 85 girişte cache/batch tekrarını kullandı. Seçilen örnekler, knowledge kayıtları, rankingler ve tam trace'ler birebir eşit.
- **Sınırlama:** Bu kontrollü küçük dev fixture'ında retrieval eşitliği/hızı kanıtıdır; tespit kalitesi, başka repository genellemesi veya tüm tarama süresinde aynı yüzde kazanım anlamına gelmez. OWASP 400 retrieval-only iki tekrar sonucu da raporda kayıtlı.
- **Dosyalar:** `RAG_IMPROVEMENT_PLAN.md`, `RAG_IMPROVEMENT_REPORT.md`, `WORK_LOG.md`, `rag.zip`.
- **Doğrulama:** Arşiv 137 tracked dosyayı içeriyor, `ZipFile.testzip()` hatasız ve reports/vectordb/external data/venv yolu içermiyor. Python derleme ve diff kontrolleri temiz.
- **Açık konular:** İnsan relevance ve SQLi flow etiketleri yok; kalite iyileştirme kapısı hâlâ açık.
- **Sonraki adım:** Etiketlerden sonra retrieval ranking/örnekleme adaylarını dev'de seç; prefetch değişikliğini yalnız hız optimizasyonu olarak tut.

### 2026-12-09 — Paired-consistent adayının hata analizi

- **İş/karar:** Daha önce reddedilmiş `paired_consistent` deneyinin 100 dosyalık raporunu dosya bazında yeniden inceledim. Adayı geri eklemedim; aktif `paired` varsayılanı değişmedi.
- **Sonuç:** Mevcut paired RAG 50 TP / 46 FP / 0 FN; aday 45 TP / 40 FP / 5 FN verdi. Aday 6 safe alarmını kaldırırken 5 vulnerable bulguyu kaybetti ve ön kabul kapısını geçmedi. Beş kayıp vakanın tespit edilen satırları, Java SQL metnine `bar` değişkeni concatenation'ı içeren benzer sorgu desenleriydi. Bu, retrieval bağlamı / kaynak-akış ilişkisi için tanı ipucu; `bar`'ın her dosyada kesin untrusted olduğu anlamına gelmez.
- **Sınırlamalar:** Aynı OWASP BenchmarkJava CWE-89 dev ailesidir, bağımsız holdout değildir. İki güncel indeks-review formu da boş. Bu nedenle kök neden henüz insan tarafından doğrulanmadı.
- **Plan güncellemesi:** `RAG_IMPROVEMENT_PLAN.md` içine deneyin sayısal sonucu, kayıp vaka ortaklığı ve insan incelemesinden sonra denenebilecek tek değişkenli aday sırasını ekledim. Öncelik iki kör akış incelemesi; sonra uygun flow örneği/taint kanıtı odaklı aday; sonra aynı dev'de TP/FN koruma kapısı. Sonuçlar yerel `reports/` altında kaldı.
- **Doğrulama:** Reviewer JSONL dosyalarında 5'er vaka var ve ikisi de 0 etiketli. Dosya-bazlı kıyas, kayıtlı JSON raporlarından okundu. Otomatik test çalıştırılmadı.
- **Teslim arşivi:** `rag.zip` takipli proje dosyalarından yeniden üretilecek; yerel `reports/` ve benchmark kaynakları arşive dahil edilmez.

### 2026-12-09 — Kürate edilmiş korpus kapsamı envanteri

- **İş/karar:** Mevcut `data/curated/*.yaml` dosyalarını ve işlenmiş code-example manifestini diller × beş öncelikli CWE ekseninde saydım. Bu, daha çok benchmark dosyası isteme gerekçesini gerçek korpus boşluklarına bağlamak için eklendi.
- **Kanıt:** 109 kürate edilmiş vulnerable şablon ve her biri için bir fixed counterpart var (toplam 218 indeks kaydı); aktif code-example index toplamı 767, kalan 549 kayıt MITRE CWE örneği. Beş çekirdek CWE'de yalnız 41 kürate edilmiş şablon var: CWE-22=8, CWE-78=8, CWE-79=7, CWE-89=14, CWE-639=4. CWE-639 Go/PHP/Ruby'de ve CWE-22 PHP'de sıfır; CWE-89 JavaScript'te bir tane.
- **Plan güncellemesi:** `RAG_IMPROVEMENT_PLAN.md` içine dil × CWE tablosu ve veri toplama önceliği eklendi. Korpus adedi kalite metriği olarak yorumlanmıyor; insan retrieval etiketleri olmadan ranking/default ayarı değiştirilmiyor.
- **Form durumu düzeltmesi:** Önceki hızlı JSON incelemesinde tüm alanları sayan kaba kontrol, nested `review` alanlarını boş olmasına rağmen hatalı biçimde “dolu” saymıştı. Doğru kontrol `assessment`, `source_to_sink`, iki context score, taxonomy ve notes alanlarını ayrı doğruluyor: her reviewer için 5 vaka, 0 tamamlanmış etiket. Paket hâlâ kör ve cevap anahtarı kullanılmadı.
- **Doğrulama:** Sayılar takipli YAML ve yerel işlenmiş manifestten türetildi; `git diff --check` uygulanacak. Otomatik test çalıştırılmadı.

### 2026-12-09 — 282 vakalık benchmark için çalışma kontrol listesi

- **İş/karar:** Kullanıcının isteğiyle benchmark sürecini baştan sona izlenebilir bir TODO belgesine çevirdim. Büyük scan'i başlatmadan önce GPU doğrulamasını zorunlu kapı yaptım; koşu aynı manifest üzerinde no-RAG ve RAG olarak tanımlandı.
- **Önceki deneme durumu:** 282 vaka / 47 Juliet template grubu için manifest hazırlandı (141 safe, 141 vulnerable). Önceki deneme 424/1074 scan parçasında durdurulmuştu. Son başlatılan tekrar ise Ollama günlüklerinde `CUDA error: unspecified launch failure`, `failed to initialize CUDA` ve 29 model katmanından yalnız 8'inin GPU'ya yerleştiğini gösterdi; bu yüzden 1/1074 parçada iptal edildi. Her iki denemede de tam benchmark sonuç raporu yok.
- **Dosyalar:** `RAG_BENCHMARK_TODO.md`; arşiv güncel tracked dosyaları içerecek şekilde yeniden üretildi.
- **Doğrulama:** Benchmark sürecinin artık çalışmadığı, todo adımlarının komut/config ile tutarlı olduğu, `git diff --check` ve ZIP bütünlüğü kontrol edilecek. Otomatik test çalıştırılmadı.
- **Açık adım:** `sudo systemctl restart ollama` kullanıcı parolası istediği için servis yeniden başlatılamadı. Önce GPU offload doğrulanmalı; sonra tam iki koşullu benchmark başlatılmalı.

### 2026-12-09 — Ollama GPU kapısının tekrar doğrulanması

- **İş/karar:** Kullanıcı TODO'yu tamamlamamı istedi. Önceki benchmark süreçlerinin durduğunu doğruladım, `ollama stop` ile Qwen runner'ını kapatıp kısa `ollama run qwen2.5-coder:7b 'Yalnızca OK yaz.'` isteği yaptım.
- **Sonuç:** Kısa istek `OK` üretti, ancak bu GPU başarısını kanıtlamıyor: `ollama ps` yaklaşık `%60 CPU / %40 GPU`, `nvidia-smi` model belleği 15 MiB gösterdi. Journal'da `ggml_cuda_init: failed to initialize CUDA: unknown error` ve `failure during GPU discovery` var. Benchmark'ı GPU geçiş kapısı sağlanmadığından başlatmadım.
- **Ek teşhis:** Kernel günlüğünde eski Ollama runner PID `1118775` için NVIDIA `Xid 31` MMU fault bulundu. `ollama.service` sistem servisi `User=ollama` ile çalışıyor; servisi yeniden başlatmak için yönetici yetkisi gerekli.
- **Yetki/engel:** `sudo -n systemctl restart ollama` sudo parolası istedi. Etkileşimli `systemctl restart ollama` polkit kimlik doğrulamasında bekleyince iptal ettim. Servis restart'ı kullanıcı terminalinden yapılmalı; parola istemedim ve güvenli olmayan yöntemle aşmaya çalışmadım.
- **Güncellenen kayıt:** `RAG_BENCHMARK_TODO.md` mevcut GPU teşhisini ve kullanıcı terminalindeki adımı içeriyor. Tam benchmark, GPU-only offload doğrulanınca devam edecek.
- **Doğrulama:** Benchmark süreci yok; çalışma ağacı ve servis durumu kontrol edildi. Otomatik test çalıştırılmadı.
- **Açık adım:** Aynı GPU/Xid sorunu sürdüğü için yönetici yetkili servis yeniden başlatması bekleniyor; benchmark başlamadı.

### 2026-12-09 — Juliet raporları için eşleşme ve grup karşılaştırıcısı

- **İş/karar:** GPU kapısı beklenirken TODO'nun son analiz adımını otomatik ve denetlenebilir yapmak için `scripts/compare_juliet_reports.py` ekledim. Araç no-RAG/RAG koşul etiketini ve model, dataset, manifest, split/config hash eşleşmesini kontrol eder; hatalı/eksik veya eşleşmeyen raporları reddeder.
- **Çıktı:** Global metrik özeti, değişen vaka listesi ve template-group başına TP/FP/FN/safe-file-FP farklarını JSON olarak üretir. 282 dosya / 47 grup ölçümünde vakaları bağımsız saymamak için gruplu farkları görünür kılar.
- **Belge:** Kullanım komutu `RAG_BENCHMARK_TODO.md` içine eklendi.
- **Doğrulama:** Değişen script `py_compile` ile sözdizimi kontrolünden geçirilecek; otomatik test çalıştırılmadı. Yeni bir benchmark raporu olmadığı için rapor karşılaştırması henüz çalıştırılmadı.

### 2026-12-09 — Ollama servis restart'ı sonrası GPU doğrulaması

- **İş/karar:** Kullanıcı `sudo systemctl restart ollama` çalıştırıp kısa Qwen kontrolünü yaptı; restart sonrası durum yeniden ölçüldü.
- **Sonuç:** Kısa prompt `OK` verdi, fakat `ollama ps` `100% CPU`, `nvidia-smi` 15 MiB GPU belleği gösterdi. Yeni servis günlüklerinde CUDA discovery runner'ı `runner crashed` nedeniyle `GPULayers=[]` ile CPU fallback yaptı. Eski runner için kernel Xid 31 kaydı var. Dolayısıyla benchmark geçiş kapısı hâlâ başarısız.
- **Sonraki adım:** Ollama servis restart'ı yetmedi; TODO, kullanıcının açık işlerini kaydedip Ubuntu'yu yeniden başlatmasını ve açılış sonrası GPU kontrollerini tekrarlamasını isteyecek şekilde güncellendi. NVIDIA Xid 31 için resmi katalog, MMU fault'un uygulama/driver/hardware kaynaklı olabileceğini ve uygulama/CUDA teşhisini öneriyor; Ollama Linux NVIDIA troubleshooting ayrıca UVM kontrolü ve reboot öneriyor.
- **Dosyalar:** `RAG_BENCHMARK_TODO.md`, `WORK_LOG.md`.
- **Doğrulama:** Sistem restart sonrası runner ve journal incelendi. Benchmark çalışmıyor; tam RAG/no-RAG raporları yok. Otomatik test çalıştırılmadı.

### 2026-12-09 16:25 — 282 vakalık Juliet no-RAG/RAG benchmark tamamlandı

- **İş/karar:** GPU doğrulaması sonrasında aynı 282 vaka / 47 source-template grubu üzerinde no-RAG ve mevcut RAG koşulları arka arkaya çalıştırıldı. İki koşul aynı manifest/config/model ile eşleşti; Juliet holdout'a dokunulmadı ve RAG default ayarı değiştirilmedi.
- **Komut:** `python scripts/benchmark_juliet_java.py --split dev --per-group 3 --condition both --output-dir reports`.
- **Ortam:** `qwen2.5-coder:7b`, `bge-m3:latest`; kullanıcı kısa prompt'tan sonra `ollama ps` ile Qwen `100% GPU`, `nvidia-smi` ile ~4.8 GiB GPU belleği doğruladı. Benchmark boyunca Ollama Qwen GPU'da kaldı. RAG embedding prefetch 49,5 sn aldı; 1074 scan chunk'ı tamamlandı. İki raporda da `errors=[]`.
- **Eşleştirme kimlikleri:** dataset SHA-256 `d49fa8086bbaa395df2ab912b948929e13b4317950fbcb648e973ca70aab2e68`; manifest SHA-256 `04a9bef0bc0f0d4311018e87caccb508b79cb6c61c150e8942533bc24705b6fd`; split assignment SHA-256 `df936fc934be7b0dc20e9ffef15c77ac15e956da54422c0215828be11eafb6ba`; config SHA-256 `779eafb929a028c55989070d9425d76a84f1e9108a4065ab61cbd6169af8a921`.
- **No-RAG sonucu:** TP/FP/FN `141/398/0`; precision `0,2616`, recall `1,0`, F1 `0,4147`; safe-file FP `141/141`; süre `3783,7 sn`; prompt `2.207.005` token; context `0` karakter.
- **RAG sonucu:** TP/FP/FN `141/390/0`; precision `0,2655`, recall `1,0`, F1 `0,4196`; safe-file FP `141/141`; süre `4085,0 sn` (retrieval `49,5 sn`, LLM `4032,6 sn`); prompt `2.652.552` token; eklenen context `2.214.775` karakter.
- **Karşılaştırma:** `python scripts/compare_juliet_reports.py reports/juliet_java_cwe89_dev_3pergroup_20261209-141121_no-rag.json reports/juliet_java_cwe89_dev_3pergroup_20261209-141121_rag.json` başarıyla doğruladı. Net FP `-8`, TP/FN/safe-file FP değişmedi; F1 `+0,0049`. RAG süresi yaklaşık `%8` uzun, prompt tokenı yaklaşık `%20,2` fazla. Metrik sayıları 47 grubun 6'sında değişti (5 grupta FP azaldı, 1 grupta 1 FP arttı); 58 vakada tam bulgu imzası değişti, bunların 46'sında vaka TP/FP/FN sayıları aynıydı. Güvenli dosyaların tamamında en az bir alarm kalması, genel yanlış-pozitif sorununun sürmesi demektir.
- **Önceki 94-vaka dev ile ilişki:** Önceki 94-vaka method-flow ölçümünde no-RAG ve paired RAG bulgu listeleri birebir aynıydı (§19); bu 282-vaka örneğinde RAG net 8 finding FP azalttı ama F1 kazanımı küçük kaldı ve tüm safe file'lar yine alarm aldı. İki sonuç da aynı sentetik Juliet ailesinden dev ölçümüdür; bağımsız gerçek-repository doğrulaması değildir.
- **Dosyalar/raporlar:** `RAG_BENCHMARK_TODO.md` tamamlanan durum ve sonuçlarla güncellendi. Raporlar `reports/juliet_java_cwe89_dev_3pergroup_20261209-141121_{no-rag,rag}.json`; manifest ve üretilen vakalar yalnız ignored `reports/` altında kaldı, Git/ZIP'e alınmayacak.
- **Açık konular:** Safe-file FP oranı değişmedi. Toplam bulgu imzası değişen 58 vakanın satır/kod yeri farkları satır lokalizasyonu açısından incelenebilir; bu benchmark tek başına RAG'i iyileştirdi veya başka projelere genellenir sonucunu vermez. Otomatik test suite çalıştırılmadı.
- **Sonraki adım:** Safe-file yanlış alarmlarını azaltmaya yönelik insan incelemeli retrieval değerlendirmesini sürdür; bu benchmark ölçümü tek başına indeks veya retrieval varsayılanı değiştirmek için yeterli değil.

### 2026-12-09 — Java literal constant-flow düzeltmesi ve tam RAG doğrulaması

- **Kök neden:** Önceki RAG baseline'da (282 Juliet CWE-89 dev vakası) 141/141 güvenli dosyada alarm vardı. İncelenen güvenli akışlarda SQL sorgusu string concatenation kullanıyordu; ancak data değeri o metotta "foo" gibi güvenilir sabit bir literaldi. İlk denemede sadece if(true/false) gibi kanıtlanabilir dalları maskelemek 12/12 hedef güvenli alarmı kaldırmadı; 7/7 pozitif bulgu korundu.
- **Uygulama:** vulnscan/java_reachability.py yalnızca Java literal boolean/numeric koşullarını ve bildirimi metot içinde bulunan String/var local değişkenleri işler. Flow notu yalnızca local'in tek ataması string literal ise ve aynı SQL sink statement'ında kullanılıyorsa eklenir. Unknown koşullara, field'lara, method parametrelerine, birden çok atama bulunan değerlere dokunulmaz. Orijinal kaynak dosyalar değişmez; newline/satır numarası korunur. Tarayıcı raporu constant_branches_folded ve static_flow_annotations sayımlarını içerir.
- **Odaklı doğrulama:** 7 yeni odaklı unit test geçti. Branch-only adayın 19 vakalık RAG koşusu 7 TP, 0 FN ve 12/12 safe-file FP verdi (30 bulgu). İlk flow-note adayında hedef FP 25'e düştü; field ve sink-statement kontrolleri sıkılaştırıldıktan sonra nihai aynı hedef koşusu 7 TP, 0 FN, 11/12 safe-file FP ve 24 bulgu verdi.
- **Tam doğrulama:** Nihai komut: PYTHONUNBUFFERED=1 .venv/bin/python scripts/benchmark_juliet_java.py --split dev --per-group 3 --condition rag --retrieval-trace reports/juliet_java_cwe89_dev_staticflow_final_trace.jsonl --output-dir reports. Qwen2.5-Coder 7B ve BGE-M3 GPU'da çalıştı; 282 dosya, 47 grup, 1.068 chunk, 2.877,7 sn, 2.351.739 prompt tokenı ve boş hata listesi.
- **Eşleşme:** 2026-12-09 14:11 baseline ve yeni manifest tüm 282 case ID, expected label, template group, variant, source member, source SHA ve generated SHA alanlarında aynı. Dataset SHA, split assignment SHA ve config SHA da eşit. Holdout ve no-RAG çalıştırılmadı.
- **Sonuç:** Önceki RAG TP/FP/FN=141/390/0, precision 0,2655, recall 1,0, F1 0,4196, safe-file FP 141/141; nihai constant-flow RAG 141/176/0, precision 0,4448, recall 1,0, F1 0,6157, safe-file FP 120/141. 21 güvenli dosyanın alarmı kalktı, yeni safe alarmı oluşmadı; 141 pozitif dosyanın tamamı korundu. Nihai tarayıcı 940 ölü dalı maskeledi ve 180 flow notu ekledi. Bu sentetik Juliet Java dev bulgusudur; diğer diller/repository'ler için genelleme iddiası değildir. 120/141 safe-file FP sürdüğünden sorun tamamen çözülmedi.
- **Raporlar:** Full output ve trace yalnız gitignored reports/ altında. Kalıcı açıklama RAG_IMPROVEMENT_REPORT.md, izlenecek maddeler RAG_BENCHMARK_TODO.md içinde güncellendi. Holdout'a dokunulmadı.
- **Sonraki adım:** Tam unit suite ve diff/zip doğrulamasını tamamla; ardından değişiklikleri mevcut proje alışkanlığına uygun commit/push et. Retrieval varsayılanları değişmedi.

### 2026-12-09 17:36 — Juliet RAG yanlış alarmı için hedefli tanılama ve sınırlı aday

- **İş/karar:** Kullanıcının isteğiyle RAG'in bulgu sayısını değiştirdiği 12 güvenli Juliet CWE-89 vakası incelendi. Bu örnekler no-RAG'da da FP verdiği için hata yalnızca retrieval kaynaklı değildi. RAG trace'inde 52 chunk'ın 48'inde CWE-89 hint'i ve örnek bağlamı vardı; örnekler mevcut güvenli karşılıkları içeriyordu. Dört hintsiz chunk'ta knowledge kasıtlı olarak bastırıldı.
- **Kök neden ipucu:** İncelenen safe akışlarda SQL'e giden değer, kodda `if (true)` / `if (false)` gibi literal koşullara bağlıydı. Güvensiz görünen source ataması bazı safe flow'larda erişilemeyen daldaydı. Model buna rağmen değeri “user-controlled” diye niteledi. Örnek artırma bu aşamada kanıtlanmış eksiklik değildi.
- **Reddedilen korpus adayı:** Literal constant branch'i gösteren geçici bir curated çift izole index'e kondu. Retrieval sıralamasında yeni safe örnek bazı query'lerde dense listede üst sıralarda görünse de örnek seçiminden prompt'a girmedi; 12-vaka koşusunda toplam bulgu 41 olarak kaldı. Çifti ana YAML/index'e almadım; geçici aday verisi silindikten sonra `python -m vulnscan build` çalıştırılarak `data/processed/` kaynak YAML'a eşitlendi (109 curated çift, 658 işlenmiş code-example kaydı).
- **Uygulanan aday değişiklikler:** CWE-89 hint retrieval penceresi sink öncesine 48 satır bakacak şekilde genişletildi; böylece source assignment/guard retrieval query'sine girebiliyor. `config.toml` grounding yönergesi, literal sabit koşullarda erişilemeyen dalları yok saymayı ve string concatenation'ı tek başına SQLi kanıtı saymamayı istiyor. İlgili iki odaklı unit testi geçti.
- **Hedefli tarama:** Aynı 12 safe dosyada, güncel indeks ve aday değişikliklerle 52 chunk tarandı; 303,1 sn, errors boş. Bulgu sayısı önceki hedefli tekrardaki 41'den 40'a indi; ancak 12 güvenli vakanın hiçbirinde dosya alarmı tamamen kalkmadı. Bu küçük değişiklik kabul edilmiş genel kalite iyileşmesi sayılmaz.
- **Geniş doğrulama durumu:** Kullanıcı tarafından turn/komut kesildiği için yalnız RAG koşullu 282-vaka son doğrulaması başlangıçta kaldı. Manifest ve 282 test vakası oluşturuldu, ancak tam tarama/rapor yazılmadı. Sonuç raporu yok; bu adayın tüm dev kümesine etkisi bilinmiyor. No-RAG tekrar edilmedi.
- **Dosyalar:** `vulnscan/retriever.py`, `config.toml`, `tests/test_rag_improvements.py`, bu kayıt. Geçici index ve ham hedefli tarama `reports/` altında ignore ediliyor. `rag.zip` henüz bu son kod değişiklikleriyle yenilenmedi.
- **Açık adım:** Kullanıcı devam ettirdiğinde 282-vaka yalnız-RAG doğrulamasını tek kez tamamla; fark küçük kalır veya safe FP çözülmezse yönerge/pencere değişikliğini default'tan geri al ya da sınırlama olarak belgeleyip arşivi buna göre üret. Holdout'a dokunma.

### 2026-12-09 18:52 — Geniş RAG doğrulaması tamamlandı ve aday geri alındı

- **Koşu:** GPU'da yalnız RAG koşulu çalıştırıldı: `.venv/bin/python scripts/benchmark_juliet_java.py --split dev --per-group 3 --condition rag --retrieval-trace reports/juliet_java_cwe89_dev_3pergroup_grounded_retrieval_trace.jsonl --output-dir reports`. 282 dosya / 47 grup, 1.074 chunk; süre `3909,9 sn`; report `errors=[]`. Qwen `qwen2.5-coder:7b` istek boyunca GPU'da, embedding `bge-m3:latest`; Ollama chat istekleri HTTP 200 döndü. Retrieval trace yerel `reports/` altında.
- **Aday sonucu:** RAG `TP/FP/FN=134/383/7`, precision `0,2592`, recall `0,9504`, F1 `0,4073`, safe-file FP `141/141`. Önceki aynı-dev tam RAG baseline `141/390/0`, F1 `0,4196`, safe-file FP yine `141/141` idi. Aynı 282 case ID ve 47 template group karşılaştırıldı; adayda yedi vulnerable vaka kaçtı (case_0009, 0011, 0071, 0077, 0087, 0089, 0183), finding FP yalnız yedi azaldı. Dosya düzeyindeki safe alarm sorunu hiç değişmedi. Candidate manifest hash'i çıktı dosya yolları nedeniyle baseline'dan farklı; dataset arşivi ve split assignment hash'i aynıydı.
- **Karar:** CWE-89 retrieval lookback `48` ve compile-time branch grounding yönergesi birlikte TP kaybı yarattı; ön kabul kapısını geçmedi. İki değişikliği de geri aldım; deneme çifti ana YAML/index'e alınmadı. `config.toml` SHA-256 tekrar `779eafb929a028c55989070d9425d76a84f1e9108a4065ab61cbd6169af8a921` ile önceki baseline config'ine eşleşti; `vulnscan/retriever.py` ve tests de baseline haline döndü. Ana vektör indeksi değiştirilmedi.
- **Mevcut yorum:** Safe dosyaların tamamında alarm devam ediyor. Bir retrieval örneği eklemek ve talimatı uzatmak bu hatayı çözmedi; aday yalnızca FP'leri azaltırken recall'ı bozdu. Mevcut RAG default'u korunuyor. Bu sonuç, veri eklemeden önce vakalarda statik/data-flow doğrulaması veya modelin kaynak akışını neden yanlış okuduğuna dönük başka bir yaklaşım gerektiğini gösteriyor.
- **Arşiv:** `rag.zip` yeniden üretildi ve doğrulandı; yerel benchmark raporu, trace ve geçici indeks ZIP dışı. İki odaklı test deneme penceresi değişikliği için geçici olarak eklenmişti; kod baseline'a dönerken bu testler de kaldırıldı. Otomatik test paketi çalıştırılmadı.
- **Sonraki adım:** Bu başarısız adayı geri getirmeyin. Bir sonraki geliştirmede tek değişkenli, hedefli bir statik/data-flow destek fikrini 12-case kümesinde dene; ancak safe alarmı azaltıp TP/FN'yi korursa geniş ölçüme geçir. Holdout tuning'e açılmasın.
