# Sunum Rehberi: Veri Seti ve RAG

Bu dosya senin konuşma notların. Hocaya terminali, `README.md` dosyasını, `data/curated/*.yaml` dosyalarını ve
`reports/` klasörünü göstereceksin. Projeyi teslim etmeden önce bu dosyayı silebilirsin.

**Tek bakışta demo** (ayrıntılar 5. bölümde):

| # | Ne gösteriyorsun | Komut | Süre |
|---|---|---|---|
| 1 | Sistem hazır | `vulnscan doctor` | 2 sn |
| 2 | Veri seti | `vulnscan stats` + `data/curated/php.yaml` | 3 dk |
| 3 | RAG'ın "eğitimi" (indeksleme) | `vulnscan ingest --only code_examples` | 15 sn |
| 4 | Anlamla arama | `vulnscan search "..."` (4 sorgu) | 2 dk |
| 5 | RAG'ın LLM'e verdiği bağlam | `vulnscan context benchmark\cases\php\admin.php --prompt` | 2 sn |
| 6 | RAG'sız ve RAG'lı tarama | `vulnscan scan ... --no-rag --no-hints`, sonra RAG'lı | 20 sn |
| 7 | Ayrıntılı Türkçe rapor | `reports\ornek_rapor_gemma4\*.md` | 1 dk |
| 8 | Ölçüm sonuçları | `vulnscan compare` | 1 dk |
| 9 | Sonraki adımlar | CVE Docker (Vulhub), fine-tuning | 1 dk |

---

## 1. Önce sen anla: RAG nedir?

### Açık kitap sınavı benzetmesi

- **LLM** çok şey okumuş ama sınava kitapsız giren bir öğrenci gibidir. Hatırladığını yazar, hatırlamadığını
  uydurabilir (buna **halüsinasyon** denir). Eğitim tarihinden sonra çıkan bilgileri de bilmez.
- **RAG** (Retrieval-Augmented Generation), öğrenciyi **açık kitap sınavına** sokmaktır. Her soruda önce
  kütüphaneden ilgili sayfaları bulup öğrencinin önüne koyarız, öğrenci cevabı bu sayfalara bakarak yazar.
  Öğrenci aynı öğrencidir, beyni (modelin ağırlıkları) değişmez. Değişen, önündeki sayfalardır.
- **Fine-tuning** ise öğrenciyi sınavdan önce **çalıştırmaktır**. Bilgi kalıcı olarak beyne, yani modelin
  ağırlıklarına yazılır.

İsmin üç parçası, sistemimizdeki üç adıma karşılık gelir:

| Harf | Anlamı | Bizde ne oluyor |
|---|---|---|
| **R**etrieval | getirme | Taranan koda en çok benzeyen açıklı kod örnekleri ve CWE/OWASP bilgisi vektör veritabanından bulunur |
| **A**ugmented | zenginleştirilmiş | Bulunanlar prompt'a "Reference material" başlığıyla eklenir |
| **G**eneration | üretim | Yerel LLM kodu bu referanslarla inceler ve bulguları JSON olarak üretir |

### RAG'ın iki aşaması

1. **İndeksleme** (bir kere yapılır, "RAG'ın eğitimi" dediğimiz adım):
   belgeleri topla → küçük parçalara böl → her parçayı **embedding modeliyle** vektöre çevir →
   vektörleri **vektör veritabanına** yaz.
2. **Sorgu** (her taramada): taranan kodu aynı embedding modeliyle vektöre çevir → veritabanında en yakın
   vektörleri bul → bulunan metinleri prompt'a ekle → LLM'e gönder.

### Embedding: metnin "anlam parmak izi"

- Embedding modeli bir metni, anlamını temsil eden bir sayı listesine çevirir. Bizim modelimiz
  `qwen3-embedding:0.6b` her metni **1024 sayılık** bir vektöre çeviriyor.
- Anlamca benzer metinlerin vektörleri birbirine yakındır. 1024 boyutlu bir "anlam haritası" düşün: SQL
  injection örnekleri haritanın bir köşesinde toplanır, deserialization örnekleri başka bir köşesinde.
- Örnek: Python'daki `cursor.execute("... WHERE id=" + uid)` ile PHP'deki
  `$pdo->query("... WHERE id = " . $_GET['id'])` farklı dillerde yazılmış ama ikisi de SQL'e string
  birleştirme. Vektörleri birbirine yakın çıkar. Türkçe bir soruyla İngilizce bir belgeyi bile bulabilir
  (demoda göstereceksin).
- Yakınlık **cosine benzerliği** ile ölçülür: iki vektörün arasındaki açı. Aynı yön 1'dir, ilgisiz metinler
  0'a yakın çıkar.
- Vektörleri **ChromaDB** saklar. Binlerce vektör arasından "bana en yakın 8 taneyi ver" sorgusunu hızlı
  yapar. Yerel çalışır, sunucu gerektirmez, `vectordb/` klasöründe tek bir dosya ve indeks klasörlerinden oluşur.

### Neden hibrit arama (vektör + BM25)?

- Vektör araması **anlamı** yakalar ama `yaml.load`, `ObjectInputStream` gibi nadir API adlarını
  kaçırabilir.
- **BM25** klasik **anahtar kelime** aramasıdır (eski arama motorlarının yöntemi). Kelime birebir geçiyorsa
  yakalar.
- İkisinin sonuç listesi **RRF (Reciprocal Rank Fusion)** ile birleşir. Her belge, her listedeki sırasına
  göre `1 / (60 + sıra)` puan alır, puanlar toplanır. Örnek: bir belge vektör aramasında 1., BM25'te 3. ise
  puanı `1/61 + 1/63 = 0.032` olur. Sadece bir listede 2. olan belgenin puanı `1/62 = 0.016`'dır. İki
  listede de üst sırada olan öne geçer.

### RAG ile fine-tuning karşılaştırması

| | RAG | Fine-tuning |
|---|---|---|
| Modelin ağırlıkları | Değişmez | Değişir |
| Yeni bilgi eklemek | Kayıt ekle → `build` → `ingest` (dakikalar) | Yeniden eğitim (saatler) |
| Yeni CVE'ler | Hemen eklenebilir | Bir sonraki eğitime kadar bilinmez |
| Kaynak gösterme | Hangi örnek ve belge kullanıldı görünür | Görünmez |
| Gereken veri | Az da olsa işe yarar | Binlerce kaliteli örnek gerekir |
| Ne öğretir | Bilgi ve örnek | Davranış, format, uzmanlık |
| Bizde durumu | **Yapıldı ve ölçüldü** | Veri hazır (216 örnek), sonraki aşama |

İkisi rakip değil, birbirini tamamlar. Fine-tuning'den sonra da RAG kullanılmaya devam edilir.

---

## 2. "RAG'ı nasıl eğittiniz?" sorusunu nasıl karşılarsın

Hoca "RAG'ı eğitmek" diyor. Teknik olarak RAG'da model eğitilmez, bilgi tabanı **indekslenir**. Bunu
hocayı düzeltir gibi değil, farkı bildiğini gösterecek şekilde söyle:

> "Hocam, RAG'da modelin ağırlıkları eğitilmiyor; biz RAG'ın bilgi tabanını oluşturup indeksledik. Beş
> kaynaktan 11.746 parça topladık. Her parçayı embedding modeliyle 1024 boyutlu bir vektöre çevirip
> ChromaDB vektör veritabanına yazdık. RAG'daki 'eğitim' adımı bu. Modelin kendisini eğitmek
> fine-tuning; onun verisini de aynı veri setinden hazırladık, bir sonraki aşamada QLoRA ile yapacağız."

Sonra hemen 5. bölümdeki 3. adımı (`ingest`) canlı göster. İndekslemenin ekranda ilerlediğini görmek bu
cevabı somutlaştırır.

---

## 3. Bizim sistem uçtan uca

```
[1] VERİ SETİ  (download -> build)
    MITRE CWE · OWASP Cheat Sheets · NVD CVE · CISA KEV · elle yazılmış 108 kod çifti
    -> data/processed/*.jsonl   (11.746 parça, 3 dosya)
            |
            v
[2] RAG İNDEKSİ  (ingest)          <- "RAG'ın eğitimi" dediğimiz adım
    her parça -> qwen3-embedding:0.6b -> 1024 sayılık vektör -> ChromaDB (vectordb/)
    + aynı parçalar için BM25 kelime indeksi
            |
            v
[3] TARAMA  (scan)
    kod -> 220 satırlık parçalar -> regex ipuçları (134 kural, 7 dil)
        -> kodu vektöre çevir -> en benzer örnekleri ve CWE/OWASP bilgisini getir   (Retrieval)
        -> hepsini prompt'a ekle                                                     (Augmented)
        -> yerel LLM (gemma4 / qwen2.5-coder) JSON bulgu üretir                      (Generation)
        -> rapor: Markdown / JSON / SARIF + benzer gerçek CVE'ler
```

Vektör veritabanında üç koleksiyon var:

| Koleksiyon | Kayıt | Benzetme | Ne işe yarıyor |
|---|---|---|---|
| `code_examples` | 657 | Çözümlü örnek sorular | Açıklı kod, düzeltilmiş kod ve açıklama. LLM'e "bu kalıp açıktır, güvenli hali budur" diye örnek gösterir |
| `knowledge` | 5.555 | Ders kitabı | CWE tanımları ve OWASP önerileri. Doğru CWE numarasını ve doğru düzeltmeyi söyler |
| `cves` | 5.534 | Gerçek vakalar | Bulgu çıktıktan sonra rapora "bu açığın gerçek dünyadaki benzerleri" olarak eklenir (prompt'a girmez) |

Hoca "kodu göster" derse hangi dosyayı açacağın:

| Dosya | Ne yapıyor |
|---|---|
| `vulnscan/sources/cwe.py`, `owasp.py`, `nvd.py`, `kev.py`, `curated.py` | Verileri indirip ayrıştırıyor (download) |
| `vulnscan/dataset.py` | Hepsini 3 ortak formata çeviriyor, istatistik ve fine-tune dosyalarını üretiyor (build) |
| `vulnscan/ingest.py` | Embedding'e çevirip ChromaDB'ye yazıyor (ingest) |
| `vulnscan/store.py` | ChromaDB ve BM25 |
| `vulnscan/retriever.py` | Hibrit arama, RRF, hangi örneklerin seçileceği |
| `vulnscan/hints.py` | 134 regex kuralı |
| `vulnscan/prompts.py` | Sistem prompt'u ve JSON şeması |
| `vulnscan/analyzer.py` | LLM çağrısı ve cevabın doğrulanması |

Örnek seçimindeki önemli ayrıntı: regex ipuçları "31. satırda SQL birleştirme var (CWE-89)" gibi işaretler
koyar. Retriever, ipucu verilen açık türlerinin **her biri için sırayla en benzer örneği** seçer ve 4 örnek
sınırı dolunca durur. Böylece 4 örneğin hepsi en baskın türden gelmez. Prompt'a en fazla 4 örnek ve 14.000
karakter referans eklenir. Örneğin `admin.php`'de 7 türde ipucu var: ilk dördü (gevşek karşılaştırma, SQL
injection, dosya dahil etme, deserialization) birer örnek aldı, son üçüne (dosya yükleme, XSS, komut
enjeksiyonu) yer kalmadı.

---

## 4. Veri seti: ne, nereden, ne kadar

| Kaynak | Ne içeriyor | Kayıt | Neden aldık |
|---|---|---|---|
| MITRE CWE (XML) | 956 zayıflığın tanımı, önlemleri, gözlenen CVE'leri ve kod örnekleri | 2.244 bilgi parçası + 549 kod örneği | Açık türlerinin resmi sözlüğü. Doğru CWE numarası buradan gelir |
| OWASP Cheat Sheets | Dil ve framework bazında güvenli kodlama önerileri | 3.311 bölüm | "Nasıl düzeltilir" bilgisi |
| NVD CVE API | 44 web açığı türü için en yeni 120'şer CVE | 3.785 | Gerçek dünyadan güncel açıklar |
| CISA KEV | Sahada aktif istismar edilen CVE'ler | 1.766 | "Bu açık gerçekten kullanılıyor" bilgisi |
| Elle yazılmış (`data/curated/*.yaml`) | 7 backend dilinde açıklı ve düzeltilmiş kod çiftleri | 108 çift | MITRE örnekleri kısa ve genel. Flask, Express, Spring, Laravel, ASP.NET Core, Gin, Rails gibi modern framework kodu gerekiyordu |

Toplam **11.746 parça** var: 5.555 bilgi parçası, 657 kod örneği ve 5.534 CVE (NVD ve KEV birleşince
tekrarlar düşüyor). Elle yazılmış örneklerin dillere dağılımı: Python 21, JavaScript 16, Java 15, C# 14,
Go 14, PHP 14, Ruby 14.

**Elle yazılmış bir kayıt** (`data/curated/php.yaml`, 4. satır, `php-mysqli-concat-sqli`):
- `vulnerable`: açıklı kod. Açıklı satırın sonunda `// VULN` işareti var.
- `fixed`: aynı kodun güvenli hali (prepared statement).
- `explanation`, `exploit`, `fix`: neden açık olduğu, saldırı girdisi (`?id=0 UNION SELECT ...`) ve düzeltme.
- `// VULN` işaretleri hangi satırın açıklı olduğunu kaydeder ve modele gösterilmeden önce silinir.

**İşlenmiş dosyalar** (`data/processed/`):
- `knowledge.jsonl`: başlıca alanları `id`, `kind` (cwe/owasp), `cwe`, `section`, `title`, `text`, `url`.
- `code_examples.jsonl`: başlıca alanları `language`, `cwe`, `vulnerable_code`, `vulnerable_lines`,
  `fixed_code`, `explanation`, `exploit`, `fix`.
- `cves.jsonl`: başlıca alanları `id`, `description`, `cwes`, `cvss`, `published`, `kev`, `products`. Örnek
  kayıt `CVE-2015-4852` (Oracle WebLogic deserialization, KEV listesinde).
- `data/finetune/sft_train.jsonl` (168) ve `sft_val.jsonl` (48): fine-tuning için hazır sohbet formatı.
  Açıklı koda bulgu listesi, düzeltilmiş koda boş liste cevap veriliyor. Tarayıcının prompt formatıyla aynı.

**Veri kalitesi için verdiğimiz kararlar** (hocanın hoşuna gider):
- HuggingFace'teki popüler `CyberNative/Code_Vulnerability_Security_DPO` veri setini **bilerek almadık**.
  Yayıncının kendi denetimine göre etiketleri doğrulanmamış model çıktısı. İncelenen 66 çiftin yalnızca
  5'inde "güvenli" kod gerçekten daha güvenli. Bu veriyle eğitilen bir modelin kodlama doğruluğu
  %59.8'den %21.5'e düşmüş.
- Benchmark dosyaları RAG'daki örneklerden **farklı uygulamalar**. Cevaplar RAG'da yok, veri sızıntısı yok.
- Lisanslar uygun: CWE (MITRE kullanım koşulları), OWASP (CC BY-SA 4.0), NVD (kamu malı), KEV (CC0).
- Kendi kodumuz da güvenli kodlama kurallarına uyuyor:
  - CWE XML'i XXE'ye karşı `defusedxml` ile ayrıştırılıyor.
  - Zip arşivi zip-slip'e karşı sabit bir dosya adına açılıyor.
  - YAML `safe_load` ile okunuyor.
  - Kod hiçbir dış servise gönderilmiyor.

---

## 5. Demo senaryosu (yaklaşık 15 dakika)

### Sunumdan önce

**Akşamdan:** Bu bölümdeki komutları bir kez baştan sona çalıştır. Hem çalıştıklarını görürsün hem de
raporlar oluşur.

**Sunumdan 10 dakika önce:**
1. Ollama uygulamasını aç (görev çubuğunda lama simgesi).
2. VS Code'da şu sekmeleri aç:
   - `README.md` (önizleme: `Ctrl+Shift+V`)
   - `data/curated/php.yaml`
   - `reports/ornek_rapor_gemma4/` içindeki `.md` rapor
3. Terminali proje klasöründe aç ve yazı boyutunu büyüt (`Ctrl` + fare tekerleği).
4. Uzun komutlar yazmamak için bu kısayolu tanımla. Bu terminal kapanana kadar geçerli olur:

```powershell
function vulnscan { & .\.venv\Scripts\python.exe -m vulnscan @args }
```

5. Modelleri GPU'ya önceden yüklemek için 6. adımdaki iki taramayı bir kez çalıştır. İlk çağrı modeli
   yüklediği için 10-20 sn sürer, sonra model 20 dakika hazır bekler.

İnternet gerekmiyor, her şey yerelde. İstersen tarama demosundan önce Wi-Fi'ı kapatıp "kod hiçbir yere
gitmiyor" diyebilirsin.

### Adım 1: Sistem hazır

```powershell
vulnscan doctor
```

**Göreceğin:** Ollama'da 9 model, `gemma4:12b-it-qat` ve `qwen3-embedding:0.6b` OK; üç veri dosyasının
kayıt sayıları (5.555 / 657 / 5.534) ve vektör veritabanındaki üç koleksiyon.

**Söyleyeceğin:** "Her şey bu bilgisayarda çalışıyor: Ollama'da LLM ve embedding modeli, veri seti ve
vektör veritabanı."

### Adım 2: Veri seti

```powershell
vulnscan stats
```

**Göreceğin:** 956 CWE, 5.555 bilgi parçası (2.244 CWE + 3.311 OWASP), 657 kod örneği (108 elle yazılmış +
549 MITRE), 5.534 CVE (1.766'sı aktif istismar edilen), 216 fine-tune örneği.

Sonra VS Code'da `data/curated/php.yaml` dosyasını aç. 4. satırdaki kaydı göster: açıklı kod, `// VULN`
işareti, düzeltilmiş kod, açıklama, exploit ve düzeltme. 4. bölümdeki kaynak tablosunu ve CyberNative
kararını anlat.

**Söyleyeceğin:** "Veriyi `download` komutu beş kaynaktan indiriyor, `build` komutu temizleyip üç ortak
formata çeviriyor. Hepsi kodla tekrar üretilebilir. İndirme, NVD'nin hız sınırı yüzünden ~10 dakika sürdüğü
için şimdi çalıştırmıyorum."

### Adım 3: RAG'ın "eğitimi" (indeksleme), canlı

```powershell
vulnscan ingest --only code_examples
```

**Göreceğin:** `embedding code_examples ... 657/657` ilerleme çubuğu, yaklaşık 10-15 saniye.

**Söyleyeceğin:** "Şu an 657 kod örneğinin her biri embedding modelinden geçip 1024 sayılık bir vektöre
dönüştü ve ChromaDB'ye yazıldı. Tüm veri seti, yani 11.746 parça, yaklaşık 4 dakika sürüyor. Yeni bir
örnek eklemek için YAML'a kayıt ekleyip `build` ve `ingest` çalıştırmak yeterli. Modeli yeniden eğitmeye
gerek yok."

### Adım 4: Anlamla arama

Dört sorgu çalıştır. Her biri farklı bir şey gösteriyor:

```powershell
vulnscan search "istekten gelen parametre SQL sorgusuna doğrudan ekleniyor"
```

Türkçe bir cümle, İngilizce yazılmış örnekler arasından JavaScript, Python, Java ve Ruby'deki SQL injection
(CWE-89) örneklerini getiriyor. Arada C#'tan CWE-566 da var: kullanıcının gönderdiği id ile SQL'de
başkasının kaydını okumak, yani SQL'le ilgili bir yetki açığı. Arama kelimeyle değil anlamla yapılıyor.
Cümleyi birebir böyle yaz. Başka bir cümle biraz farklı sonuç getirir.

```powershell
vulnscan search "pickle.loads(request.data)"
```

Bir kod parçasıyla arama. Python pickle örneğinin yanında Java'daki `ObjectInputStream` örneği de geliyor.
Dil farklı ama açık türü aynı (CWE-502).

```powershell
vulnscan search "SQL injection nasıl önlenir" -c knowledge
```

Bilgi koleksiyonundan OWASP "SQL Injection Prevention: Prepared Statements" bölümü ve CWE-89'un önlemleri
geliyor.

```powershell
vulnscan search "Java uygulamasında güvenilmeyen verinin deserialize edilmesi" -c cves
```

Gerçek CVE'ler geliyor:
- Oracle WebLogic (CVE-2015-4852), Apache Struts (CVE-2017-9805) ve Cisco ACS (CVE-2018-0147) CISA KEV
  listesinde, yani sahada aktif istismar edilmiş açıklar.
- Jenkins (CVE-2026-117612) NVD'den geliyor ve **28 Ekim 2026'da**, yani sunumdan bir hafta önce yayınlandı.

**Söyleyeceğin:** "Bu Jenkins açığı bir hafta önce yayınlandı. Bilgisayardaki modellerin hepsi bundan aylar
önce çıktı, hiçbiri bu açığı bilemez. Ama RAG'da var, çünkü veriyi yeniden indirip indekslemek yetti.
Fine-tuning'de bunun için modeli yeniden eğitmek gerekirdi."

### Adım 5: RAG'ın LLM'e ne verdiği

```powershell
vulnscan context benchmark\cases\php\admin.php --prompt
```

**Göreceğin:** Yaklaşık 2 saniyede üç tablo:
1. Regex'in bulduğu 7 riskli satır: CWE-697, 89, 98, 502, 434, 79 ve 78.
2. Getirilen 4 kod örneği. 3'ü bizim elle yazdığımız PHP örnekleri (`php-loose-comparison-login`,
   `php-pdo-order-by`, `php-unserialize-cookie`).
3. Getirilen bilgi parçaları: CWE-697, CWE-89 ve CWE-98 tanımları, OWASP SQL injection ve CSRF bölümleri.
   CSRF bölümleri hiçbir ipucundan gelmedi. Koddaki CSRF kontrolünü (24-28. satırlar) anlamsal arama buldu.

Ardından VS Code'da `reports\prompt_admin.md` dosyasını aç. LLM'e giden prompt'un tamamı bu dosyada:
sistem talimatı, "Reference material" (RAG'dan gelenler), ipuçları ve en sonda taranan kod.

**Söyleyeceğin:** "RAG'ın yaptığı tam olarak bu: taranan koda benzeyen örnekleri ve ilgili bilgiyi
veritabanından bulup prompt'a ekliyor. Model bunu 'referans' olarak görüyor. Sistem talimatında
'referansta var diye raporlama, açık taranan kodda olmalı' kuralı var."

`benchmark\cases` neden: Bunlar benchmark dosyalarının, cevap işaretleri (`// VULN`) silinmiş kopyaları.
`benchmark\src` içindekileri tarama, çünkü onlarda cevaplar yazılı.

### Adım 6: RAG ve ipuçlarının etkisi, canlı

Aynı model, aynı dosya. Önce RAG'sız:

```powershell
vulnscan scan benchmark\cases\php\admin.php --model qwen2.5-coder:7b --no-rag --no-hints
```

Sonra RAG'lı:

```powershell
vulnscan scan benchmark\cases\php\admin.php --model qwen2.5-coder:7b
```

**Göreceğin** (bu dosyada 8 etiketli açık var):
- **RAG'sız:** 3-5 bulgu, 3-12 sn. Sonuç her çalıştırmada biraz değişiyor ama hep hatalı:
  - SQL injection'ı buluyor ama satırı 1 kaydırıyor (31 yerine 30).
  - XSS'e komut enjeksiyonunun numarasını (CWE-78) veriyor.
  - Bazen `unserialize` satırına "SQL injection" diyor.
  - Gevşek karşılaştırmayı, dosya dahil etmeyi ve dosya yüklemeyi kaçırıyor.
- **RAG'lı:** 7 bulgu, ~8-10 sn. Her çalıştırmada doğru satır ve doğru CWE ile aynı 7 bulgu: CWE-697, 89,
  98, 502, 434, 79, 78. Kaçırdığı tek açık MD5 ile şifre saklama (CWE-916).

**Söyleyeceğin:** "Model aynı, sadece RAG ve ipuçları açıldı. 8 açığın 7'sini doğru satır ve doğru CWE ile
buldu. RAG'sız sonuç her çalıştırmada değişiyor, RAG'lı sonuç kararlı."

Burada küçük modeli (`qwen2.5-coder:7b`) kullanıyoruz çünkü dosya başına ~5 sn sürüyor ve RAG'ın etkisi en
çok küçük modelde görülüyor. Türkçe çıktı için `--lang tr` eklenebilir, ama bu küçük modelin Türkçesi
bozuk. Türkçe raporu 7. adımdaki gemma4 ile göster.

**Hoca bunu fark edebilir:** RAG'lı taramada bulgu başlıkları İngilizce ve ipucu kurallarının adıyla aynı
(`OS command execution`, `file upload handling` ...). Küçük model ipucunun metnini başlık olarak
kopyalıyor. Bunu saklama, 8. adımdaki ablasyon tablosuyla açıkla: "Sadece ipucu verince model her ipucunu
açık sanıyor ve güvenli dosyalarda 11 yanlış alarm veriyor. RAG eklenince bu 1'e iniyor. Hangi ipucunun
gerçek açık olduğuna RAG'daki örneklere bakarak karar veriyor."

Hoca RAG'ın tek başına etkisini görmek isterse ipuçlarını kapat:

```powershell
vulnscan scan benchmark\cases\php\admin.php --model qwen2.5-coder:7b --no-hints
```

Bu modda model bulguları kendi cümleleriyle yazıyor ve 4-5 açığı doğru buluyor. 11. satırdaki gevşek
karşılaştırmayı (`==`, CWE-697) dört denemenin dördünde buldu, RAG'sız taramada ise bir kez bile
bulamamıştı. Farkı yaratan, referanslara gelen `php-loose-comparison-login` örneği ve CWE-697 tanımı. Sonuç
ipuçlu moddan daha oynak, bu yüzden ana demoya koyma, soru gelirse göster. (İpuçları bu modda prompt'a
girmiyor, ama retriever hangi örneği getireceğini seçerken onları yine kullanıyor.)

### Adım 7: Ayrıntılı rapor (asıl model gemma4)

VS Code'da `reports\ornek_rapor_gemma4\` içindeki `.md` dosyasını aç ve önizlemede göster
(`Ctrl+Shift+V`). Bu raporu gemma4 ~1 dakikada Türkçe üretti. Her bulguda şunlar var:
- işaretli kod satırı
- neden açık olduğu ve güvenilmeyen girdi
- istismar örneği (`?action=user&id=1' OR '1'='1` gibi)
- düzeltme
- **benzer gerçek CVE'ler:** `cves` koleksiyonundan vektör aramayla bulunuyor, KEV'dekiler "aktif olarak
  istismar ediliyor" diye işaretli

Aynı rapor `.sarif` formatında da var. VS Code'un SARIF Viewer eklentisi veya GitHub Code Scanning
açabiliyor.

gemma4 bu dosyada 6 bulgu verdi, altısı da doğru satır ve doğru CWE ile. Dosya yüklemeyi (48. satır,
CWE-434) açık saymadı, MD5'i (CWE-916) o da kaçırdı. Hoca "büyük model küçükten neden az buldu?" derse:
küçük model ipuçlarını büyük ölçüde olduğu gibi kabul ediyor, gemma4 her satırı kendisi değerlendirip
kendi cümleleriyle yazıyor. 14 dosyanın genelinde gemma4 daha isabetli: F1 0.91'e karşı 0.80, recall
0.87'ye karşı 0.74.

Canlı çalıştırmak istersen (~65 sn):

```powershell
vulnscan scan benchmark\cases\php\admin.php --lang tr
```

### Adım 8: Ölçüm sonuçları

```powershell
vulnscan compare
```

14 dosyalık benchmark: 7 açıklı ve 7 güvenli dosya, 47 etiketli açık. Söylenecek sayılar:

| Model | Sadece LLM | RAG + ipucu |
|---|---|---|
| gemma4:12b-it-qat (asıl model) | F1 0.75 | **F1 0.91** (precision 0.95, recall 0.87) |
| qwen2.5-coder:7b (hızlı model) | F1 0.39 | **F1 0.80** |

"RAG mı işe yarıyor, ipuçları mı?" sorusu için qwen2.5-coder:7b ile dört kombinasyonu da ölçtük:

| Mod | F1 | Güvenli dosyalarda yanlış alarm |
|---|---|---|
| Sadece LLM | 0.39 | 1 |
| Sadece RAG | 0.58 | **0** |
| Sadece ipucu | 0.70 | 11 |
| RAG + ipucu | **0.80** | 1 |

**Söyleyeceğin:** "İpuçları modele nereye bakacağını gösterip recall'ı artırıyor, ama tek başına model her
ipucunu açık sanıyor ve güvenli dosyalarda 11 yanlış alarm veriyor. RAG doğru CWE'yi ve güvenli kalıbı
gösteriyor; tek başına hiç yanlış alarm yok. İkisi birlikte en iyisi."

Metriklerin anlamı:
- **Precision:** bulduğu açıkların ne kadarı gerçek (az yanlış alarm).
- **Recall:** gerçek açıkların ne kadarını buldu (az kaçırma).
- **F1:** ikisinin dengeli ortalaması.

Bir bulgu ±4 satır yakınındaysa ve aynı CWE ailesindeyse doğru sayılıyor. Güvenli dosyalardaki her bulgu
yanlış alarm.

Bir de ilginç bulgu: gemma4 "güvenli" diye yazdığımız `profile_safe.php` dosyasında **gerçek bir CSRF
açığı** buldu. Oturumda token yoksa `hash_equals('', '')` true dönüyordu. Test dosyasını düzelttik.

### Adım 9: Sonraki adımlar

1. **CVE Docker (Vulhub):** Vulhub, gerçek CVE'ler için hazır Docker ortamları sunuyor. Plan şöyle:
   - Açıklı sürümün kaynak kodunu `vulnscan scan` ile tarayacağız.
   - Bulunan açığı çalışan konteynerde exploit ederek doğrulayacağız.
   - 0-day simülasyonu için modelin eğitim tarihinden sonra yayınlanmış CVE'leri seçeceğiz. Model bunları
     ezberlemiş olamaz.
2. **Fine-tuning (QLoRA):** `data/finetune/` hazır ama 216 örnek az. CVEfixes gibi gerçek CVE düzeltme
   commit'lerinden birkaç bin örneğe çıkıp 12 GB GPU'da 4-bit QLoRA ile eğiteceğiz. Hedef, en çok
   kaçırılan IDOR (sahiplik kontrolü eksikliği) ve race condition açıkları. Sonucu aynı `bench` ile
   ölçeceğiz.

---

## 6. Hocanın sorabileceği sorular

**"RAG'ı nasıl eğittiniz?"**
2. bölümdeki cevap. Kısası: model eğitilmez, bilgi tabanı indekslenir. 11.746 parçayı embedding'e çevirip
ChromaDB'ye yazdık, yaklaşık 4 dakika sürdü. Fine-tuning sonraki aşama ve verisi hazır.

**"Neden önce fine-tuning yapmadınız?"**
- Fine-tuning için binlerce kaliteli örnek gerekiyor, şu an 216 var. Az ve kötü veri modeli bozabiliyor:
  CyberNative örneğinde kodlama doğruluğu %59.8'den %21.5'e düştü.
- RAG'a veri eklemek dakikalar sürüyor, yeni CVE'ler hemen kullanılabiliyor. 4. adımdaki Jenkins açığı
  bir hafta önce yayınlandı ve RAG'da var.
- RAG'ın faydasını ölçtük: gemma4'te F1 0.75'ten 0.91'e, küçük modelde 0.39'dan 0.80'e çıktı.

**"Benchmark'taki cevaplar RAG'da var mı? Kopya olmuyor mu?"**
Hayır. Benchmark dosyaları ayrı yazılmış farklı uygulamalar (mağaza API'si, admin paneli ...). RAG'da aynı
açık türlerinin başka örnekleri var. Öğrencinin kitabında SQL injection örneği olması gibi, sınavın cevap
anahtarı değil. Cevap işaretleri modele gitmeden siliniyor. Yanlış alarmları ölçmek için açıklı dosyaların
güvenli kopyaları da test ediliyor.

**"Bu ölçümler ne kadar güvenilir?"**
Dürüst cevap: benchmark küçük (14 dosya, 47 açık) ve her koşu bir kez yapıldı. Bilmen gereken iki ayrıntı
var, ikisi de README'de yazılı:
- gemma4'ün sadece-LLM koşusunda JS dosyası bir Ollama hatasıyla ("token repeat limit") yarıda kesildi.
  JS hariç tutulsa bile RAG recall'ı 0.80'den 0.88'e çıkarıyor, yanlış alarmları 6'dan 2'ye indiriyor.
- gemma4'ün RAG koşusu ipucu kurallarının ilk sürümüyle yapıldı, diğer ipuçlu koşular geliştirilmiş
  sürümle. Yani karşılaştırma gemma4'ün aleyhine, buna rağmen en yüksek F1 onun.

Ayrıca benchmark'taki açıklar tek dosyalık, ders kitabı tarzı. Gerçek projelerde başarı daha düşük olur.
Vulhub adımı bunu ölçmek için.

**"Bu 0-day bulur mu? RAG sadece bilinen açıkları getirmez mi?"**
- 0-day, henüz bilinmeyen bir açık demek. Ama çoğu 0-day, bilinen bir açık türünün yeni bir üründeki yeni
  örneğidir, yeni bir uygulamadaki SQL injection gibi. RAG türü ve kalıbı öğretiyor, model yeni kodda o
  kalıbı arıyor. Benchmark dosyalarındaki açıklar da modelin hiç görmediği yeni kodlar.
- Klasik bir tehlikeli fonksiyonu olmayan mantık hataları için (IDOR, yetki eksikliği, race condition) model
  "thinking" modunda veri akışını adım adım izliyor. En zor sınıf bu. Gerçek 0-day testi Vulhub ile
  yapılacak.

**"Neden yerel LLM?"**
Şirket kodu gizlidir, bulut API'ye gönderilemez. Yerel modelde ücret yok, internet gerekmiyor, kod
bilgisayardan çıkmıyor.

**"Neden bu modeller?"**
RTX 3080 12 GB'a sığan modelleri ölçtük:
- **gemma4:12b-it-qat:** en iyi F1 (0.91), dosya başına ~76 sn.
- **qwen3.5:9b:** F1 0.89 ama daha yavaş (~106 sn).
- **qwen2.5-coder:7b:** F1 0.80 ama 15 kat hızlı (~5 sn).

İki kademeli kullanım öneriyoruz: büyük bir projeyi önce coder ile hızlıca tarayıp riskli dosyaları
gemma4 ile incelemek. Embedding için `qwen3-embedding:0.6b` seçtik: küçük (639 MB), kod ve çok dilli
metinle eğitilmiş, 1024 boyut.

**"Halüsinasyonu nasıl engelliyorsunuz?"**
- Cevap JSON şemasına uymak zorunda (Ollama'nın yapılandırılmış çıktı özelliği).
- Dosyada olmayan satır numarası veren bulgular atılıyor, güveni 0.3'ün altındakiler atılıyor.
- Sistem talimatı "referansta var diye raporlama" diyor.
- Parçalar arası tekrarlar eleniyor.
- Yanlış alarmlar güvenli dosyalarla ölçülüyor.

**"Semgrep, SonarQube gibi statik analiz araçları varken neden LLM?"**
Statik araçlar kurala dayanıyor. Kuralı olmayan iş mantığı hatalarını göremiyor ve çok yanlış alarm
veriyor. LLM bağlamı anlıyor ama kaçırabilir veya uydurabilir. Biz ikisini birleştiriyoruz: regex kuralları
"ipucu" oluyor, kararı LLM veriyor. Ablasyon tablosu bunun neden işe yaradığını gösteriyor.

**"Kaynak kod çok büyükse?"**
Dosyalar 220 satırlık, 30 satır örtüşen parçalara bölünüyor. Import satırları her parçaya bağlam olarak
ekleniyor. Modelin bağlam penceresi 24.576 token.

**"Dosyalar arası açıklar (bir dosyada girdi, başka dosyada sorgu)?"**
Şu an sınırlı, parça parça bakıyoruz. Bunu dürüstçe sınırlama olarak söyle. Çözüm fikri: çağrı grafiği
çıkarıp ilgili fonksiyonları aynı parçaya koymak.

**"Precision ve recall ne demek?"**
8. adımdaki açıklama.

---

## 7. Bir şey ters giderse

| Sorun | Çözüm |
|---|---|
| `doctor` "not reachable" diyor | Ollama uygulamasını aç (veya başka bir terminalde `ollama serve`) |
| İlk komut çok yavaş | Model GPU'ya yükleniyor (10-20 sn). Önceden ısındırmak bu yüzden |
| Sonuç bu rehberdekinden farklı | LLM çıktısı her seferinde birebir aynı değil. Kalıp aynı kalır: RAG'lı tarama daha çok ve daha doğru bulur. Kaydedilmiş sonuçlar `reports/bench_*.json` dosyalarında, tablo `README.md` dosyasında |
| `ingest` yarıda kesildi | Aynı komutu tekrar çalıştır, koleksiyonu baştan oluşturur |
| GPU belleği yetmiyor | GPU kullanan programları (oyun, tarayıcı sekmeleri) kapat. `ollama ps` yüklü modelleri gösterir |
| `vulnscan` komutu bulunamadı | Terminal yeniden açıldıysa kısayol fonksiyonunu tekrar tanımla. Proje klasöründe olduğundan emin ol |

---

## 8. Kavram sözlüğü

| Kavram | Kısaca |
|---|---|
| LLM | Büyük dil modeli. Metin üreten yapay zekâ modeli (bizde gemma4, qwen) |
| Token | Modelin okuduğu metin parçası (yaklaşık 3-4 karakter) |
| Bağlam penceresi (context window) | Modelin bir seferde görebildiği token sayısı (bizde 24.576) |
| Prompt / sistem prompt'u | Modele verilen metin / modelin rolünü ve kurallarını belirleyen kısım |
| Embedding | Metni anlamını temsil eden sayı vektörüne çevirme |
| Vektör veritabanı | Vektörleri saklayıp en yakınlarını hızlı bulan veritabanı (ChromaDB) |
| Cosine benzerliği | İki vektör arasındaki açıya dayalı benzerlik ölçüsü |
| Chunk (parça) | Uzun metnin veya kodun bölündüğü küçük parça |
| Top-k | Aramada getirilen en iyi k sonuç |
| BM25 | Anahtar kelime tabanlı klasik arama |
| Hibrit arama / RRF | Vektör ve kelime aramasını birleştirmek / iki sıralamayı birleştirme formülü |
| CWE | Açık türlerinin numaralı sözlüğü (CWE-89 = SQL injection) |
| CVE | Belirli bir üründeki belirli bir açığın kimliği (CVE-2021-44228 = Log4Shell) |
| CVSS | Açığın 0-10 arası önem puanı |
| NVD | ABD'nin resmi CVE veritabanı |
| CISA KEV | Sahada aktif istismar edildiği bilinen CVE'lerin listesi |
| OWASP | Web güvenliği topluluğu (Top 10, Cheat Sheets) |
| Source / sink | Güvenilmeyen verinin girdiği yer / tehlikeli şekilde kullanıldığı yer (`$_GET` → `system()`) |
| IDOR | Başkasının kaydına sadece ID değiştirerek erişebilmek (sahiplik kontrolü eksik) |
| Fine-tuning | Modelin ağırlıklarını yeni veriyle güncellemek |
| LoRA / QLoRA | Modelin sadece küçük ek katmanlarını eğiten hafif fine-tuning / 4-bit sıkıştırılmış model üzerinde LoRA |
| SFT | Soru-cevap çiftleriyle denetimli fine-tuning |
| QAT | Kuantizasyon farkındalıklı eğitim. `gemma4:12b-it-qat` 4-bit'e kalite kaybı az olacak şekilde eğitilmiş |
| Thinking modu | Modelin cevap vermeden önce adım adım akıl yürütmesi |
| Structured output | Modelin cevabını verilen JSON şemasına uydurması |
| SARIF | Statik analiz sonuçları için standart format (VS Code, GitHub) |
| Precision / recall / F1 | Doğruluk / kapsama / ikisinin dengesi |
| Ablasyon | Sistemin parçalarını tek tek kapatıp her birinin katkısını ölçmek |
