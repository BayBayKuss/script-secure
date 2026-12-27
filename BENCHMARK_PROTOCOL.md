# Çok Dilli Güvenlik Benchmark Protokolü

## Amaç

Bu benchmark, VulnScan'ın Ollama üzerinde çalışan yerel modeli ve RAG katmanıyla hedef kaynak kodundaki güvenlik açıklarını bulmasını ölçer. Modeli eğitmez. Sonuçlar dil ve CWE bazında ayrı raporlanır.

## Hedef kapsam

README'de desteklenen dokuz hedef:

| Dil | Kod ailesi | Dosya uzantısı |
|---|---|---|
| Python | Python | `.py` |
| JavaScript | JavaScript/Node.js | `.js` |
| TypeScript | JavaScript/Node.js ailesi | `.ts` |
| Java | JVM | `.java` |
| Kotlin | JVM ailesi | `.kt` |
| PHP | PHP | `.php` |
| C# | .NET | `.cs` |
| Go | Go | `.go` |
| Ruby | Ruby | `.rb` |

Her dil, benchmark raporlarında ayrı dil olarak kalır. TypeScript ve Kotlin için kodlama kuralları ve benchmark vakaları ayrıca bulunur; retrieval ve bazı statik ipuçları JavaScript ve Java ailelerindeki ortak API bilgisinden yararlanabilir.

İlk ortak güvenlik kapsamı:

| CWE | Açık türü | Ölçülen temel davranış |
|---|---|---|
| CWE-22 | Path Traversal | Kullanıcı girdisinin dosya yoluna güvenli sınır kontrolü olmadan ulaşması |
| CWE-78 | OS Command Injection | Kullanıcı girdisinin shell komutuna güvenli argüman ayrımı olmadan ulaşması |
| CWE-79 | XSS | Güvenilmeyen içeriğin uygun bağlamsal kodlama olmadan HTML'e yazılması |
| CWE-89 | SQL Injection | Kullanıcı girdisinin parametreleme olmadan SQL komutuna ulaşması |
| CWE-639 | IDOR / yetkilendirme kontrolü | Nesne kimliğiyle erişimde sahiplik/yetki koşulunun uygulanmaması |

## Vaka kümeleri ve mevcut sınırlar

- `dev`: 84 kaynak dosyası; 42 açık ve 42 güvenli dosya. Dokuz dilin her birinde beş CWE için en az bir gözden geçirilmiş açık/güvenli çift bulunur. Ek eski geliştirme örnekleri birden fazla CWE içerebilir.
- `holdout`: 90 kaynak dosyası; 45 açık ve 45 güvenli dosya. Dokuz dil × beş CWE matrisindeki her hücrede bir açık/güvenli çift vardır. `holdout_v4` ve `holdout_v6` vakaları geliştirme kümesindeki yeni çiftlerden farklı API/kod akışları kullanır.
- `baseline`: Önceden çalıştırılmış 50 dosyalık eski holdout. Bu tarihsel ölçüm 10 Aralık 2026'da alındı; artık son başarı ölçümü değildir ve ayar yapmak için kullanılmamalıdır.

Bir çiftin güvenli ve açık dosyaları aynı split ve `case_group_id` içinde tutulur. Validator ayrıca kaynak kodu hash'lerini, marker etiketlerini, CWE bilgisini, çift eşleşmesini ve dil/CWE matrisini denetler. İlk projeden gelen 14 geliştirme dosyasının upstream kökeni bilinmiyor; bunlar geliştirme split'inde tutulur. Validator bu köken belirsizliğini bildirirken yerel vaka gruplarının, hash'lerin ve split atamasının kontrollerini de yapar.

**İstatistiksel sınır:** Holdout'taki her dil/CWE hücresinde şimdilik yalnızca bir açık ve bir güvenli örnek vardır. Bu matris tam kapsamlı ilk kontrol sağlar, fakat tek başına o dildeki tespit başarısına dair güçlü istatistiksel genelleme sağlamaz. Vaka sayısı artırılırken aynı kod şablonunun kopyalarını çoğaltmak yerine farklı framework, source/sink API'si ve güvenli kullanım biçimleri eklenmelidir. İlk genişletme hedefi her hücre için en az 6 açık ve 6 güvenli vaka, sonrasında mümkünse farklı kaynak projelerden bağımsız vakalardır.

Benchmark kaynakları `benchmark/src/` altındadır. `VULN:CWE-...` marker'ları etiket üretiminde kullanılır ve analiz öncesi temizlenir. Güvenli vakaların beklenen CWE'si manifestte `safe_counterexample` alanında tutulur. Bu kaynaklar RAG bilgi tabanına eğitim örneği olarak eklenmez.

## Çalıştırma

Önce `.venv` etkin olsun, Ollama ve yapılandırmadaki yerel model/embedding modeli çalışır durumda olsun. Modelin GPU üzerinde çalışıp çalışmadığını Ollama ve NVIDIA araçlarıyla ayrıca kontrol edin.

```bash
# Statik kapsam, etiket, hash, eşleşmiş çift ve split kontrolü
.venv/bin/python scripts/benchmark_manifest.py validate

# Model gerektirmeyen testler
.venv/bin/python -m unittest discover -s tests

# Düzeltme ve prompt/RAG ayarı için yalnız geliştirme kümesi
.venv/bin/python -m vulnscan bench --split dev --model qwen2.5-coder:7b

# Eski, tarihsel 50 dosyalık karşılaştırma
.venv/bin/python -m vulnscan bench --split baseline --model qwen2.5-coder:7b

# Düzeltmeler bitince yeni, bağımsız holdout kümesini son kez çalıştır
.venv/bin/python -m vulnscan bench --split holdout --model qwen2.5-coder:7b
```

Raporlar yerel `reports/` dizinine yazılır ve Git'e eklenmez. Bir sonuç alınamadıysa, model/API hatası olduysa veya dosya kırpıldıysa bu çalışma başarılı sayılmaz; `errors` ve `truncated_chunks` alanları kontrol edilir.

## Sonuçları yorumlama ve düzeltme döngüsü

1. `benchmark/manifest.jsonl` içindeki etiket ve çiftleri validate edin.
2. Geliştirme benchmark'ında her false positive, false negative ve hatalı CWE/satır konumunu vaka bazında inceleyin.
3. Sorunu kök nedenine ayırın: dil algılama, statik ipucu, RAG retrieval, prompt/LLM yorumu, çıktı ayrıştırma veya etiket hatası.
4. Bir düzeltme ekleyin ve ilgili unit/regression testini yazın. Geliştirme benchmark'ını yeniden çalıştırıp diğer dil/CWE hücrelerinde gerileme olup olmadığını kontrol edin.
5. RAG veya model ayarlarını holdout sonuçlarına bakarak değiştirmeyin. Değişiklikler sabitlendikten sonra holdout'u tek son değerlendirme olarak çalıştırın.

Raporlardaki TP/FP/FN ve precision/recall/F1 hem toplam hem dil ve CWE kırılımında yorumlanır. Farklı CWE'deki bir bulgu, hedef CWE'nin false positive'i sayılmamalıdır; kendi CWE hücresinde raporlanır. Satır konumu başarısı `location_recall` ile, güvenli dosyalardaki bulgular `safe_file_fp` ile ayrıca izlenir. Otomatik üretilen düzeltmeler ayrıca insan tarafından güvenlik ve davranış korunumu açısından incelenmelidir.

## 10 Aralık 2026 doğrulama koşusu

Yerel `qwen2.5-coder:7b` modeli ve RAG+hints açıkken, 10 Aralık 2026 tarihinde GPU üzerinde iki koşu alındı. Ollama süreç listesi iki modelin de `%100 GPU` olarak yerleştiğini gösterdi. Her iki raporda da model/embedding API hatası ve kırpılmış chunk sayısı sıfırdı.

| Split | Dosya | TP | FP | FN | Precision | Recall | F1 | Konum recall | Güvenli dosya FP | Süre |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dev | 84 (82 etiket) | 69 | 24 | 13 | 0,742 | 0,841 | 0,789 | 0,927 | 17 | 512,7 sn |
| holdout | 90 (45 etiket) | 41 | 13 | 4 | 0,759 | 0,911 | 0,828 | 1,000 | 9 | 337,6 sn |

Holdout'ta dokuz dilin her birinde en az bir bulgu doğru CWE ve konumla eşleşti. Dört kaçırılan bulgunun tamamı CWE-79/XSS idi; Java, JavaScript, Kotlin ve TypeScript örnekleri model tarafından çoğunlukla CWE-89 olarak sınıflandırıldı. Güvenli örneklerde path traversal, SQLi ve birkaç diğer CWE için false positive'ler oluştu. Bu sonuçlar hata türlerini gösterir; her dil/CWE hücresinde tek açık örneği bulunduğundan performans garantisi veya güçlü istatistiksel genelleme değildir.

Raporlar üretildikten sonra yerel ve Git dışı `reports/` dizinine kaydedilir. Bu koşuların dosya adları `bench_qwen2.5-coder-7b_rag-hints_20261210-224421.json` (dev) ve `bench_qwen2.5-coder-7b_rag-hints_20261210-225018.json` (holdout) şeklindedir. Bunlar `rag.zip` içine konmaz.

## Kapsam dışı ve destek iddiası

Bu benchmark C ve C++ dillerini kapsamaz; bu uzantılar mevcut dil algılayıcıda ve README'deki destek listesinde yoktur. Bir dilin uzantısının tanınması, o dilde güvenlik tespitinin doğrulandığı anlamına gelmez. Son teslimde yalnızca gerçekten çalıştırılan dil/CWE hücreleri ve vaka sayıları doğrulanmış kapsam olarak belirtilmelidir.
