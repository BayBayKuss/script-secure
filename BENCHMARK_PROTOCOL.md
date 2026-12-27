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
- `final_v1`: 40 kaynak dosyası; 20 açık ve 20 güvenli dosya. Dört dil (Python, JavaScript, Java, Go) × beş CWE matrisindeki her hücrede bir açık/güvenli çift vardır. Dosyalar ayarlar dondurulana kadar yayımlanmadı ve ayar yapmak için kullanılmadı.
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

# Daha önce sonuçları incelenen holdout için yeniden ölçüm (final testi değildir)
.venv/bin/python -m vulnscan bench --split holdout --model qwen2.5-coder:7b
```

Raporlar yerel `reports/` dizinine yazılır ve Git'e eklenmez. Bir sonuç alınamadıysa, model/API hatası olduysa veya dosya kırpıldıysa bu çalışma başarılı sayılmaz; `errors` ve `truncated_chunks` alanları kontrol edilir.

## Sonuçları yorumlama ve düzeltme döngüsü

1. `benchmark/manifest.jsonl` içindeki etiket ve çiftleri validate edin.
2. Geliştirme benchmark'ında her false positive, false negative ve hatalı CWE/satır konumunu vaka bazında inceleyin.
3. Sorunu kök nedenine ayırın: dil algılama, statik ipucu, RAG retrieval, prompt/LLM yorumu, çıktı ayrıştırma veya etiket hatası.
4. Bir düzeltme ekleyin ve ilgili unit/regression testini yazın. Geliştirme benchmark'ını yeniden çalıştırıp diğer dil/CWE hücrelerinde gerileme olup olmadığını kontrol edin.
5. RAG veya model ayarlarını holdout sonuçlarına bakarak değiştirmeyin. Final değerlendirmesi için ayarlar sabitlenene kadar hiç incelenmemiş bağımsız vakalar kullanın.

Raporlardaki TP/FP/FN ve precision/recall/F1 hem toplam hem dil ve CWE kırılımında yorumlanır. Farklı CWE'deki bir bulgu, hedef CWE'nin false positive'i sayılmamalıdır; kendi CWE hücresinde raporlanır. Satır konumu başarısı `location_recall` ile, güvenli dosyalardaki toplam yanlış alarm sayısı `safe_file_fp` ile izlenir. En az bir yanlış alarm alan güvenli dosya sayısı `safe_files_with_fp`, payda ise `safe_files` alanındadır. Otomatik üretilen düzeltmeler ayrıca insan tarafından güvenlik ve davranış korunumu açısından incelenmelidir.

## Dosya adı sızıntısı ve geçerli ölçümler

10 Aralık 2026 tarihli geliştirme ve holdout sonuçları geçersizdir. Model, kaynak dosyanın adından beklenen sınıfı ve CWE numarasını öğrenebiliyordu. Eski skorlar sunumda veya model karşılaştırmasında kullanılmamalıdır. Geçerli final sonucu aşağıdaki "27 Aralık 2026: final testi" bölümündedir.

`bench`, split ve `--only` seçimini gerçek yollarla yapar. Etiketleri temizlenmiş dosyaları geçici bir dizine kopyalayıp tarayıcıya yalnızca `java/file_012.java` gibi adlar verir. Dosyalar, açık ve güvenli örneklerin tek ve çift numaralara denk gelmesini önlemek için yolun SHA-256 özetine göre sıralanır. Bulgular, parça istatistikleri, hatalar ve isteğe bağlı JSONL izleri özgün yollara geri çevrilir. Bu işlem yalnızca `bench` için geçerlidir. Etiketli kaynakları doğrudan `scan` ile değerlendirmeyin.

Kod gövdesi, satır sonundaki etiketler dışında olduğu gibi kalır. Eski geliştirme örneklerinde `ReportControllerSafe` gibi sınıf adları ipucu verebilir. `yaml.safe_load` gibi gerçek API adlarını silmek ise kodun anlamını değiştirir. Bu nedenle nötr dosya adları, içerikte hiçbir ipucu bulunmadığını garanti etmez.

Karşılaştırma için raporda `filename_policy` değeri `neutral-v1` olmalıdır. `compare` eski raporları atlar. Aynı veri kümesini, split'i ve ayarları kullandığınızı ayrıca doğrulayın. Önceden sonuçları incelenmiş bir küme, adları değiştirildiğinde yeniden bağımsız bir final testine dönüşmez.

## 27 Aralık 2026 geliştirme koşusu

WSL'de 84 dosyalık `dev` kümesi üzerinde `qwen2.5-coder:7b`, `bge-m3:latest`, RAG ve statik ipuçlarıyla ölçüm yapıldı. İlk iki koleksiyon kullanıldı. 84 parçanın tamamında özgün rapor yolları ve JSONL izleri eşleşti. Model hatası veya kırpılan yanıt yoktu.

| Küme | TP | FP | FN | Precision | Recall | F1 | Yanlış alarm alan güvenli dosya | Güvenli dosyalardaki toplam alarm |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dev | 72 | 33 | 10 | 0,686 | 0,878 | 0,770 | 24 / 42 | 30 |

**Bu bir geliştirme ölçümüdür.** Güvenli dosyaların yarısından fazlasında en az bir yanlış alarm oluştu. Bu sonuçtan final başarısı çıkarılamaz. [Öneri incelemesi](DUZELTME_INCELEMESI.md) doğru bir tespitin neden her zaman uygulanabilir bir düzeltme üretmediğini gösterir.

Koşuda kullanılan [kaynak sürümü](https://github.com/BayBayKuss/script-secure/tree/085728f) ZIP'ten açıldı. Arşivde `.git` bulunmadığından rapordaki `git_commit` boştur. Veri kümesinin `corpus_sha256` değeri `b9da3be727144046a5abd88fcc42806c2158474fdc11106d8f0381fd533b4e34` olarak kaydedildi.

## 27 Aralık 2026: ikinci kontrol ve ipucu sorma adımlarından sonra

Bulguları gizleyebilen statik filtreler varsayılan olarak kapatıldı, HTML çıktısını anlatan CWE-89 etiketleri CWE-79 olarak düzeltildi ve her bulguyu yeniden soran ikinci kontrol adımı eklendi. Son olarak, statik ipucu olan ama bulgu çıkmayan satırları modele tek tek soran bir adım eklendi. Ayarlar yalnızca `dev` kümesiyle yapıldı. Tablodaki koşularda dosya adları nötrdü, model hatası veya kırpılan yanıt yoktu. İki istisna: "İkinci kontrol açık, RAG kapalı" ve "161 örnek çifti (varsayılan)" koşularında birer yanıt kırpıldı.

| Küme | Sürüm | TP | FP | FN | Precision | Recall | F1 | Yanlış alarm alan güvenli dosya |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| dev | İkinci kontrol kapalı | 70 | 39 | 12 | 0,642 | 0,854 | 0,733 | 28 / 42 |
| dev | İkinci kontrol açık | 68 | 14 | 14 | 0,829 | 0,829 | 0,829 | 11 / 42 |
| dev | İkinci kontrol açık, RAG kapalı | 68 | 8 | 14 | 0,895 | 0,829 | 0,861 | 6 / 42 |
| dev | İkinci kontrol ve ipucu sorma açık, eski 109 örnek çifti | 73 | 17 | 9 | 0,811 | 0,890 | 0,849 | 11 / 42 |
| dev | Aynı ayarlar, RAG kapalı | 74 | 17 | 8 | 0,813 | 0,902 | 0,855 | 11 / 42 |
| dev | **Aynı ayarlar, 161 örnek çifti (varsayılan)** | 72 | 15 | 10 | 0,828 | 0,878 | 0,852 | 11 / 42 |
| dev | 161 örnek çifti, konu tabanlı arama (alınmadı) | 72 | 18 | 10 | 0,800 | 0,878 | 0,837 | 14 / 42 |
| holdout (regresyon) | İkinci kontrol açık, ipucu sorma yok | 44 | 11 | 1 | 0,800 | 0,978 | 0,880 | 11 / 45 |
| holdout (regresyon) | İpucu sorma açık, eski 109 örnek çifti | 44 | 11 | 1 | 0,800 | 0,978 | 0,880 | 10 / 45 |

- İkinci kontrol `dev` kümesinde 27 bulguyu eledi. Bunların 25'i yanlış alarm, 2'si gerçek açıktı.
- İpucu sorma adımı `dev` kümesinde 6 gerçek açık yakaladı ve taramayı yaklaşık 2 dakika uzattı.
- Genişletilmiş ipucu kuralları da denendi (F1 0,847). Kazanç getirmediği için alınmadı.
- RAG bu küçük kümede doğruluğu ölçülebilir biçimde artırmadı. RAG açık ve kapalı koşular arasındaki fark birkaç bulgudur ve sonuçlar pratikte eşittir.
- Bilgi tabanına dokuz dil için 52 yeni açık/güvenli örnek çifti eklendi (109'dan 161'e). Yazarlara benchmark dosyalarını açmamaları söylendi. Her çifti yazandan farklı bir yapay zekâ modeli inceledi. Eski holdout dosyalarına çok benzeyen iki Go çifti çıkarıldı. Yanlış alarm 17'den 15'e indi, kaçan açık 9'dan 10'a çıktı. Bu fark bir iyileşme kanıtı sayılmaz.
- Statik ipucu olmayan dosyalara konuya göre örnek getiren arama denendi. Yanlış alarmı artırdığı için alınmadı.
- 161 çiftli sürüm eski holdout kümesinde yeniden ölçülmedi.
- Holdout sonuçları daha önce incelendiği için bu satır bağımsız final skoru değildir.
- Ölçümler bench ile aynı puanlamayı ve nötr adları kullanan ayrı bir betikle alındı. `bench` koşularında dosya sırası farklı olduğundan küçük farklar görülebilir.

## 27 Aralık 2026: final testi

`final_v1` dosyaları iki sürümde birer kez tarandı. Her iki sürüm de dosyalar yayımlanmadan önce dondurulmuştu. Sonuçlar görüldükten sonra ayar değiştirilmedi. Model hatası veya kırpılan yanıt yoktu.

| Koşu | TP | FP | FN | Precision | Recall | F1 | Yanlış alarm alan güvenli dosya |
|---|---:|---:|---:|---:|---:|---:|---:|
| **İlk final koşusu**, sürüm `6584587` ([rapor](reports/bench_qwen2.5-coder-7b_rag-hints-followup-verify_20261227-205912.json)) | 11 | 2 | 9 | 0,846 | 0,550 | 0,667 | 1 / 20 |
| **Teslim edilen sürüm**, `19af34a` ile aynı kod ve bilgi tabanı ([rapor](reports/bench_qwen2.5-coder-7b_rag-hints-followup-verify_20261227-212559.json)) | 12 | 5 | 8 | 0,706 | 0,600 | 0,649 | 5 / 20 |

İkinci raporda `git_commit` değeri `14825ab` görünür. Bu kayıt `19af34a` üzerine yalnızca test dosyalarını ve ilk final raporunu ekler.

- İki koşu farklı bilgisayarlarda yapıldı. 40 dosyanın 30'unda statik ipucu bulunmadığı için modele RAG bağlamı verilmedi. İki koşu arasındaki farkların çoğu bu dosyalardadır ve yeni örnek çiftlerinden kaynaklanamaz. Bu nedenle tablo iki bilgi tabanından birinin daha iyi olduğunu göstermez.
- Final F1 değeri `dev` kümesindeki yaklaşık 0,85'ten belirgin biçimde düşüktür. Ayarlar `dev` ile yapıldığından `dev` sonucu iyimserdir.
- İlk koşuda kaçan 9 açığın 4'ü hiç bulunmadı, 4'ü bulundu ama ikinci kontrolde yanlışlıkla elendi, 1'i ise iki satır yukarıda bildirildiği için eşleşmedi. İkinci kontrol aynı koşuda 5 yanlış alarmı da eledi.
- En zayıf tür CWE-639'dur (sahiplik kontrolü): iki koşuda da 4 açığın 1'i bulundu.
- Her dil/CWE hücresinde tek bir açık vardır. Sonuç küçük bir örneklemdir ve dil bazında başarı iddiası için yeterli değildir. PHP, C#, Ruby, TypeScript ve Kotlin bu testte yoktur.

Bilinen iki geliştirme yönü: ipucu olmayan dosyalara da yararlı bağlam getirmek ve ikinci kontrolün gerçek açıkları elemesini azaltmak. Bundan sonra yapılacak ayarlar için `final_v1` bağımsız test sayılmaz; yeni ve görülmemiş vakalar gerekir.

## Kapsam dışı ve destek iddiası

Bu benchmark C ve C++ dillerini kapsamaz; bu uzantılar mevcut dil algılayıcıda ve README'deki destek listesinde yoktur. Bir dilin uzantısının tanınması, o dilde güvenlik tespitinin doğrulandığı anlamına gelmez. Son teslimde yalnızca gerçekten çalıştırılan dil/CWE hücreleri ve vaka sayıları doğrulanmış kapsam olarak belirtilmelidir.
