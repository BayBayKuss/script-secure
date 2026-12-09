# VulnScan RAG İyileştirme Planı

Bu belge, VulnScan'in RAG'li kod güvenliği taramasını sistematik biçimde iyileştirmek için uygulanabilir iş sırası, ölçüm yöntemi ve karar eşiklerini tanımlar. Amaç yalnızca daha fazla doküman eklemek değil; doğru kod örneklerini doğru chunk'a getirip modele az, alakalı ve dengeli bağlam vermektir.

## Uygulanabilir ana yol haritası (2026-12-09)

Bu bölüm, uzun teknik planın ekipçe izlenecek kısa karar akışıdır. Bugünkü amaç RAG'in gerçekten fayda sağladığı durumları bulup sistemi kanıtla iyileştirmektir. Eldeki sonuçlar küçük ve kaynak çeşitliliği sınırlı olduğundan şu an “RAG genel olarak daha iyi” sonucu çıkarılamaz. Öğretim elemanının paylaşılan teslim mesajında istenenler GitHub bağlantısı, `rag.zip`, çalıştırma/uygulama anlatımlı Markdown ve README teslim bilgileridir; sunum veya ayrı rapor talebi bu mesajda yer almıyor. Bu plandaki ölçüm raporu ekip içi teknik kayıt ve yeniden üretilebilirlik içindir.

### Aşama 1 — Mevcut kanıtı sabitle ve hatayı anla

1. Ana RAG ve no-RAG ayarlarını, model/embedding sürümünü, index manifestini ve benchmark manifest hash'lerini sabit kaydet. Her karşılaştırma aynı dosya listesi ve GPU koşulunda eşleşmiş olsun.
2. İlk olarak RAG'in kararını değiştirdiği vakaları incele: 400-vaka OWASP Java ölçümündeki beş yeni safe CWE-89 alarmı, önceki paired ölçümde değişen vakalar ve hazırlanmış kör SQLi formları. İki kişi önce cevabı görmeden source → transform/guard → sink akışını ve getirilen örneğin mekanizma uygunluğunu işaretlesin; sonra cevap anahtarıyla uzlaştırılsın.
3. Retrieval judgement için 50 query / 360 pooled candidate paketi var, ancak sıfır insan etiketi mevcut. Önce iki kişinin en çok hata ile ilişkili SQLi vakalarını etiketlemesi, ardından 360 adayı tamamlaması gerekir. Puanlama öncesi cevaba/model kararına bakılmamalı.
4. Her değişen kararı şu nedenlerden biriyle sınıflandır: retrieval yanlış/eksik; retrieved örnek alakalı ama model akışı yanlış yorumladı; safe guard bağlamda yok; chunk gerekli çağıran/validator'ı içermiyor; satır konumu yanlış; gerçek belirsiz vaka. Bu ayrım yapılmadan yeni embedding modeli, prompt veya korpus kaydı ekleme.

**Çıkış kapısı:** Etiketli akış incelemesi ve retrieval relevansı, en azından SQLi false-positive'lerinin nedenini gösterecek kadar tamamlanmış olmalı. Aksi hâlde sıradaki iş daha çok ayar denemek değil, eksik etiketleri tamamlamaktır.

### Aşama 2 — Test kümesini büyüt, ama bağımsız çeşitlilikle

Mevcut 30 kontrollü dev dosyası ve 50 kontrollü holdout dosyası hata ayıklamak için işe yarar; gerçek kaynak çeşitliliğini temsil etmez. OWASP'ın 400 dosyası aynı Java benchmark ailesinden, Juliet'in 52 vaka/13 template gruplu holdout'u ise tek sentetik aileden gelir. Dosya sayısını artırmak tek başına örneklem sorununu çözmez.

1. Yeni vakaları `case_id`, dil, framework, CWE, safe/vulnerable, source, transform/guard, sink, doğru satır aralığı, provenance, lisans, upstream revision ve `group_id` ile kaydet. Aynı repo, CVE, benchmark template'i ve türev kopyalar aynı group içinde kalmalı.
2. Önce hata etiketlerinin gösterdiği boşlukları doldur. İlk kapsamı mevcut beş CWE ile sınırla; her hücreyi (dil × CWE × kaynak/guard/sink mekanizması × safe/vulnerable) say. Zayıf etiketli, birbirine çok benzeyen veya lisansı belirsiz örnekleri sayıyı doldurmak için ekleme.
3. İlk büyütme hedefi her desteklenen dilde eşit sayıda dosya değil; en az 3 bağımsız source-group içeren, her seçilen dil/CWE hücresinde güvenli ve açık akışlar bulunan bir dev havuzudur. İlk hedef 100 açık + 100 güvenli vaka olarak tutulabilir, ancak bunların birkaç kaynaktan gelen tekrarlarıysa hedef karşılanmış sayılmaz. Önce Java CWE-89'da OWASP/Juliet dışı kaynak veya yeni template grubu; sonra en iyi temsil edilen ikinci dil/CWE hücresine geç.
4. OWASP GPL içeriğini MIT teslim arşivine kopyalama. Harici adapter ile tara; benchmark'tan yalnızca kendi kodumuz, adapter, manifest/hash ve lisans/provenance açıklamasını teslim et. Yeni her kaynağın lisansı ve kullanım hakkı incelensin.
5. `group_id` bazında dev/validation/holdout ayır. Holdout kaynak grupları deney yapanlardan kapalı kalsın. Aynı upstream proje/template'in safe ve vulnerable varyantlarını farklı split'lere koyma.

**Çıkış kapısı:** Bir sonraki tuning döngüsünden önce yeni dev grubunun kaynağı/etiketi doğrulanmış, split sızıntısı kontrol edilmiş ve en azından ana hata hücrelerinde yeterli safe/vulnerable örnek bulunmuş olmalı. Gerçek kaynak bulunamazsa kontrollü sentetik örnekler yalnız keşif/test olarak adlandırılmalı; genelleme iddiası yapılmamalı.

### Aşama 3 — Retrieval kalitesini dar deneylerle düzelt

1. İnsan etiketli query/candidate havuzunda mevcut RRF'yi BM25 ve dense sonuçlarıyla karşılaştır. Öncelik mekanizma relevance Recall@k, nDCG, safe counterexample coverage ve yanlış CWE/language eşleşmeleridir; metadata proxy tek başına seçim ölçütü değildir.
2. Etiketler hata nedenini gösterirse bir seferde tek değişken dene: örnek metni/chunk kapsamı, dil/CWE filtresi, pair seçimi, top-k, BM25-dense ağırlığı veya knowledge bağlamı. En fazla iki güçlü aday tam dev taramasına geçsin.
3. Retrieval-only kazanımı uçtan uca tarama kazanımı gibi sunma. Her adayda aynı vakalarda no-RAG ve mevcut RAG ile paired karşılaştırma yap: TP/FP/FN, precision/recall/F1, safe-file FP, CWE/dil kırılımı, satır localization, prompt token/context ve süre.
4. Retrieval değişikliği yalnız alakalı belgeyi ilk sıralara getirmekle kabul edilmez. Modelin safe akışı daha az yanlış alarm vermesi veya aynı yanlış alarm seviyesinde daha fazla açığı doğru satırda yakalaması gerekir.
5. **Ölçüldü ve uygulandı:** 400 OWASP-vaka retrieval akışında 539 embedding girdisinin 72'si tam tekrar (%13,4); yalnız exact embedding cache'i süreyi 59,06 sn'den 58,59 sn'ye indirdi ve tek başına anlamlı değildi. Bu nedenle chunk başına Ollama isteği yerine 64 chunk'taki sorguları topluca embed eden prefetch eklendi. Cache kapalı iki koşu ortalama 59,50 sn, prefetch iki koşu ortalama 24,17 sn sürdü (−%59,4); ters deney sırasındaki süreler de aynı aralıkta kaldı. Çok dilli 30-dev-file/30-chunk kontrolü yedi dilin tamamında 6,34 sn'den 2,67 sn'ye indi; seçimler ve izler eşleşti. Gerçek Scanner'da 8 dosyalı pilot alanları doldurdu, ancak aynı cache-kapalı config'in tekrarı bir CWE-22 kararında değişti; temperature=0/seed=42 tek başına model çıktısının tam deterministik olduğunu garanti etmedi. Bu pilot full-scan hız/kalite kazancı kanıtı değildir. Desteklenen hız sonucu retrieval-only ölçümleridir.

**Ön kabul eşiği:** Dev'de safe-file FP azalırken vulnerable TP düşmemeli/FN artmamalı; aksi yönde takas varsa deneyden önce ekipçe belirlenen maliyet eşiği kullanılmalı. F1 tek başına karar vermek için yeterli değil. Prompt/token ve süre de kaydedilmeli.

### Aşama 4 — Korpus/indeks değişikliklerini denetle

Her yeni kod örneği veya bilgi belgesi için kaynak/lisans, mechanism labels, pair/group, safe/vulnerable gerekçesi ve insan inceleme durumu zorunlu olsun. Exact/normalized duplicate ve source-group sızıntısı denetimi yap. İndeksi izole dizinde yeniden kur; aktif index'i ancak aday dev'de kabul ölçütlerini karşıladıktan sonra değiştir. Korpus büyüklüğünü başarı metriği sayma.

### Aşama 5 — Adayı dondur ve bağımsız son doğrulama yap

Dev'de seçilen tek profilin model, prompt, corpus, retrieval ve config hash'lerini dondur. Daha önce tuning'de kullanılmamış repository/template gruplarından kilitli bir holdout oluştur; aynı grup split denetimini ve ground-truth review'ünü yap. No-RAG ve aday RAG'i bir kez eşleşmiş koşullarda çalıştır. Sonuca baktıktan sonra ayar değişirse bu holdout artık bağımsız final kanıtı değildir; yeni holdout gerekir.

### Aşama 6 — Teslimle eşleştir

Uygulama, indeksleme adımları, örnek çalıştırma ve sınırlamalar Markdown tutorial'da; ekip/grup/lisans bilgileri README'de bulunsun. Benchmark kaynak kodu/ham verileri ve yerel raporlar zip'e girmesin. Kaynak veya doküman değişikliği sonrası `rag.zip` yeniden üretilip içeriği/zip bütünlüğü kontrol edilsin. Hocanın mevcut mesajı ayrı sunum/araştırma raporu istemiyor; repodaki iyileştirme raporu bu teslim gereksiniminin yerine geçmesi için değil, ekip içi teknik kanıtı saklamak için tutuluyor.

### Şu an yapılacak ilk işler

1. `reports/owasp_sqli_review_400/` içindeki beş vakayı ve `reports/retrieval_judgements_dev_sheet.jsonl` içindeki retrieval adaylarını iki bağımsız kişi etiketlesin; henüz boş olan insan değerlendirmesini tamamlayın.
2. Anlaşmazlıkları answer key'i açtıktan sonra uzlaştırıp en sık hata mekanizmasını çıkarın.
3. Yeni kaynakları toplarken önce Java CWE-89 mekanizma çeşitliliği ve bağımsız `group_id` boşluğunu kapatın; toplam dosya sayısını değil group/cell kapsamını raporlayın.
4. Etiketlerin önerdiği en fazla iki retrieval adayını dev'de ölçün; varsayılanı değiştirmeyin.
5. Uygun aday bulunursa dondurup yeni kaynak grubunda holdout değerlendirmesine geçin. Aday bulunamazsa mevcut RAG davranışını koruyup sınırlamayı dokümante edin.

### Güncel tanı: paired-consistent adayının reddi ve sıradaki deney

2026-12-09 tarihli 100 dosyalık OWASP Java CWE-89 geliştirme karşılaştırmasında, aynı 50 vulnerable / 50 safe dosya ve aynı model/index ile `paired` 50 TP / 46 FP / 0 FN; deneysel `paired_consistent` 45 TP / 40 FP / 5 FN verdi. Aday altı safe-file alarmını kaldırırken beş gerçek vulnerable tespiti de kaybetti; önceden belirlenen “TP düşmesin / FN artmasın” kabul kapısını geçmedi. Varsayılan `paired` olarak kalmalıdır.

Beş kayıp vakanın hepsinde modelin önceki bulgusu, Java SQL sorgusuna `bar` değişkeninin birleştirildiği benzer bir satırı işaretliyordu. Bu bulgu tek başına `bar` değerinin her vakada dış kullanıcı girdisi olduğunu kanıtlamaz; ancak adayın aynı curated safe/vulnerable pair'ini seçerek verdiği güvenli sabit/değer bağlamının, gerçek tainted-flow kanıtını bastırıp bastırmadığını incelemek için güçlü bir hata kümesidir. 11 sonucu değişen dosyanın altısı safe alarmını bıraktı, beşi vulnerable tespitini kaybetti. Sonuçlar aynı OWASP kaynak ailesinin dev ölçümüdür; bağımsız holdout kanıtı değildir.

**Sıradaki uygulama sırası:**

1. İki reviewer, `reports/owasp_sqli_review_current_index/` içindeki mevcut indeksin gerçek retrieval context'ini gösteren beş vakayı, bulgu/ground-truth cevap anahtarını görmeden tamamlasın. Mevcut formlar dolu değil; etiketleri başkasının yerine üretmeyin.
2. Review formunda her vaka için kaynağı, dönüşüm/guard'ı ve sink'i ayrı işaretleyin; `bar`'ın nereden geldiğini kanıtlayan veri akışı kod parçasının içerikte bulunup bulunmadığını not edin. “SQL string concat var” ile “attacker-controlled SQLi kanıtlandı” aynı etiket değildir.
3. Cevap anahtarını ancak iki form gönderildikten sonra açın; anlaşmazlıkları uzlaştırın. Retrieval relevance formu da boşsa önce hata ile ilişkili SQLi query'lerini etiketleyin; bütün 360 adayı etiketlemekten önce, paired ve paired-consistent seçimlerinin dayanaklarının mekanizma uygunluğunu değerlendirin.
4. İnsan incelemesi mevcut açıklamayı desteklerse, yeni tek değişkenli aday olarak **paired-consistent yerine safe counterexample + flow-relevant vulnerable example** tasarımını veya source/sink taint sinyaliyle yalnız yanlış safe contrast'ı eleme tasarımını izole index/config'de kurun. Mevcut code-example havuzunda gerekli taint-flow örneği yoksa önce lisansı/provenance'ı doğrulanmış örnek ekleyin; retrieval reranker ile olmayan kanıtı üretmeye çalışmayın.
5. Adayı önce aynı 100 dev dosyasında çalıştırın. Kabul için vulnerable TP/FN kötüleşmemeli; safe-file FP azalmıyorsa, retrieval relevance için insan puanı anlamlı artmıyorsa veya önemli diller/CWE'lerde regresyon varsa reddedin. Generation değişkenliği nedeniyle değişen vakaları aynı config'te en az ikinci koşuda kararlı olup olmadıkları ayrıca görün.
6. İki adaydan fazlasını tam dev scan'e taşımayın. Kabul edilen tek profil varsa ancak o zaman önceden dokunulmamış kaynak/template gruplarından holdout'a geçin. Mevcut 52 Juliet holdout ve 50 kontrollü fixture holdout, bu deneyden sonra bağımsızlığı doğrulanmadan yeni final holdout sayılmaz.

Bu deney beklerken faydalı paralel iş, daha fazla rastgele örnek/ayar denemek değil; benchmark case'lerinin akış etiketlerini, bağımsız kaynak gruplarını ve diller × CWE × mekanizma kapsama tablosunu iyileştirmektir. İnsan formları tamamlanmadan `paired_consistent` kodunu varsayılanlaştırmayın veya bu adayın sonucu teslim dokümanlarında RAG kalitesi iyileşmesi olarak sunulmasın.

## Uygulama durumu

Bu plan uygulanıyor; tamamlanmış sayılmamalıdır. İlk uygulama turunda benchmark manifesti ve split denetleyicisi eklendi, bir exact-copy dev/holdout sızıntısı bulunup dev örneği değiştirildi, benchmark raporlarına config/corpus/manifest hash'leri eklendi ve per-chunk retrieval trace özelliği geliştirildi. OWASP BenchmarkJava yerelde `data/external/` altında, GPL-2.0 kaynak kodu yeniden dağıtılmadan kullanılmak üzere checkout edildi; dört CWE'den dengeli geliştirme örnekleri için dosya-seviyesi adapter eklendi. İlk 40-vaka pilotunda no-RAG F1 0,593, eski RAG politikası F1 0,560 verdi. Trace alakasız knowledge'ın ipucusuz chunk'lara eklendiğini gösterince `knowledge_without_hints=false` varsayılanı kondu; aynı 40 dosyada güncel paired koşular eşit TP/FP/FN verdi. Daha sonra 200-vakalık eşleşmiş OWASP geliştirme ölçümü tamamlandı: no-RAG F1 0,622; paired RAG F1 0,636, fakat +5 safe-file FP ve +63.961 prompt tokenı. SQLi'de safe-only ve examples-only profilleri 25/25 safe-file FP verdi; knowledge-only iki TP ve iki safe FP'yi azalttı, F1'i de düşürdü. Bu sonuç RAG'in dar bir SQLi recall kazanımı verebildiğini ancak genel iyileşme kanıtlamadığını gösterir. Tüm OWASP sonuçları tek Java dataset'ine ait dosya-seviyesi geliştirme ölçümüdür, bağımsız holdout değildir.

İlk retrieval trace, ipucu olmayan OWASP Java chunk'larında code-example retrieval yapılmadığını ancak ilgisiz genel knowledge belgelerinin (ör. CWE-79 XSS) eklendiğini gösterdi. `knowledge_without_hints=false` ve `knowledge_semantic_fallback=false` ile temelsiz bağlam kapatıldı. Güncel Java hint'i ve pair fallback ile 10 CWE-22 dosyalık koşuda ve ardından aynı 40 dosyalık tam koşuda RAG/no-RAG metrikleri eşit kaldı. Son 40 dosyalık ölçümde her iki koşul TP/FP/FN=18/19/2, F1=0,632; RAG 76.539 prompt tokenı ve 66.506 context karakteri kullandı (no-RAG 62.852 token), süreler 312,0 ve 234,5 sn idi. Trace'te 17 hint'li chunk'ın tümünde safe/vulnerable pair var; 23 hint'siz chunk bağlamsız kaldı. Pair kapsamı düzeldi ama uçtan uca skor artmadı; RAG bu ölçümde daha fazla token ve tek koşuda daha uzun süre kullandı. Ayrıntı ve sınırlamalar [rapor §11](RAG_IMPROVEMENT_REPORT.md#11-owasp-benchmarkjava-dosya-seviyesi-geliştirme-pilotu) son alt bölümündedir.

Ön testte `python/notes_api_safe.py` için RAG'siz tarama 0 FP üretirken, mevcut RAG ve `safe_only` varyantı üçer FP üretti; örnek sayısını/top-k değerini artırmak da bu dosyada FP'yi azaltmadı. Bu nedenle `safe_only` varsayılan yapılmadı ve mevcut `paired` davranışı korundu. Bu tek dosya tanılaması RAG'in genel olarak kötü olduğunu kanıtlamaz; fakat RAG'in güvenli bağlamı modele doğru kullandırıp kullandırmadığını tam dev setinde ablation ile ölçmeyi öncelikli hale getirir.

Manifestteki 50 `holdout_v2` dosyası ve 30 dev dosyası CWE marker'ı, source/sink akışı, güvenli karşı örnekteki kontrol, pair membership ve API/framework ipuçlarına göre elle incelendi. Dev'deki 16 fixture'ın 8 çifti `153d988` takım commit'ine kadar izlenip pair source-group olarak kaydedildi. Diğer 14 dosyanın initial commit'i doğrulandı, ancak commit yazarı ve dış kaynak belirtmediği için provenance unknown; bunların source group'u doğrulanamıyor. Code-flow metadata review 80/80 tamam, fakat bu kontrollü repo fixture'ları bağımsız upstream source-group ayrımını kanıtlamaz. Multi-CWE safe counterexample'ları için 109 sorguluk dev retrieval ölçümü BM25-only hedef örnek-türü Recall@1/3 değerlerinde 4x RRF'i az farkla geçti; metadata proxy'si olduğu için ranking ayarını değiştirmedik.

## 1. Proje durumu ve hedef

### Bugünkü başlangıç noktası

- Uygulama Python; tarama dili kapsamı şu an Python, JavaScript/TypeScript, PHP, Java/Kotlin, C#, Go ve Ruby'dir. C ve C++ bu listede yoktur.
- Benchmarkta `dev`: 30 dosya, 55 açık etiketi, 15 güvenli dosya. `holdout`: 50 dosya, 25 açık etiketi, 25 güvenli dosya. Holdout her biri beşer örnek içeren CWE-22, CWE-78, CWE-79, CWE-89 ve CWE-639 kümelerinden oluşur.
- Holdout v2 örnekleri proje için kontrollü yazılmış fixture'lardır; ayrı gerçek projelerden toplanmamıştır. Bu yüzden 50 dosya sayısı veri çeşitliliğinin yeterli olduğu anlamına gelmez.
- İndeks yaklaşık 765 kod örneği ve 5.642 knowledge kaydı içeriyor; CVE koleksiyonu şu an boş. İndeks sayısı tek başına retrieval kalitesi göstergesi değildir.
- Son ölçümde RAG'siz koşul F1 0,840; RAG+hints 0,807 aldı. RAG iki ilave etiketi yakalarken beş fazla FP üretti, güvenli dosya FP'si 2'den 7'ye çıktı, ortalama süre yaklaşık 67 saniye uzadı ve prompt tokenları 41.211'den 71.085'e çıktı. Önceki prompt adayı holdout'ta daha iyi sonuç vermediği için geri alındı.
- RAG'in başarısız olduğu yer tek başına embedding modeli olmayabilir: doğru/yanlış retrieval, eşleşmiş safe-vulnerable örnek seçimi, fazla bağlam, modelin örneklere ankrajı ve benchmark kapsamı ayrı ayrı incelenmelidir.

### Başarı tanımı

RAG iyileşmesi, indeksin büyümesi veya retrieval-only MRR'nin artmasıyla ilan edilmez. Aynı model, aynı kod, aynı statik ipuçları ve aynı değerlendirme düzeninde RAG'in uçtan uca taramaya katkısı ölçülür.

Başarı ölçütleri önem sırasıyla:

1. Holdout üzerinde RAG, RAG'siz tabana göre daha fazla doğru açık bulmalı veya aynı recall düzeyinde yanlış alarmları azaltmalıdır.
2. Güvenli dosyalardaki yanlış alarm sayısı ve CWE başına precision/recall kötüleşmemelidir.
3. Finding'in CWE'si ve bildirilen satırı doğru olmalıdır; yalnızca doğru CWE ailesini bulmak yeterli başarı sayılmaz.
4. Retrieval iyileşirken ortalama prompt boyutu ve süre makul kalmalıdır.
5. Sonuç en az birkaç bağımsız proje/depo ve birden fazla dil/framework üzerinde korunmalıdır.

İlk proje hedefi, RAG'in her ölçütte no-RAG'i geçmesi değil; ölçülebilir katkı sağladığı kategorileri belirlemek, zarar verdiği kategorileri azaltmak ve sınırlarını açık tutmaktır.

## 2. Değişmez deney kuralları

1. **Holdout'a tuning yapılmaz.** Parametre, prompt, hint, içerik ve reranker seçimleri dev'de yapılır. Holdout sonuçları sadece aday sabitlendikten sonra son doğrulama/karar için kullanılır.
2. **Dosyaları bölmek yetmez; kaynak gruplarını da ayırın.** Aynı upstream repo, CVE, commit, kopyalanmış fixture, framework örneği veya kod şablonunun varyantları dev ve holdout'a dağıtılmamalıdır.
3. **Bir deneyde tek ana değişken değişsin.** Örneğin yalnızca `top_k` değiştirilirken aynı anda prompt, model ve retrieval yöntemi değiştirilmez.
4. **Karşılaştırmalar eşleşmiş olur.** RAG ve no-RAG aynı dosyaları, aynı model/seed/hints/chunk ayarlarını, aynı GPU/CPU koşulunu kullanır.
5. **Tekrarlı sabit decode bağımsız örneklem değildir.** `temperature=0` ile seed tekrarı performansın tekrarlanabilirliğini gösterir; güven aralığı yerine veri kaynakları/projeler arası değişkenlik raporlanır.
6. **Her örneğin kökeni ve kullanım izni kaydedilir.** Kaynak lisansı MIT lisansımızdan farklıysa içeriği otomatik olarak MIT lisanslıymış gibi yeniden dağıtmayın.
7. **Güvensiz fixture kodu çalıştırılmaz.** Benchmark yalnızca metin olarak taranır; gerçek uygulama exploit denemesi ayrı, izole laboratuvar gerektirir.

## 3. Önce benchmark ve veri kalitesini büyüt

### 3.1 Etiket şemasını tamamla

Her vaka için makinece okunur metadata tutun:

```json
{
  "case_id": "framework-cwe-example-001",
  "path": "python/fastapi/cwe89_vuln.py",
  "language": "python",
  "framework": "FastAPI",
  "cwe": "CWE-89",
  "expected": "vulnerable",
  "vulnerable_lines": [18],
  "source_kind": "request_parameter",
  "sink_kind": "sql_query",
  "mitigation": "none",
  "provenance": "upstream project or authored fixture",
  "source_revision": "commit/tag/hash",
  "license": "license identifier or authored-by-team",
  "group_id": "source-repo-or-fixture-family"
}
```

`group_id` split kurallarında kullanılır. Bir dosyadaki bir flaw bir etiket olmalı; aynı flaw için birkaç yakın marker ayrı flaw gibi sayılmamalı. Güvenli karşı örnekte de hangi kontrolün riski önlediği (allow-list, prepared statement, ownership predicate, path canonicalization vb.) etiketlenmelidir.

### 3.2 Kısa vadeli hedef: dev'de en az 100 dengeli çift

Kapsamı bir anda her CWE'ye yaymak yerine önce mevcut beş aileyi büyütün:

- CWE-22 path traversal
- CWE-78 command injection
- CWE-79 XSS
- CWE-89 SQL injection
- CWE-639 IDOR / object-level authorization

Her aile için ilk hedef en az 20 açık ve 20 yakın-miss güvenli vaka; örnekler mevcut 7 desteklenen dil arasında dağıtılmalı. Bir tek dilde veya tek framework'te çok sayıda neredeyse aynı örnek birikmesi çeşitlilik hedefini karşılamaz. Her desteklenen dil için ilk turda 10'dan az olmayan açık ve 10'dan az olmayan güvenli vaka hedefleyin; kapsanmayan dil-CWE hücrelerini açıkça işaretleyin, sentetik kopyalarla doldurup kapsama varmış gibi göstermeyin.

İlk hedef 100 eşleşmiş açık/güvenli çift (200 dosya) olarak planlanabilir; sayıyı toplamak için zayıf etiketli veya tekrar eden örnek eklemeyin. Önce kalite: iki kişi bağımsız olarak etiketleri ve güvenli kontrolü gözden geçirip uyuşmazlığı çözsün.

#### Eldeki kürate edilmiş örneklerin ölçülen dağılımı

2026-12-09 tarihli `data/curated/*.yaml` envanterinde 109 açık örnek var; her birinin fixed kodu da bulunduğundan indeks bunlardan 109 güvenli karşı örnek daha üretir. Aktif 767 kayıtlı `code_examples` indeksinin geri kalan 549 kaydı MITRE CWE örnekleridir. Bu 109 kürate edilmiş örnek beş öncelikli CWE ailesine şöyle dağılır:

| Dil | CWE-22 | CWE-78 | CWE-79 | CWE-89 | CWE-639 | Beş aile toplamı |
|---|---:|---:|---:|---:|---:|---:|
| C# | 1 | 1 | 1 | 2 | 1 | 6 |
| Go | 2 | 1 | 1 | 2 | 0 | 6 |
| Java | 1 | 1 | 1 | 3 | 1 | 7 |
| JavaScript | 1 | 1 | 1 | 1 | 1 | 5 |
| PHP | 0 | 1 | 1 | 2 | 0 | 4 |
| Python | 2 | 1 | 1 | 2 | 1 | 7 |
| Ruby | 1 | 2 | 1 | 2 | 0 | 6 |
| **Toplam** | **8** | **8** | **7** | **14** | **4** | **41** |

Sayılar CWE başına dil içi kürate edilmiş vulnerable şablon sayısıdır; her şablonun bir safe counterpart'ı vardır. Bu tablo modelin veya retrieval'ın kalitesini ölçmez. Yalnızca şu veri toplama önceliklerini gösterir: CWE-639 için Go/PHP/Ruby açıkları; CWE-22 için PHP; CWE-89 için özellikle JavaScript; ayrıca beş aile dışındaki 68 kürate edilmiş şablon için dil ve source/sink mekanizması etiketlerini değerlendirme setiyle uyumlu hâle getirmek. MITRE CWE örnekleri toplam indeksi büyütür, fakat her dil/framework için gerçek uygulama akışlı safe-vulnerable karşılaştırma bulunduğunu garanti etmez.

### 3.3 İkinci kaynak türü: mevcut projeler ve test kümeleri

- **OWASP Benchmark Java:** CWE etiketli, çalıştırılabilir AST test setidir ve doğru/yanlış pozitiflerin değerlendirilmesi için scorecard yaklaşımı sağlar. Resmî açıklamada Java ve Python test paketleri olduğu yazıyor; Python paketi v0.1 olarak tanımlanmış. Java deposu GPL-2.0 lisanslıdır. Önce yalnızca gereken dosyaları ve expected-results eşlemesini analiz edin; projeye kopyalama/yeniden dağıtma öncesi lisansı gözden geçirin. [OWASP Benchmark](https://owasp.org/www-project-benchmark/) · [Java deposu ve lisansı](https://github.com/OWASP-Benchmark/BenchmarkJava)
- **NIST Juliet / SARD:** C/C++ ve Java için on binlerce sentetik, CWE etiketli küçük program ve çok sayıda flaw/control-flow varyantı sunar; NIST sayfası Juliet 1.1 için kamu malı/public domain olduğunu belirtir. Çok tekrarlı mikro örnekler gerçek web uygulaması temsili değildir; retrieval korpusuna tümünü boca etmek yerine önce ilgili CWE'leri filtreleyin ve aynı template grubunu split'ler arasında ayırın. C/C++ ise önce ürünün gerçekten tarama desteği eklenmelidir. [NIST Juliet açıklaması ve indirme bağlantısı](https://www.nist.gov/publications/juliet-11-cc-and-java-test-suite)
- **Gerçek proje/CVE düzeltmeleri:** Hedef dil/framework'te açık commit'i ve fix commit'i açık olan örnekleri seçin. Kaynak kodun ilgili fonksiyonunu ve fix'i birlikte kaydedin; CVE açıklamasını tek başına etiketli kod örneği kabul etmeyin. Lisans, versiyon ve commit bilgisi olmadan fixture içeriğini repoya kopyalamayın.
- **OWASP WebGoat gibi eğitim uygulamaları:** Uygulama/lesson bağlamını öğretici örnek olarak kullanın; tek başına otomatik ground truth saymayın. Her lesson'da ilgili vulnerable ve fixed kod yolu doğrulanmalı. WebGoat'ın amacı güvenlik öğretimidir, benchmark ground-truth değişimi değildir. [OWASP WebGoat](https://github.com/WebGoat/WebGoat)

### 3.4 Split stratejisi

Üç ayrı bölüm tutun:

| Bölüm | Kullanım | Önerilen içeriği |
|---|---|---|
| `dev` | Kural, prompt, retrieval ve context parametresi seçimi | Kontrollü fixture + seçilmiş dataset örnekleri; hatalar burada incelenebilir |
| `validation` | Birkaç son aday arasında seçim; sınırlı kullanım | Dev'den farklı kaynak grup/framework; her tuning döngüsünde tekrar tekrar bakılmaz |
| `holdout` | Son karar; tuning yok | Yeni kaynak repo/CVE/template grupları; gerçek proje ve kontrollü vaka dengesi |

Mevcut `benchmark/splits.json` yalnızca dosya listesi içeriyor. Metadata'daki `group_id` üzerinden split testi ekleyin ki aynı kaynak/template grubu sessizce bölünmesin. Her split'te dil, CWE, açık/güvenli, framework ve kaynak türü dağılımını otomatik raporlayın. Çok az örnekli hücreleri ayrı raporlayın; macro sonuçla gizlemeyin.

## 4. RAG korpusunu iyileştir

### 4.1 Korpus üç türü ayırsın

1. **Kod örneği:** vulnerable, fixed pair veya güvenli karşı örnek; CWE, dil, framework, flaw mekanizması, source/sink ve kontrol metadata'sı taşır.
2. **Güvenli kodlama bilgisi:** CWE/OWASP rehberi gibi kısa, kaynak bağlantısı korunmuş normatif içerik. Güvenlik kuralı ile exploit örneği aynı doküman gibi birleştirilmez.
3. **CVE kaydı:** retrieval için ikincil bağlamdır; genel CVE metni tek başına mevcut kodda flaw kanıtı değildir. Şimdiki CVE koleksiyonu boş olduğu için bunu ilk kalite hedefi yapmayın.

### 4.2 Pairing ve örnek metadata'sı

- Bir flaw için vulnerable kod, gerçek düzeltme ve güvenli kontrol örneğini `pair_id` ile bağlayın.
- Safe örneğe “aynı tehlikeli API var ama neden güvenli?” açıklamasını ekleyin. Örnek: kullanıcının istediği sort adı kapalı allow-list'ten SQL identifier'a map ediliyor.
- Kırpılmış fonksiyon yanında güvenlik kararını değiştiren çağıran/validator/authorization kodunu da tutun; yeterli context yoksa kaydı “incomplete” olarak işaretleyin ve RAG demonstration'a katmayın.
- Aynı kodun kopyalarını hash/normalized token hash ile tespit edip deduplicate edin.
- Boilerplate, generated code, açıklama sayfaları ve kodsuz CVE kayıtları `code_examples` içine girmesin.
- Provenance, lisans, upstream URL, commit/tag, eklenme tarihi ve etiketleyen kişi/inceleme durumu metadata zorunlusu olsun.

### 4.3 Ingest kalite kapısı

Her yeniden indeksleme öncesi ve sonrası:

- source kaydı -> işlenmiş doküman -> vector kayıt sayısı eşleşmesini kontrol edin.
- Boş kod, bozuk encoding, çok uzun doküman, unsupported language ve eksik CWE metadata'sı olan kayıtları raporlayın.
- Vulnerable/safe oranını toplamda ve her CWE/language/framework içinde gösterin.
- Aynı `pair_id`'nin vulnerable ve safe taraflarının indekslendiğini doğrulayın.
- Örnekleme yöntemiyle 20 belgeyi insan gözüyle kontrol edin; build/ingest “başarılı” tek başına veri kalitesi onayı değildir.
- İndeks manifest'ine embedding model adı/versiyonu, corpus sürümü, kayıt sayısı ve build tarihi koyun; model değişince yeniden ingest gerektiğini açıkça hata verin.

## 5. Retrieval deney sırası

Önce bütün seçenekleri aynı anda değiştirmeyin. Her aşamada retrieval-only ve uçtan uca tarama ölçün.

### A. Mevcut üretim retrieval'ını gözlemle

`for_chunk`'ın gerçek scan akışında her benchmark chunk'ı için şunları JSONL'e kaydedin: sorgu id, dosya/chunk, statik ipucu, aranan CWE, top-k kayıt id'leri, dil/CWE/pair metadata'sı, dense/BM25/fused sırası, skor, seçilme nedeni, context karakteri ve süre. Model prompt'una gönderilen RAG materyali bu trace ile birebir eşleşmeli.

Elle en az 50 sorgu gözden geçirin: 25 vuln ve mümkünse eşleşmiş 25 safe. Şunları yanıtlayın:

- doğru weakness ailesinden belge ilk 1/3/5 içinde mi?
- aynı dil/framework örneği var mı, yoksa çapraz dil örneği mi?
- safe + vulnerable pair ikisi de doğru CWE için mi seçildi?
- getirilen belge ilgili sink/flow ile örtüşüyor mu, sadece CWE etiketi mi ortak?
- chunk'ın gerektirmediği knowledge/örnek context'i prompt'ta yer alıyor mu?

### B. Retrieval-only metriklerini düzelt

Mevcut `scripts/benchmark_retrieval.py`, etiketli açığın satır çevresinden query üretip aynı CWE family'sini sıralamada bulmayı ölçüyor. Bunu koruyun ancak buna ek olarak:

- exact CWE ve family-CWE başarısını ayrı raporlayın;
- doğru dil, framework, source/sink ve safe/vulnerable örnek tipi başarısını ayrı raporlayın;
- `Recall@1/3/5`, MRR, nDCG@k ve safe/vulnerable pair coverage hesaplayın;
- negatif/safe sorgularda “ilgili safe counterexample'ı getirdi mi?” ölçün;
- gerçek üretim query builder ve `for_chunk` seçme mantığını test eden integrated retrieval senaryosu ekleyin.

Korpus içinde kendisini query eden fixture'ı top-1 görmek yeterli değildir. Aynı dosya, pair ve upstream source'dan gelen dokümanı query değerlendirmesinde dışlayıp cross-example/generalization retrieval'ını da raporlayın.

### C. Ablation matrisi (dev üzerinde)

Sırayı şu şekilde uygulayın; her hücrede kod, etiket, model ve seed sabit kalsın:

| Aşama | Değişken | Denenecek seçenekler | Karar ölçütü |
|---|---|---|---|
| 1 | No-RAG referansı | hints + LLM, RAG kapalı | Tüm sonraki F1/precision/recall farklarının referansı |
| 2 | RAG kaynağı | yalnız code examples; yalnız knowledge; ikisi birlikte | Hangi koleksiyon gerçekten uçtan uca katkı sağlıyor? |
| 3 | Retriever | BM25; dense; mevcut hybrid/RRF | Retrieval nDCG/recall + end-to-end sonuç |
| 4 | Filtreleme | dil ailesi; exact CWE/family; framework varsa framework | Cross-language faydası hangi durumda kayboluyor? |
| 5 | Örnek stratejisi | vulnerable-only; safe-only; pair; top-1 pair | FP ve FN değişimi, context maliyeti; fusion eşlerden birini bulmazsa pair fallback'in gerçek retrieval katkısı |
| 6 | `top_k` | 1, 2, 3 | En az bağlamla benzer kalite |
| 7 | Context budget | 1.500, 3.000, 6.000 karakter/chunk gibi | F1/FP/FN ve token/süre eğrisi |
| 8 | Query üretimi | tam chunk; hint çevresi; source-sink penceresi; birleştirilmiş sorgu | Hangi sorgu relevant belgeyi üst sıraya getiriyor? |

Önce retrieval-only ile çok sayıda adayın kötü olduğu görülen konfigürasyonları eleyin. Sonra tam benchmarkta her seferinde yalnız en iyi 2–3 adayı tarayın. Her konfigürasyonu JSON raporuna config hash, corpus hash ve git commit ile kaydedin.

### D. Üretim context'ini küçült ve daha belirgin yap

Son holdout'ta RAG toplamda 134.818 context karakteri ve 71.085 prompt tokenı kullandı. Bu, RAG'siz 41.211 tokena göre ciddi ek yük. Öncelikli işler:

- Aynı dosyanın overlap'lı chunk'larında tekrar getirilen aynı örnekleri analiz et; güvenlik için gerekli yerel tekrar yoksa dosya düzeyinde retrieve edip ilgili chunk'larda cache kullan.
- Tam örnek dosyası yerine kaynak/sink ve mitigation farkını gösteren en kısa kod aralığını render et; satır numarası ile framework çağrısını koru.
- Bir chunk'ta birden fazla hint family olsa da her birine otomatik örnek kotası verme; retrieval score/metadata yeterince güçlü değilse bağlam ekleme.
- CWE başlığı + iki uzun bilgi belgesini otomatik ekleme; aynı güvenlik kuralı iki kez geliyorsa birleştir veya daha isabetli olanı seç.
- Prompt içinde “referans örnekler incelenen koda kanıt değildir” kuralı var; bunun yerine yalnız prompt metnini genişletmek yerine retrieved payload'ı pair halinde, neden ilgili ve hangi kontrol farkının önemli olduğu metadata'sıyla sunun. Prompt değişikliğini dev ablation ile doğrulayın.
- LLM tabanlı reranker eklemeyi son seçenek yapın. Önce metadata/lexical rerank ve dedupe deneyin; 7B modelle ikinci LLM çağrısı süre ve token maliyetini büyütür.

## 6. Tam tarama değerlendirmesi

Her aday için aynı split ve ayarlarla `hints/no-RAG`, `hints+RAG` koşullarını eşleştirin. Mümkünse ek kontrol olarak `LLM-only` ve `RAG-only` koşullarını yalnız ablation amacıyla alın; ana kıyası hints sabitken yapın.

Asgari rapor metrikleri:

- TP, FP, FN, precision, recall, F1;
- file-level safe FP ve en az bir FP alan safe-file oranı;
- CWE, programlama dili, framework ve `source_kind/sink_kind` başına precision/recall;
- satır toleranslı localization recall ve doğru CWE + doğru satır birleşik oranı;
- duplicate, JSON parse/error, truncated chunk sayısı;
- retrieval süresi, LLM süresi, toplam süre, prompt/output tokenı, getirilen context karakteri;
- RAG'in no-RAG'e göre paired delta'sı: `ΔTP`, `ΔFP`, `ΔFN`, `ΔF1`, `Δsafe-FP`, `Δseconds`.

Rapor yalnızca micro F1 vermesin: çok sayıdaki kolay CWE zor CWE'yi gizleyebilir. Macro-by-CWE ve macro-by-language değerlerini de, örnek sayılarıyla birlikte raporlayın. Sonuçları framework/dataset family bazında gruplayın.

## 7. Önerilen iş sırası ve tamamlanma kapıları

### Faz 0 — Deney altyapısını sabitle

1. `benchmark/manifest.jsonl` veya eşdeğer metadata ekle; mevcut split'leri `group_id` üzerinden denetle.
2. Benchmark raporuna config/corpus/commit hash, lang/CWE dağılımı ve daha net hata bilgisi ekle.
3. No-RAG ve RAG aynı dosyayı gerçekten aynı settings ile işlediğini kontrol eden paired runner oluştur.
4. Retrieval trace çıktısı üret ve top results'i insan tarafından gözden geçirilebilir yap.

**Kapı:** Aynı run komutu tekrarlanabilir; kaynak grubu çakışması testle bulunuyor; retrieval sonuçlarının prompt'a nasıl girdiği görülebiliyor.

### Faz 1 — Dev setini gerçek çeşitlilikle büyüt

1. Beş öncelikli CWE'den başla; farklı framework, kontrol türü ve source-sink akışları seç.
2. Her vulnerable örnek için aynı tehlikeli API'yi kullanan ama koruması gösterilmiş near-miss safe eşleşmesi ekle.
3. İlk hedef 100 çift; her dosyanın etiketi ve kaynağı ikinci gözle doğrulansın.
4. OWASP Benchmark'ın gerekli Java/Python subset'ini ve Juliet'in ilgili CWE subset'ini ayrı metadata ile adaptör üzerinden benchmarka al; lisanslı içeriği doğrudan MIT proje arşivine kopyalama.
5. Tüm dev ekleri tamamlandıktan sonra source-group split ve dağılım raporunu tekrar üret.

**Kapı:** Her CWE'de birden çok kontrol paterni; dil/framework çeşitliliği; safe/vuln denge; duplicate/source leakage testi geçer.

### Faz 2 — Retrieval kalitesini ölç ve sırala

1. Var olan 55 dev query'nin yerine büyümüş dev'den CWE/source/sink/language etiketli query'ler üret.
2. Self-match ve aynı-source eşleşmelerini dışlayan genel retrieval skorunu ayrıca ölç.
3. BM25/dense/RRF ve current `for_chunk` pipeline'ını integrated olarak karşılaştır.
4. İlk 50–100 query'de retrieval trace'i elle gözden geçir; hataları taxonomy'ye ayır (yanlış CWE, yanlış dil, safe/vuln mismatch, irrelevant boilerplate, gerekli context yok).
5. Sadece kanıt bulunan yerde query, filter, ranker veya pair selector değiştir.

**Kapı:** Retrieval hit-rate artışı ölçülürken doğru pair seçim oranı ve safe query relevansı kötüleşmiyor.

### Faz 3 — Prompt contextini ablate et

1. Baseline no-RAG ve mevcut RAG full scan ölçümünü kaydet.
2. Tek tek code examples / knowledge / pair / `top_k` / budget / snippet length ablation'larını yap.
3. En iyi 2–3 adayın tam dev taramasını çalıştır; false-positive ve FN dosyalarını elle gözden geçir.
4. Bir değişiklik F1'i artırıp recall'ı düşürüyorsa uygulama kullanım hedefine göre karar ver; yalnız tek aggregate skora bakma.
5. En iyi konfigürasyonu kilitle; bu aşamada modele fine-tuning yapma ve embedding modelini aynı deneyde değiştirme.

**Kapı:** Aday en az iki CWE grubunda ve birden çok dilde no-RAG'e karşı olumlu veya gerekçeli bir tradeoff gösteriyor; ek context maliyeti ölçülmüş ve kabul edilebilir.

### Faz 4 — Bağımsız doğrulama

1. Dev'de seçim tamamlandıktan sonra, farklı upstream repo/commit veya farklı Juliet template group'larından yeni holdout oluştur.
2. Önceden bakılmamış repo/grup id'lerini split manifest'te kilitle; son ölçüme kadar holdout label/çıktılarını tuning yapan geliştiriciden saklayabiliyorsanız saklayın.
3. Aynı prompt/model/index ve paired settings ile önce no-RAG, sonra RAG koşusunu yap; model yanıtı sıcaklık 0 olsa bile bir tekrar kontrolüyle deterministikliği doğrula.
4. Metrikleri CWE/dil/source group ile ver; dataset küçük hücreleri açıkça “örnek az” diye işaretle.
5. Sonuç no-RAG'den düşükse holdout'a göre düzeltme yapmayın: sonucu kaydedin, yeni dev örneklerine dönün ve yeni final holdout sürümü hazırlayın.

**Kapı:** Sonuç tekrar edilebilir, provenance/lisans kayıtlı ve holdout dev'den grup bazında ayrıdır. Bu kapı geçilmeden “RAG iyileştirdi” genellemesi yapılmaz.

### Faz 5 — Dil ve CWE kapsamını kontrollü genişlet

- Mevcut yedi dilde benchmark/retrieval açıklarını önce kapatın; desteklenmeyen bir dili prompt'ta saymak gerçek parser/retrieval desteği değildir.
- C/C++ kapsamı istenirse ayrı feature olarak ekleyin: extension/dil tespiti, comment/fence kuralları, language family mapping, hints, temiz/safe examples, benchmark cases, dependency/docs ve unit tests.
- NIST Juliet bu ek iş için özellikle değerlidir; ancak fixture çeşitliliği ve template leakage kontrolü yapmadan binlerce testi doğrudan benchmark'a dahil etmeyin.
- Sonra OWASP Benchmark ve gerçek repo örnekleriyle Java/Python kapsamını genişletin; sırf dil sayısı artsın diye aynı CWE'yi zayıf verilerle doldurmayın.

## 8. Haftalık pratik çalışma sırası

| Çalışma turu | Somut iş | Çıktı |
|---|---|---|
| 1 | Mevcut 50 holdout hata dosyası + 30 dev inventory'si; dataset metadata ve group split tasarımı | veri boşluk haritası, label şeması, trace örneği |
| 2 | İlk 25–30 açık/safe çift ekle, çift gözle review et, dev retrieval trace çalıştır | temizlenmiş dev v1 ve ilk retrieval hata dökümü |
| 3 | 50–100 toplam çifte doğru büyüt, OWASP/JULIET subset adaptörlerini ayrı kaynaktan kur | corpus v2, dedupe/provenance raporu |
| 4 | BM25/dense/RRF + exact CWE/language/pair ranking ablation | retrieval-only sonuç tablosu |
| 5 | Context budget, pair selection, knowledge on/off ve top-k ablation | tam dev'de RAG aday profili |
| 6 | Kaynak grubu ayrılmış yeni holdout hazırlayıp kilitle; paired end-to-end ölç | karar için bağımsız test sonucu |

Bu sıra paralel kişi ataması değildir; herhangi biri adımları sırayla uygulayabilir ve her turdaki kararlar `WORK_LOG.md`'ye yazılmalıdır.

### Güncel durum ve bir sonraki uygulanabilir sprint (çıktı bazında)

OWASP BenchmarkJava'da aynı revision ve aynı 200 dosyada eşleşmiş no-RAG/paired-RAG koşusu tamamlandı. RAG F1'i 0,622'den 0,636'ya çıkardı (+4 TP, +3 FP, -4 FN), fakat safe-file FP 67'den 72'ye ve prompt tokenı 327.201'den 391.162'ye yükseldi. Fark yalnız CWE-89'da görüldü. Aynı 50 CWE-89 dosyasında safe-only/examples-only 25/25/0 verdi; knowledge-only 23/23/2 ile daha düşük F1 verdi. Bu nedenle üretim seçimi/weight varsayılanı değişmedi. Tüm 80 fixture'ın code-flow metadata incelemesi tamamlandı; 14 başlangıç-commit fixture'ının dış kökeni ve source group'u belirsiz kaldığından bağımsız upstream veri gereksinimi sürüyor.

Retrieval aracı safe/vulnerable çiftleri sorguluyor ve CWE ailesi ile hedef örnek türünü ayrı ölçüyor. Holdout'taki 50 sorguluk metadata-proxy teşhisi mevcut 4x RRF target-kind Recall@1'ini 0,62 gösterdi; tuning için kullanılmadı. Dev'de 109 sorguyla BM25 target-kind Recall@1/3=0,450/0,624, 4x RRF=0,422/0,587 çıktı. Buna rağmen no-RAG, varsayılan RRF ve BM25-only ana ranking aynı tam dev'de paired tarandı: iki RAG profili TP/FP/FN=46/12/9, F1=0,814; no-RAG 42/15/13, F1=0,750 idi. BM25-only ek uçtan uca kazanç göstermediği için default değiştirilmedi. RAG/no-RAG farkı olumlu olsa da tek dev koşusu, metadata-proxy relevance ve 14 unknown legacy source group nedeniyle bağımsız başarı kanıtı değildir. Ayrıntı [rapor §12](RAG_IMPROVEMENT_REPORT.md#12-güvenliaçıklı-retrieval-örnek-türü-pilotu).

| Sıra | İş | Bitti sayma ölçütü |
|---:|---|---|
| 1 | **Tamamlandı:** OWASP BenchmarkJava'da 200 dosyalık eşleşmiş no-RAG/paired-RAG koşusu; SQLi bileşen ablation'ları da tamamlandı | 200 aynı dosya; TP/FP/FN, precision/recall/F1, CWE, süre, token, safe-file FP ve trace raporlu; geliştirme kanıtı olarak etiketlendi; default değiştirilmedi |
| 2 | Manifestteki 80 kontrollü fixture için dil/CWE/split/hash/marker/pair ve code-flow review tamam. 14 initial-commit dosyasının dış kökeni ve source group'u hâlâ bilinmiyor. | Her satır `reviewed` veya gerekçeli `unknown`; source group'u doğrulanamayan 14 kayıt açık raporlanır; aynı doğrulanmış grup split'leri engellenir |
| 3 | Holdout'ta 25+25 ve dev'de 55 vulnerable + 54 safe/CWE metadata-proxy sorgusu ölçüldü. Dev için self/pair/source-group dışlama görünümü uygulandı ve çalıştırıldı. **Açık:** 50-query human relevance judgement | Integrated retrieval-only Recall@1/3/5, MRR/nDCG ve safe-pair coverage üret; dışlama görünümünü raporla. Holdout tuning için kullanılmasın. |
| 4 | Tam 30 dosyalık dev'de no-RAG, varsayılan RRF ve BM25-only ana ranking paired çalıştırıldı | İlk aday sonucu: RAG iki ranking'de de TP/FP/FN=46/12/9, F1=0,814; no-RAG 42/15/13, F1=0,750. Sonuç bir tekrar ve dev tuning kanıtı; candidate config default yapılmadı. |
| 5 | Retrieval içeriği, örnek seçimi ve prompt tüketimini hata dosyalarına bağla; bir seferde yalnız bir parametreyi değiştir | Aday ancak en az iki CWE ve iki dilde iyileşme/tradeoff gösterirse kalır; tek safe fixture'a özel prompt/kural yok |
| 6 | Dev kararı sabitlenince daha önce görülmemiş kaynak gruplarından holdout kur | Split manifesti ve kaynak lisansları kilitli; tuning bitene kadar final metriklere bakılmaz; bağımsız holdout'ta yalnız tek final paired run |
| 7 | Sonuçları `WORK_LOG.md`, README ve `rag.zip`'e senkronla | Arşiv testi geçer, harici GPL veri/indeks/model/rapor çıktıları içermez; Git'te yalnız yeniden üretilebilir kaynak ve dokümanlar yer alır |

Bu sprintin ilk deneyleri mevcut küçük kontrollü dev ile OWASP Java subset'ini kullanır; 100 çift, yedi dil x beş CWE dengeli kapsama ve kaynak-grup bağımsız holdout hedefleri henüz elde edilmiş değildir. Bunlar mevcut uygulama kanıtı gibi sunulmamalıdır.

### Hemen uygulanacak retrieval kalite turu (50 sorgu)

Mevcut 109 metadata-proxy sorgusu, “CWE ve safe/vulnerable etiketi doğru mu?” sorusunu kabaca ölçüyor; dönen kodun aynı source/sink ve güvenlik kontrolü mekanizmasına gerçekten yararlı olup olmadığını ölçmüyor. İlk sonraki iş model veya embedding değiştirmek değil, bu boşluğu relevance judgement ile kapatmaktır.

1. `scripts/prepare_retrieval_judgements.py --config config.toml` ile dev'den dengeli 25 vulnerable + 25 safe sorgu seç. Örnekler beş mevcut CWE ailesine dağıtılır; generator aynı sorgu için dense, BM25 ve 4x-BM25 RRF sonuçlarının birleşimini çıkarır.
2. Kod içeren aday önizlemesini yalnızca ignore edilen `reports/retrieval_judgements_dev_candidates.jsonl` dosyasında tut. Script'in kod içermeyen anotasyon şablonu `reports/retrieval_judgements_dev_sheet.jsonl` dosyasına gider. Üç arama yönteminin birleşiminde 360 aday bulunuyor; bunlar henüz relevance etiketi almış sayılmaz. İnceleme arayüzünü `.venv/bin/python scripts/build_retrieval_review_ui.py` ile üretip yerel `reports/retrieval_review.html` dosyasını açın. UI, puanlanmamış adaya atlama ve 0–3/Y/N/ok tuş kısayolları sunar; her reviewer'ın tamamlanma sayacı ayrı tutulur. Aday snippet'leri sayfaya gömüldüğünden HTML'i Git'e veya teslim ZIP'ine eklemeyin. UI taslağı tam review-packet hash'iyle namespacelenir; aynı packet'te eski localStorage key'i yapısal ID eşleşmesi varsa güvenle taşınır. İçe aktarma query/candidate ID kümesini doğrular ve boş reviewer alanları mevcut puanı ezmez. `prepare_retrieval_judgements.py` de mevcut sheet'i yeniden üretmeden önce query ve candidate kod hash'lerini doğrular; aynı packet'te annotation alanlarını taşır, farklı packet'te etiket varsa varsayılan olarak iki çıktıyı da yazmadan durur. Etiketleri bilerek silmek için açık `--force-overwrite` gerekir.
3. İki gözden geçiren kişi ayrı tarayıcı/profilde her adayı bağımsız olarak `mechanism_relevance` 0–3 ölçeğinde puanlasın ve `kind_match` alanını ayrıca işaretlesin. Her biri JSONL dışa aktarsın; iki dosya ikinci kişi tarafından içe aktarıldıktan sonra uzlaşılmış puanları `adjudicated_*` alanlarına yazın. 0 alakasız; 1 yalnız konu/CWE benzerliği; 2 aynı source/sink mekanizması ya da ilgili güvenli kontrol; 3 doğrudan aynı kod paterni ve uygulanabilir bağlamdır. Anlaşmazlıklar not edilip birlikte çözülsün. Tek gözden geçiren varsa bunu raporda “tek gözden geçirenli pilot” olarak belirt.
4. **Uygulandı (dev teşhisi):** `benchmark_retrieval.py --split dev --include-safe-pairs --exclusion-view all` exact normalized-code self, pair ve doğrulanmış source-group eşleşmelerini dışlayıp ranking'i yeniden hesaplar. 109 sorgu / izole 767-record code-example indeksi koşusunda 16 query source group doğrulanmıştı; tüm candidate kayıtlarının metadata'sı doğrulanmıştı. Bu koşuda dışlanan self/pair/source-group adedi 0 ve baseline ile dışlama metrikleri aynı çıktı. Yalnız metadata'sı doğrulanmış aynı-group ilişkisi dışlanır; 14 legacy dev fixture için kökeni bilinmediğinden bağımsızlık sonucu çıkarılamaz. Bu retrieval-only sonuç, human relevance değildir.
5. Etiketler tamamlanınca relevance ≥2 için Recall@1/3/5 ve MRR; 0–3 dereceli etiketlerle nDCG@k hesapla. Safe query'lerde relevant safe counterexample bulma oranını ayrı ver. CWE, dil ve beklenen tür kırılımlarında örnek sayılarını mutlaka göster. Mevcut 50 query 11 `case_group_id` kümesinde toplandığı için 50'yi bağımsız örnek sayma; scorer'da yöntem farkı için fixture-group clustered bootstrap interval'ı, ordinal relevance için weighted kappa ve binary kind-match kappa raporla.
6. Human-labelled sonuçta BM25, dense ve RRF sıralamalarından hangisinin mekanizmaya uygun aday getirdiğini seç. Ardından yalnızca seçilen 1–2 profili tam dev taramasında dene; TP/FP/FN, localization, safe-file FP, prompt tokenı ve süreyi aynı eşleşmiş koşullarda ölç. Metadata-proxy metriğindeki küçük fark tek başına varsayılan değiştirme gerekçesi değildir.

**Turun tamamlanma kapısı:** 50 sorgunun ve adayların tüm relevance etiketleri gözden geçirilmiş, anlaşmazlıklar çözülmüş; kodsuz judgement dosyası (lisans/provenance kontrolüyle) ve yeniden üretilebilir skor raporu kayda geçmiş; self/pair/source-group dışlama görünümü ile bilinmeyen provenance sınırlaması açıkça belirtilmiş olmalıdır. Bu kapıdan önce “manual relevance ölçtük” veya “RAG retrieval iyileşti” denmemelidir.

Anotasyon aracı iki puanlayıcı için ayrı boş alanlar ve `adjudicated_*` nihai etiketleri üretir. Puanlar uzlaştırıldıktan sonra `python scripts/score_retrieval_judgements.py reports/retrieval_judgements_dev_sheet.jsonl --output reports/retrieval_judgements_dev_scores.json` komutu BM25/dense/RRF için pooled hit@1/3/5, MRR, graded nDCG, ordinal relevance için unweighted/weighted Cohen kappa ve kind-match kappa üretir. Bütün etiketler varken yöntem farkları için `case_group_id` clustered bootstrap aralıkları ekler; küçük fixture-grup sayısı nedeniyle bunlar repository-level genelleme aralığı değildir. Mevcut sheet 50 query fakat yalnız 11 case group içerir; dil dağılımında Ruby yalnız CWE-639'daki iki query ile temsil edilir. Bu ölçümler her yöntemin top-5 sonuçlarının birleşiminden oluşan yargılanmış havuz içindir; korpus genelindeki recall değildir. Eksik etiket varken komut varsayılan olarak durur ve bootstrap aralığı üretmez.

**Benchmark büyütme kararı:** Eldeki 30 dev dosyası ve 50 kontrollü holdout dosyası, beş CWE için küçük pilot/troubleshooting'e yeter; farklı proje ve şablonlara genellenebilir başarı iddiası için yeterli değildir. Human relevance turundan sonra en büyük hata hücrelerini (CWE × dil × framework × safe/vulnerable kontrol paterni) çıkar; yalnız eksik hücrelere lisansı ve provenance'ı doğrulanmış bağımsız örnekler ekle. Her küçük biriktiğinde bütün test setini yeniden rastgele büyütmek yerine yeni kaynak group'larıyla sabitlenmiş bir dev sürümü oluştur; holdout'u tuning dışında tut.

## 9. Açık kararlar ve şimdilik yapılmaması gerekenler

- Hangi CWE'ler teslim kapsamının asıl hedefi? Şimdilik mevcut beş aile öncelikli; sonra repo içine yeni kategori eklemeden kullanıcı/hoca kapsamını teyit edin.
- Örnekleri projeye kopyalama mı, harici dataset adaptörüyle okuma mı? Lisans ve zip boyutu bakımından adaptör tercih edilir; yeniden dağıtım hakkı kontrol edilmelidir.
- RAG'in kullanıcı faydası precision/FP azaltmak mı, recall/FN azaltmak mı? İş hedefi karar verilmeden tek F1 optimizasyonu her zaman doğru tercih değildir.
- Mevcut C/C++ kapsamı yok; bunun eklenmesi RAG parameter tuning'inden bağımsız özellik işidir.
- Şimdilik fine-tuning, yeni 27B model, holdout örneğine özel regex kuralı, büyük miktarda rastgele CWE metni ekleme veya komple dataset dump ingestion yapmayın. Bunlar RAG retrieval hatasını ölçmeden maliyet ve karışıklık ekler.

## 10. Dış veri kaynakları ve atıf/lisans

- [OWASP Benchmark ana sayfası](https://owasp.org/www-project-benchmark/): Java ve Python test paketlerini anlatır; Python paketinin olgunluğu Java paketinden ayrıdır. Resmî sayfa/repo içeriğini güncel lisans ve sürüm bilgisiyle inceleyin.
- [OWASP BenchmarkJava deposu](https://github.com/OWASP-Benchmark/BenchmarkJava): repo GPL-2.0 lisans bilgisini listeler. MIT projenin içine kaynak fixture kopyalamadan önce uyumluluğu ve teslim kapsamını kontrol edin.
- [NIST Juliet 1.1 açıklaması](https://www.nist.gov/publications/juliet-11-cc-and-java-test-suite): NIST bu C/C++ ve Java synthetic test setini public domain olarak tanımlar; test seti metodolojik olarak micro fixture'dır, gerçek projeyi tek başına temsil etmez.
- [OWASP WebGoat](https://github.com/WebGoat/WebGoat): intentionally vulnerable eğitim uygulaması. Kod örneklerini benchmark ground truth'a dönüştürmeden önce flaw/fix yolunu elle doğrulayın.

## 11. Güncel karar ve uygulanacak RAG iyileştirme sırası (2026-12-09)

### Kanıtın şu an söylediği

- 400 OWASP BenchmarkJava vakasında paired RAG no-RAG'e göre F1'i 0,6042'den 0,6219'a çıkardı (+0,0177), TP'yi 4 artırdı ve FN'yi 4 azalttı. Fakat güvenli dosyalardaki alarm 142'den 147'ye çıktı; beş ek güvenli alarmın tamamı CWE-89'da. Bu, RAG'in bazı açıkları bulmaya yardım ettiğini ama güvenli akışları ayırt etme sorununu çözmediğini gösteriyor.
- 52 Juliet CWE-89 method-flow vakalı heldout pilotunda no-RAG 26/63/0, RAG 26/61/0 TP/FP/FN verdi; F1 0,4522 → 0,4602 oldu. Toplam iki false finding azaldı, ancak `safe_file_fp` 26/26 kaldı: 26 güvenli vakada da en az bir CWE-89 alarmı vardı. Dört vaka değişti; iki güvenli vakada finding sayısı bir azaldı, bir güvenli vakada arttı, bir vulnerable vakada da finding sayısı değişti. Dolayısıyla RAG'in bulgu sayısı küçük ölçüde iyileşti, fakat safe-file kararını iyileştirdiği söylenemez.
- Juliet sonucu yalnızca bu NIST sentetik suite'indeki 13 template source-group ve 52 method-flow vakasına aittir; bağımsız gerçek repository genellemesi değildir. Bu heldout sonucu artık gördüğümüz için bu 13 grubu tuning için kullanmayın. Mevcut 47 dev template grubu geliştirme teşhisine ayrılmıştır.
- OWASP 400 ve Juliet 52 koşusu birlikte, model büyütmekten veya retrieval ağırlıklarını rastgele değiştirmekten önce mekanizma relevance'ı ve safe-flow hata nedenini ölçmemiz gerektiğini gösteriyor. Şimdilik production/default retrieval, prompt, context budget ve model değiştirilmemelidir.

### Öncelikli iş paketi: hata teşhisinden doğrulanabilir adaya

| Öncelik | İş | Somut çıktı | Kabul ölçütü |
|---:|---|---|---|
| 0 | Juliet adapter ve benchmark kayıtlarını sabitle | Adapter, split dosyası, manifest hash'i, arşiv hash'i, config/model bilgisi ve rapor | Dev/holdout template grupları ayrık; label/comment/method-name sızıntısı yok; raw suite ve generated vaka kodu Git/ZIP dışında |
| 1 | **Paketler hazır; insan etiketleri bekliyor:** 360 pooled retrieval adayını iki kişi bağımsız yargıla; ayrıca güncel OWASP 400-vaka koşusunda RAG'in yeni alarm verdiği beş güvenli CWE-89 akışını incele | Reviewer başına 0–3 mekanizma relevance, safe/vulnerable kind match, anlaşmazlık/uzlaşma notları | Tüm seçilen query'lerde etiket tamam; kappa ve uzlaşılmış etiketler raporlu. Aday snippet/HTML private ignored `reports/` içinde |
| 2 | Hata taksonomisi çıkar | Her FP/FN için akışın source → transform/guard → sink zinciri, retrieved kayıt, retrieval uygunluğu, modelin gerekçesi ve konum hatası | En azından CWE-89 için güvenli akışlar `trusted constant`, `parameterized value`, `allow-list`, `sanitizer/validator`, `unreachable source`, `incomplete context`, `model hallucination` gibi doğrulanabilir kategorilerle kodlanmalı; iki değerlendirici uyuşmazlığı çözmeli |
| 3 | Dev'de retrieval-only tek değişkenli adayları çalıştır | Aynı sorgularda baseline RRF, BM25, dense; self/pair/source-group exclusion; güvenli örnek hit oranı ve relevance Recall@1/3/5, MRR, nDCG@5 | Sıralama değişikliği için insan etiketli relevance gerekir; CWE veya dosya adı eşleşmesi proxy'si tek başına yeterli değil |
| 4 | Sadece güçlü retrieval adaylarını tam dev taramasında ablate et | En fazla 2 aday profili × aynı dev dosyaları; RAG/no-RAG paired JSON ve trace | F1, TP/FP/FN, safe-file FP, CWE × dil kırılımı, token, bağlam ve süre birlikte raporlu. Aday safe-file FP azaltmalı; TP kaybı/FN artışı olmamalı veya ekip önceden yazılı maliyet eşiğiyle gerekçelendirmeli |
| 5 | Korpus değişikliğini kabul kapısından geçir | Yeni örnek için provenance/lisans, source-group, pair, reviewer ve dedupe kaydı | Yeni pair dev'de aynı akış mekanizmasında retrieval edilir, human relevance alır, en az iki ilgili CWE/dil hücresine yan etki yapmadığı gösterilir; holdout sonucu görülmeden default'a giremez |
| 6 | Adayı dondur ve yeni bağımsız test edin | OWASP dışı gerçek repo ya da yeni source group/template'lardan sürümlü, kilitli holdout; aynı koşullarda tek paired no-RAG/RAG final çalışması | Test grubu tuning sırasında açılmaz; örnekler/lisanslar doğrulanır; test sonrası ayar değiştirilirse bu holdout artık final sayılmaz ve yenisi gerekir |
| 7 | Teslim çıktısını güncelle | Rapor, README, çalışma kaydı, yeniden üretilebilir adapter/komutlar ve `rag.zip` | Rapor, veri kısıtları ve ham dataset hariç; ZIP integrity ve içerik filtresi doğrulanır |

### Deney tasarımı ve başarının anlamı

1. Başlangıç profili: güncel config ve indeks ile paired baseline. Her koşul aynı GPU, model, config hash'i, dosya sırası, temperature ve prompt kullanmalı. No-RAG koşulunda statik hints aynı kalır.
2. Tuning yalnız dev'de. Her varyantta yalnız bir faktör değişsin: (a) sonuç sıralaması, (b) pair seçim kuralı, (c) context bütçesi, (d) knowledge on/off veya (e) yeni korpus örneği. Bunları tek denemede birleştirmeyin.
3. Önce retrieval-only relevance ölçün; sonra seçilmiş en çok iki adayı tam dev taramasında ölçün. Her yeni kaynak/index değişiminde corpus hash'i ve config hash'i raporlanmalı.
4. Bir varyantın yalnız F1'i artması yeterli değil. En azından vulnerable TP düşmemeli, FN artmamalı ve safe-file false positive sayısı kötüleşmemeli. Bu koşullar çatışıyorsa karar, önceden belirlenmiş yanlış alarm/kaçırma maliyetine göre verilir; sonuca baktıktan sonra eşik seçilmez.
5. Süre ve token maliyeti de kalite ile birlikte değerlendirilir. Aynı kaliteyi anlamlı derecede daha az context/tokenla sağlayan varyant iyileştirme adayıdır. Sabit decoding tekrarı, yeni bağımsız örnek sayılmaz.
6. Başarı iddiasını ayrı katmanlarda kurun: retrieval relevance iyileşti mi? End-to-end kod taraması iyileşti mi? Yeni repo/template grubunda tekrarlandı mı? Bir katmanın sonucu diğerinin yerine geçmez.

### Sonraki doğrudan uygulanabilir adımlar

1. **Tamamlandı:** Juliet adapter, sabit template split'i ve ilk 52-vaka holdout ölçümü. Görülmüş 13 holdout grubunda tuning yapma.
2. **Tamamlandı:** 47 Juliet dev grubunda 94-vaka (47 safe/47 vulnerable) no-RAG/RAG baseline'ı. İki koşul aynı finding setini üretti; RAG'in end-to-end katkısı görülmedi.
3. **Tamamlandı, reddedildi:** Sabit-boolean ve source-to-sink takibi yönergesi. Dev F1'ini düşürdü ve safe-file FP'yi azaltmadı; prompt'a alınmayacak.
4. **Dev'de doğrulandı, varsayılan kararı açık:** `top_k_knowledge=0`, Juliet'te ve aynı 200-vaka/four-CWE OWASP manifestinde paired-RAG ile aynı TP/FP/FN ve CWE sonuçlarını verdi. OWASP'ta token -%5,8, context -%33,9, süre yaklaşık aynı; kalite ve safe-file FP değişmedi. Bunu tespit kalitesi kazanımı değil, context verimliliği adayı olarak değerlendir. Global default kararı öncesi bu bulguyu holdout'a dokunmadan ve teslimin hangi bağlamı göstermesi gerektiğini gözeterek gözden geçir.
5. **Tamamlandı, reddedildi:** PreparedStatement + `?` placeholder + concatenated SQL fragment örnek çifti ayrı geçici indekste denendi. Aynı 200-vaka RAG sample'ında TP sabit kaldı, FP 76→77 oldu, safe-file FP 70→71 çıktı, F1 0,6409→0,6385 düştü. Çifti ana korpusa ekleme.
6. **İnsan incelemesi gerekiyor:** 360 pooled retrieval adayı ve OWASP'taki yeni safe-FP vaka trace'leri için iki bağımsız relevance/hata etiketi. Bu sonuç olmadan başka örnek, retriever veya reranker seçme.
7. İnsan etiketleriyle retrieval relevance skorlarını, self/pair/source-group exclusion görünümünü ve hata taksonomisini üret; en fazla iki dev adayı seç.
8. Adayları aynı sabit dev üzerinde paired end-to-end ölç; başarısız adayları reddet ve gerekçeyi rapora yaz.
9. Ancak başarılı ve sabitlenmiş adaydan sonra yeni, kaynak grubu bağımsız holdout hazırla ve bir kez değerlendir.

### Hazır ikinci hata inceleme paketi — güncel OWASP 400-vaka SQLi false positive'leri

`scripts/prepare_owasp_sqli_review.py` son sabit 400-vaka no-RAG/RAG raporlarını, vaka manifestini, RAG retrieval trace'ini ve yerel işlenmiş örnek corpus'unu okuyup tam beş yeni safe CWE-89 alarmı için blinded formlar üretir. Kaynak kod yorumları ve BenchmarkTest kimlikleri temizlenir; iki reviewer farklı sırada aynı beş vakayı alır, tahmin/expected etiketi görmez. `reports/owasp_sqli_review_400/answer_key.jsonl` ayrı kalır. Beş vakada da ana RAG aynı JDBC safe/vulnerable contrast pair'ini getirmiştir; bu bağlamın source-to-sink muhakemesine etkisi insan incelemesiyle doğrulanmalıdır.

Üretim ve ayrı tarayıcı formları:

```bash
.venv/bin/python scripts/prepare_owasp_sqli_review.py
.venv/bin/python scripts/build_sqli_flow_review_ui.py --input reports/owasp_sqli_review_400/reviewer_1.jsonl --output reports/owasp_sqli_review_400/reviewer_1.html
.venv/bin/python scripts/build_sqli_flow_review_ui.py --input reports/owasp_sqli_review_400/reviewer_2.jsonl --output reports/owasp_sqli_review_400/reviewer_2.html
```

Bu beş vaka aynı OWASP BenchmarkJava GPL-2.0 geliştirme örneklemindendir; bağımsız holdout değildir. Reviewer kodu, answer key, trace ve HTML yalnız ignore edilen `reports/` altında tutulur; Git/`rag.zip` içine dahil edilmez. Formlar hazırdır ama insan etiketlemesi yapılmış sayılmaz.

Generator no-RAG/RAG raporlarının model, embedding modeli, dataset revision ve sample-manifest hash'ini eşleştirir; eski reviewer JSONL dosyalarını varsayılan olarak ezmez. Yeni bir paket için yeni `--output-dir` kullanın. Var olan formları silerek yenilemek ancak bilinçli `--force-overwrite` ile mümkündür.

### Hazır inceleme paketi — 200-vaka SQLi karar değişiklikleri

İnsan incelemesini başlatmak için `reports/sqli_error_review_dev_README.md` ve iki bağımsız JSONL formu üretildi: `reports/sqli_error_review_dev_reviewer_1.jsonl` ve `reports/sqli_error_review_dev_reviewer_2.jsonl`. Paket, no-RAG → ana RAG arasında tahmini değişen 7 vakayı ve reddedilen partial-parameter pair'in ek yanlış alarm verdiği 1 vakayı kapsar. Her kayıtta kaynak kodun yorum/test etiketi temizlenmiş kopyası, ilgili retrieved örneklerin kodu ve source-to-sink, safe/vulnerable, her örnek için 0–3 relevance ve hata türü alanları bulunur. İki form farklı sırada. `reports/sqli_error_review_dev_answer_key.jsonl` beklenen etiket ve model bulgularını tutar; iki reviewer formu doldurana kadar açılmamalıdır.

İki form tamamlanınca `python scripts/merge_sqli_flow_reviews.py reports/sqli_error_review_dev_reviewer_1.jsonl reports/sqli_error_review_dev_reviewer_2.jsonl --output-jsonl reports/sqli_error_review_dev_merged.jsonl --output-summary reports/sqli_error_review_dev_agreement.json` ile referansları birleştirip safe/vulnerable Cohen kappa, 0–3 relevance weighted kappa, exact agreement ve taxonomy Jaccard üret. Birleştirici assessment, source-to-sink açıklaması, en az bir taxonomy etiketi ve her retrieved örneğe score ister; answer key okumaz ve eksik alanlarda varsayılan olarak durur. Taslak anlaşma sayıları için `--allow-incomplete` kullanılır, bu seçenek eksikleri tamamlanmış etiket saymaz.

JSONL düzenlemek yerine aynı vakaları yerel browser formunda görmek için `scripts/build_sqli_flow_review_ui.py` ile reviewer başına ayrı HTML üret. Arayüz source-to-sink değerlendirmesi, her retrieved örneğe relevance puanı, taxonomi kutuları, local autosave ve JSONL import/export sağlar. Generated HTML kod örnekleri içerdiğinden `reports/` dışına, Git'e veya ZIP'e koyma. HTML arayüzü render edildiği tarayıcıda elle kontrol edildikten sonra JSONL export alınır; merge adımı yine iki ayrı reviewer dosyasını ister.

Bu sekiz vaka yalnızca geliştirme teşhisidir ve aynı OWASP BenchmarkJava kaynağından gelir. İnsan puanı veya yeni bağımsız holdout yerine geçmez. Kaynak snippet'leri, anahtar ve formlar `reports/` altında ignore edilir; Git/ZIP'e alınmaz. Paket doğrulaması: her iki reviewer dosyasında aynı sekiz `FLOW-*` referansı, cevap anahtarında sekiz vaka; blinded formlarda expected/predicted label alanı veya orijinal BenchmarkTest kimliği bulunmaması.

### Ingestion güvenilirliği: embedding NaN kurtarması

RAG indeksinin tekrarlanabilirliği için ingestion hataları da kabul kapısına dahildir. 2026-12-09'da BGE-M3 / Ollama hatası `owasp-zero_trust_architecture_cheat_sheet-41` kaydında yeniden üretildi: ilgili batch HTTP 500 `unsupported value: NaN` verdi; başlık ve içerik ayrı embedding alırken varsayılan birleşik belge düzeni hata verdi. `vulnscan/ingest.py` yalnız bu NaN hatasında batch'i ikiye ayırıp sorunlu kaydı bulur, sonra `Title: ...\nContent: ...` düzeniyle bir kez yeniden dener. Başarılı kayıt kimliği manifestte `embedding_fallbacks` olarak tutulur; kayıt sessizce atlanmaz. Diğer API hataları fallback zincirini tetiklemez.

Embeddings tamamlanmadan var olan koleksiyon artık `recreate` edilmez; başarısız embedding eski indeksi korur. İzole geçici index'te knowledge koleksiyonunun tamamı 5.642 / 5.642 belge olarak yeniden kuruldu, fallback manifestte tek kayıt gösterildi, fallback vektörü 1.024 boyutlu ve sonlu değerliydi; aynı konuya yapılan retrieval sorgusu ilgili cheat-sheet kaydını ilk sırada döndürdü. Ana `vectordb/` değiştirilmedi ve bu operational resilience sonucu tespit kalitesi iyileşmesi olarak sunulmayacak. Tutorial hata giderme yönergesi yeni davranışla eşitlendi.

Bu yol haritasının mevcut tamamlanma durumu: Juliet adapter, ilk heldout pilotu, 47-grupluk dev baseline'ı, iki Juliet ablation'ı, 200-vaka/four-CWE OWASP examples-only ablation'ı ve bir özel SQLi pair deneyi tamamlandı. Sabit-boolean prompt'u ve özel pair reddedildi. Knowledge kapalı profil iki dev kaynakta kaliteyi koruyup prompt/context maliyetini azalttı; safe-file yanlış alarmlarını azaltmadığı ve independent holdout'ta doğrulanmadığı için henüz final varsayılan kararı değil. Aynı JDBC örnek çiftinin hem dört vulnerable vakayı yakalayan hem üç güvenli vakada alarm oluşturan retrieval farkları, hata nedeninin örnek seçimi kadar LLM'in source/reaching-definition muhakemesinde olduğunu gösteriyor. 360 retrieval adayı insan etiketlemesi, hata taksonomisi ve yeni bağımsız holdout hâlâ eksik. Bu kanıt RAG'in genel tespit kalitesinin iyileştiğini göstermiyor; yalnızca context verimliliği adayı destekliyor.

### Sonraki deney — SQLi guard örneğinin kabul kapısı (2026-12-09)

Java JDBC örnek çeşitliliği için eklenen constant-guard safe/vulnerable çift, aynı 50 OWASP CWE-89 vakasında denendi. Yeni paired-RAG 22/20/3, F1 0,6567 ve 20 safe-file FP verdi; önceki paired RAG 25/25/0, F1 0,6667 ve 25 safe-file FP; no-RAG 21/22/4, F1 0,6176 ve 20 safe-file FP verdi. Vaka bazında beş safe false positive temizlendi, üç true positive kaybedildi. Dolayısıyla retrieval sample diversity eklendi, fakat precision/recall dengesi değişti ve paired-RAG'in önceki F1'i aşılmadı.

**İlk uygulama kararı:** Örneği geçici olarak retrieval korpusuna ekleyip tam benchmark ile sınama; varsayılan parametreleri değiştirmeme. Sonraki kabul adımları: (1) aynı güncel index ile aynı 200 dosyalık eşleşmiş no-RAG/RAG kümesini tekrar çalıştır, (2) CWE-89 haricindeki hücrelerde olası retrieval yan etkisini doğrula, (3) safe false positive ve kaçan vulnerable vakaları source-to-sink gerekçesiyle etiketle, (4) bağımsız source-group Java SQLi kümesi edinip aynı profili orada bir kez doğrula. 200-file ölçümü kazanç göstermiyorsa genel varsayılanı değiştirmek yerine bu çifti yalnız benchmark sonucu olarak tut veya geri al. Bu OWASP örnekleri tuning/dev verisidir; bağımsız holdout değildir.

### 200 dosyalık kabul kapısı sonucu (2026-12-09)

Constant-guard çiftli güncel index, aynı `c313cd99...` vaka manifestinde 80/73/20, F1 0,6324 ve 67 safe-file FP verdi. Eski paired-RAG 83/78/17, F1 0,6360 ve 72 safe-file FP idi; no-RAG 79/75/21, F1 0,6220 ve 67 safe-file FP idi. Değişen sekiz dosyanın tamamı CWE-89: beş safe yanlış alarmı düştü ve üç vulnerable tespit kaçtı; diğer CWE hücreleri değişmedi. Sonuç güncel çiftin no-RAG'e göre küçük F1 artışı verdiğini, fakat eski paired-RAG'e göre F1'i az düşürdüğünü doğruluyor. Safe-file FP yalnızca no-RAG seviyesine döndü.

**Karar kapısı:** Bu korpus adayı inceleme aşamasında kalsın; varsayılan ranking/selection ayarı değişmesin ve sonuç “RAG iyileşti” diye sunulmasın. Sonraki işler sırasıyla (1) sekiz değişen vakanın source-to-sink ve retrieved pair uygunluğunu insan gözüyle kaydetmek, (2) ikinci, bağımsız upstream Java SQLi source group bulup lisans/provenance kontrolü yapmak, (3) group/template bazında ayrılmış yeni dev/holdout oluşturup seçimden sonra bir kez ölçmek, (4) precision/recall ve FP maliyetini beraber kabul kriterine bağlamaktır. Holdout'a bakarak örnek veya ayar değiştirilmez.


**Kabul sonucu:** Güncel 200-vaka ölçümü F1'i eski paired-RAG'e göre düşürdü ve üç SQLi tespitini kaybetti. Top-k=4 ablation aynı 50-vaka metriğini verdi, sadece prompt/context maliyetini artırdı. Bu nedenle guard çifti ana `data/curated/java.yaml` korpusundan çıkarıldı; deney kaydı ve hata vaka adları raporda korunuyor. İleride yeni bir safe/vulnerable çift eklemek için en azından aynı geliştirme setinde TP/FN kaybı olmaması veya önceden kararlaştırılmış iş-maliyeti kriterini karşılaması kabul koşulu olsun. Ardından bağımsız source-group değerlendirmesi gerekir.

**Geri dönüş doğrulaması:** Çift çıkarılıp index yeniden kurulduktan sonra aynı 50 CWE-89 ölçümü 25/25/0, F1 0,6667 ve 25 safe-file FP verdi; önceki paired-RAG sonucu birebir tekrarlandı. Dolayısıyla mevcut temel profile dönüldü. False-positive azaltımı hâlâ çözülmemiş ana RAG iyileştirme hedefidir.

### Güncel genişletilmiş ölçüm: 400 OWASP dosyası (2026-12-09)

Dört CWE'nin her birinde 50 vulnerable + 50 safe dosya kullanılarak aynı manifest üzerinde paired no-RAG/RAG ölçümü tamamlandı. Hash `650b1e58cd942d5a0be6e7c41884b598fcfbc7eddf6de3549676ee4e892f0a46`, upstream revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`, 7B coder model ve GPU.

| Koşul | TP/FP/FN | F1 | Safe-file FP / 200 | Süre | Prompt tokens |
|---|---:|---:|---:|---:|---:|
| no-RAG | 158/165/42 | 0,6042 | 142 | 1.930,7 sn | 657.501 |
| paired RAG | 162/159/38 | 0,6219 | 147 | 2.048,6 sn | 793.602 |

RAG +4 TP, -6 toplam FP, -4 FN, +0,0177 F1 getirdi; ancak safe-file FP +5 oldu. Bu beş yeni güvenli alarm CWE-89 hücresinde; CWE-89 vulnerable vakalarda üç ek TP ve 10 daha az yanlış bulguya karşın safe-file FP 43'ten 48'e çıktı. CWE-22 yalnız bir vaka iyileşti; CWE-78 ve CWE-79 değişmedi. 88 SQLi-hint chunk'ın tamamında aynı JDBC örnek çifti seçildi. Bu nedenle sonuç RAG'in bu örneklemde F1/recall avantajı verdiğini, ancak false-positive hedefini henüz çözmediğini gösteriyor; varsayılan retrieval değişmeyecek.

**Sıradaki işler:** (1) Safe SQLi dosyalarındaki beş yeni alarmı ve retrieved JDBC örneğini kaynak-sink akışına göre iki ekip üyesi ayrı ayrı relevance-review etsin; 360 havuz adayını tamamlayıp anlaşmazlıkları uzlaştırın. (2) Java CWE-89 korpusundaki mekanizma çeşitliliği boşluğunu lisansı/provenance'ı doğrulanmış, bağımsız source group'lardan giderin; OWASP GPL kodunu MIT arşivine taşımayın. (3) retrieval değişikliğini yalnız dev üzerinde seçin ve aynı 400 set üzerinde karar verin; safe-file FP azalırken vulnerable TP/FN kaybına izin vermeyen kabul eşiği kullanın. (4) ardından farklı repository/template grubundan kilitli holdout üzerinde tek final karşılaştırma yapın. Tüm 400-vaka sonuçları aynı benchmark ailesinden geliştirme verisidir.

### CWE-89 safe-negative örneği ve prompt deneyi (2026-12-09)

400-vaka SQLi hücresindeki false positive'leri anlamak için iki kontrollü ablation yapıldı. Önce daha ayrıntılı SQL `PreparedStatement` / source-to-sink grounding yönergesi aynı 100-vaka CWE-89 sample'ında 50/49/0, F1 0,6711, safe-file FP 49 verdi; varsayılan paired RAG 50/48/0, F1 0,6757, safe-file FP 48. Bir alarmı kaldırırken iki yeni safe alarm yarattığı için prompt adayı reddedildi.

NIST SARD public-domain Juliet Java 1.1.1 (#28) resmî suite sayfasından metadata/SHA doğrulandı; 57 MB arşiv `data/external/JulietJava-1.1.1.zip` altında gitignored tutuldu (SHA `d49fa8086bbaa395df2ab912b948929e13b4317950fbcb648e973ca70aab2e68`). Ham verinin hiçbir kısmı indexlenmedi veya ZIP'e konmadı. Suite'in hardcoded-vs-untrusted source fikrinden kısa curated pair yazıldı. Aynı 100 CWE-89 case'de yeni pair'li RAG 50/46/0, F1 0,6849 ve 46 safe-file FP verdi: önceki RAG'e göre TP/FN sabit, iki safe yanlış alarm azaldı. Pair curated corpus'ta dev adayı olarak tutuluyor; bu tuning için kullanılan aynı Benchmark kaynağıdır.

**Sonraki kabul kapısı:** Bu pair'i genel çözüm olarak sunmayın. Önce ayrı Juliet source/template group'larından blind holdout seçin; aynı dil/CWE için label split ve `group_id` garantileyin; adapter yalnız gerekli CWE89 Java method path'lerini almalı, bad/good aynı dosyada olduğundan whole-file label sızıntısı yapmamalıdır. Yeni pair'in gerçekten farklı flow template'lerinde retrieval yaptığını ve no-RAG/önceki RAG ile eşleşmiş ölçümde TP düşürmeden safe FP azalttığını orada doğrulayın. Prompt-grounding ablation varsayılan config'e eklenmeyecek.

### Juliet source-group inventory before adapter work

Resmî suite indirildi ve checksum doğrulandı; ilk arşiv taramasında CWE-89 altında 3.722 Java source dosyası bulundu. Yaygın dosya adı kalıbı 60 source/sink template prefix'i gösteriyor; suite ayrıca farklı suffix/variant biçimleri içerdiğinden bu 60 prefix tüm dosyaların tamamlanmış group envanteri değildir. Dosyalarda çoğunlukla aynı sınıf içinde hem `bad()` hem `good()`/good helper path'leri bulunuyor. Bağımsız holdout için dosya düzeyinde bad/good etiketlemek sızıntı üretir; adapter method path'lerini ayırmalı ve helper call graph'ını korumalı, tüm aynı template prefix varyantlarını tek group olarak aynı split'te tutmalıdır. Bu envanter keşif bulgusudur; Juliet benchmark adapter'i henüz tamamlanmadı.
### Güncel karar: Java constant-flow adayını dev doğrulamasından sonra tut (2026-12-09)

12 safe / 7 vulnerable hedef vakada literal branch folding tek başına yanlış alarmı azaltmadı. Metot içinde tanımlı, yalnız bir string literal ataması bulunan local değişkeni aynı SQL sink statement'ında kullandığında modele kısa static-flow notu vermek hedef kümede 7/7 TP'yi korudu ve safe-file FP'yi 12'den 11'e düşürdü. Alanlar, parametreler, unknown koşullar ve çoklu atamalar için not üretilmez.

Sıkılaştırılmış bu son kod 282 Juliet CWE-89 dev vakasının tamamında yalnız RAG ile tekrar çalıştırıldı. Önceki RAG baseline'a göre TP/FN aynı kaldı, finding-level FP 390'dan 176'ya, safe-file FP 141'den 120'ye indi; F1 0,4196'dan 0,6157'ye çıktı. Bu nedenle dar Java düzeltmesi tutulabilir. Ancak 120 güvenli dosyada alarm sürdüğü için daha geniş yanlış-alarm sorunu açık kalır.

**Sıradaki işler:** (1) 120 kalan safe-file alarmını source-to-sink akış türlerine göre kümele ve birkaç farklı şablonda kök nedeni incele; (2) aynı konservatif koşullarla yeni tek değişkenli adayları önce hedef vakalarda ölç; (3) yalnız pozitifleri koruyan aday için aynı dev kümesinde bir RAG-only doğrulama yap; (4) ancak sonra bağımsız, kilitli template-group holdout'a geç. Bu Java sonucu Python, JavaScript, C/C++, C#, Go, PHP veya Ruby desteği için doğrulama sayılmaz.
