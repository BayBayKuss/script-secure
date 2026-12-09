# RAG kalite ve hız iyileştirme kaydı

Bu belge, RAG arama ve bağlam oluşturma katmanında yapılan ölçümleri kaydeder. Eski bölümlerde tarihli benchmark profilleri yer alır. Güncel temel profil: `qwen2.5-coder:7b`, `bge-m3:latest`, `num_ctx=8192`, `num_predict=2048`, `think=false`, sıcaklık 0, ipuçları açık. En güncel veri ayrımı ve eşleşmiş holdout ölçümü §9–10'dadır. Yerel JSON raporları `reports/` altında üretilir ve `.gitignore` nedeniyle Git'e eklenmez.

## 1. Ölçümün tekrarlanması

| Koşul | TP | FP | FN | F1 | Konum recall | Süre |
|---|---:|---:|---:|---:|---:|---:|
| No-RAG önceki koşu (GPU offload yoktu) | 28 | 19 | 19 | 0,596 | 0,66 | 1.497,7 sn |
| No-RAG tekrar (GPU offload yoktu) | 28 | 19 | 19 | 0,596 | 0,66 | 1.719,8 sn |
| No-RAG, güncel varsayılan config + GPU | 30 | 14 | 17 | 0,659 | 0,70 | 254,4 sn |

İlk iki koşuda NVIDIA kullanımı görülmedi; aynı model/seed ile kalite sayımları tekrarında eşleşti. GPU koşusu ayrı bir tekrar olarak raporlanıyor; GPU/CPU farkı ve model çıktısının değişkenliği yüzünden CPU ve GPU metriklerini tek bir nedene bağlamıyoruz.

## 2. Mevcut getirilen kaynakların denetimi

Önceki tam RAG raporunda açık içeren yedi dosyada getirilen 28 kod örneğinin 27'si, aynı dosyanın etiketli açıklarından en az birinin CWE ailesiyle eşleşti. Bu dosya düzeyi karşılaştırmadır; her örneğin doğru satırla ilişkisini kanıtlamaz. Güvenli yedi dosyanın her birine de dört açık örneği verilmişti. Dolayısıyla sabit sayıda örnek eklemek güvenli dosyalarda gürültü üretiyor.

## 3. Retrieval-only arama karşılaştırması

Etiketli her açığın kaynak satırı çevresinden 47 sorgu üretildi. Bu ölçüm analiz LLM'ini çağırmaz; aynı dil ailesindeki code-example kayıtlarında CWE ailesi eşleşmesini Recall@k ve MRR ile ölçer.

| Arama yöntemi | Recall@1 | Recall@3 | Recall@5 | MRR |
|---|---:|---:|---:|---:|
| Dense | 0,574 | 0,745 | 0,787 | 0,670 |
| BM25 | **0,702** | **0,830** | **0,872** | **0,775** |
| Eşit ağırlıklı RRF | 0,617 | 0,830 | 0,872 | 0,729 |
| Dense:BM25 = 1:2 | 0,681 | 0,830 | 0,872 | 0,766 |
| Dense:BM25 = 1:4 | 0,681 | 0,830 | 0,872 | 0,763 |

Bu benchmarkta BM25 tek başına ilk sırada az farkla daha iyi. Hibritte BM25'e iki kat ağırlık seçildi; dense kanal semantik yedek olarak korunuyor. Üst-5 başarısı BM25 ile aynı, ilk sırada ise saf BM25'ten düşük. Sonuçlar bu 47 örnekle sınırlıdır.

Bu ablation, her etiket için tek satır-penceresi sorgusu kullanır; üretimdeki `for_chunk` akışı çoklu ipucu sorguları ve CWE ailesi seçimini de uygular. Bu yüzden ayar tercihi retrieval-only yön gösterimidir; tam tarama benchmarkı entegre etkisini ayrıca ölçer.

Arama süreleri: ilk soğuk koşuda embedding 32,13 sn, Chroma/BM25 sorguları 0,28 sn; ısınmış koşuda embedding 6,28 sn, arama 0,30 sn. Tekrarlanan sorgular indeks aramasında ucuz, embedding çağrısı ana gider.

## 4. Retriever ve bağlam değişiklikleri

- Her chunk için en fazla üç farklı ipucu bölgesi ve bir tam chunk sorgulanır.
- Dense Chroma aramaları sorgu pencereleri için toplu çağrılır.
- RRF, dense kanalların toplamına göre BM25'i iki kat ağırlıklandırır.
- Örnek sıralamasında aynı dildeki kayıtlar tercih edilir; başka diller yedek kalır.
- Knowledge bağlamı `top_k_knowledge` toplam sınırını aşmaz; OWASP eşleştirmeleri toplu getiriden seçilir.
- Benchmark JSON'ına retrieval süresi, LLM süresi, prompt token sayısı ve bağlam karakter sayısı eklenir.
- İlk tam koşuda güvenli, ipucusuz dosyaya da dört örnek geldiği görüldü. Sonraki denemede örnekler yalnızca statik ipuçlarının CWE ailesiyle eşleştiğinde ekleniyor; hiç ipucu yoksa zafiyetli kod örneği araması atlanıyor. Kullanılmayan örnek kotası genel sonuçlarla doldurulmuyor.

## 5. Yeni RAG tam benchmarkı ve latency ayrıştırması

| RAG sürümü | TP | FP | FN | F1 | Konum recall | Güvenli dosya FP | Süre |
|---|---:|---:|---:|---:|---:|---:|---:|
| İlk ölçüm (önceki kod) | 31 | 14 | 16 | 0,674 | 0,766 | 11 | 2.991,7 sn |
| Sorgu batching + bağlam cap | 34 | 18 | 13 | 0,687 | 0,787 | 17 | 369,6 sn |
| CWE ile eşleşen örnekler, ipucusuz chunk'ta örnek yok (GPU) | **35** | **14** | **12** | **0,729** | **0,809** | **13** | **351,0 sn** |
| Aynı sürüm, varsayılan config ile tekrar (GPU) | **35** | **14** | **12** | **0,729** | **0,809** | **13** | **291,1 sn** |

Güncel GPU no-RAG koşusuna kıyasla RAG iki tekrarda da 5 fazla doğru bulgu, aynı 14 toplam yanlış alarm, 5 az kaçırma verdi; F1 0,659'dan 0,729'a çıktı. Güvenli dosya FP iki koşulda da 13. Önceki RAG sürümüne göre F1 0,055 yükseldi; ilk RAG ölçümündeki güvenli dosya FP 11'den 13'e çıktı. Ara sürümün gürültüsü daha yüksek olduğu için alakasız örnekleri kota doldurmak amacıyla eklememe kararı korundu.

### Son koşunun süre ve bağlam ölçümleri

| GPU RAG koşusu | Toplam süre | Retrieval | LLM | Prompt token | Bağlam karakteri | Output token |
|---|---:|---:|---:|---:|---:|---:|
| İlk | 351,0 sn | 8,1 sn | 342,9 sn | 45.273 | 92.935 | 6.594 |
| Varsayılan config ile tekrar | 291,1 sn | 7,2 sn | 283,8 sn | 45.273 | 92.935 | 6.594 |

`ollama ps`, iki GPU RAG koşusunda hem `qwen2.5-coder:7b` hem `bge-m3:latest` için `100% GPU` gösterdi; `nvidia-smi` yaklaşık 6 GB / 8 GB VRAM kullanımını gösterdi. Bu son değer GPU'ya ayrılan bellek, anlık kullanım yüzdesi değil.

Retrieval toplam sürenin %2,5'i civarında; maliyetin çoğu LLM analizinde. GPU'da no-RAG LLM süresi 254,4 sn, RAG LLM süresi 283,8 sn; RAG bağlamı toplam prompt tokenını 24.087'den 45.273'e çıkardı ve uçtan uca süreyi 254,4'ten 291,1 saniyeye uzattı. Eski 2.991,7 saniyelik koşulla doğrudan hız oranı kıyaslamıyoruz; orada GPU yerleşimi aynı şekilde doğrulanmamıştı.

### Son koşunun dil kırılımı

| Dil | TP | FP | FN | Recall |
|---|---:|---:|---:|---:|
| C# | 5 | 0 | 1 | 0,83 |
| Go | 5 | 2 | 2 | 0,71 |
| Java | 4 | 2 | 2 | 0,67 |
| JavaScript | 4 | 2 | 3 | 0,57 |
| PHP | 7 | 3 | 1 | 0,88 |
| Python | 4 | 4 | 2 | 0,67 |
| Ruby | 6 | 1 | 1 | 0,86 |

### Son koşunun CWE kırılımı

| CWE | TP | FP | FN | Not |
|---|---:|---:|---:|---|
| CWE-22 | 5 | 5 | 0 | Recall yüksek, çok yanlış alarm |
| CWE-78 | 5 | 2 | 1 |  |
| CWE-89 | 7 | 2 | 0 |  |
| CWE-502 | 5 | 0 | 0 |  |
| CWE-639 | 0 | 0 | 5 | Bu veri kümesinde hiç bulunamadı |
| CWE-601 | 2 | 0 | 1 |  |
| CWE-79 | 3 | 1 | 0 |  |
| CWE-918 | 1 | 1 | 1 |  |
| Diğer 11 tek/az örnekli CWE | 7 | 3 | 4 | Sonuçlar düşük örnek sayısı nedeniyle oynak |

JavaScript recall'ı en düşük (0,57), Python'da yanlış alarm sayısı en yüksek (4). CWE-639 için 5 etiketli örneğin tamamı kaçtı; bu CWE ve JavaScript/Python örnekleri için veri, hint kuralı ve retrieval içeriğini genişletmek sonraki en değerli iştir.

## 6. Veri kümesi kapsamı ve sınırlamalar

Mevcut set 14 dosya içeriyor: yedi dilin her birinde bir güvenli, bir zafiyetli dosya. Toplam 47 açık etiketi, yalnızca 7 zafiyetli dosyaya dağılmış; yani 47 ölçüm 47 bağımsız program anlamına gelmiyor. Etiketler 19 CWE'ye dağılıyor, CWE başına 1–7 bulgu var. Dil düzeyinde dosya sayısı dengeli, CWE düzeyinde değil. Bu set dönem projesi demosu ve ilk karşılaştırma için yeterli; yöntemin genel başarı iddiası için yeterli değil. Güvenilir ölçüm için dosya/depoya göre ayrılmış test seti ve daha fazla bağımsız güvenli/açık örneği gerekir.

## 7. Önerilen sonraki işler

Bu maddeler önceki ölçümden sonra önerilmişti. Gerçekleştirilen işler, ölçümler ve güncellenmiş kalan işler §8'de kayıtlıdır.

1. **Test setini büyüt:** Öncelik CWE-639 (5/5 kaçtı), CWE-22 (5 FP) ve düşük recall görülen JavaScript/Python. Önce bu sınıflara birden fazla bağımsız dosya ve her zafiyet için benzer ama güvenli bir karşı örnek ekle. Aynı dosyanın parçalarını dev/holdout'a bölme; dosya veya depo bazında ayır.
2. **Güvenli örnekleri de indeksle:** Şu an `code_examples` koleksiyonu esasen açıklı örneklerden oluşuyor. Güvenli karşı örnekleri açıkça `safe` etiketiyle ekleyip prompt'ta “güvenli örnek” olarak tanıt; zafiyetli örnekle karıştırma. Bu, özellikle CWE-22 yanlış alarmlarını değerlendirmek için yararlı.
3. **Retrieval ayarlarını dev setinde seç:** BM25 ağırlığı, top-k, dil filtresi ve bağlam sınırını yalnız geliştirme kümesinde karşılaştır. Son test kümesini ayar seçerken kullanma.
4. **Bağlamı alakaya göre sınırla:** Örnek sayısını sabit doldurmak yerine CWE ailesi, dil ve retrieval skoru ile seç; 45.273 prompt tokenını azaltırken F1/recall'ın korunup korunmadığını ölç.
5. **GPU tekrarı yap:** Varsayılan config sabit kalırken no-RAG ve RAG koşullarını en az üç kez çalıştır; F1/precision/recall ortalaması ve değişkenliğini, retrieval/LLM süresini birlikte kaydet. Mevcut tek paired GPU koşusu performans işareti verir, istatistiksel kesinlik vermez.

## 8. İlk dosya bazlı holdout (v1; güncel durum §9'da)

### Veri ayrımı ve örneklerin indeksi

Bu, ilk split'in tarihsel kaydıdır: eski 14 benchmark dosyası ve üç yeni geliştirme çifti dev'de; beş yeni çift holdout'taydı. O anki toplam kapsam 30 dosya / 55 açık etiketi / 7 dil (dev 20 dosya/50 etiket, holdout 10 dosya/5 etiket) idi. Bu holdout daha sonra incelendi ve dev'e taşındı; güncel taze holdout v2 §9'da tanımlıdır.

Curated kod çiftlerinde 108 güvenli `fixed_code` örneği ayrı `safe` türünde belge olarak embedding indeksine eklendi. Kod örneği koleksiyonu 657'den 765 belgeye çıktı. Kaynağı doğrulanmış sabit düzeltme bulunmayan CWE örneklerinden yapay güvenli örnek üretilmedi. Retriever CWE ailesine göre eşleşen güvenli/açık çifti varsa ikisini de bağlama koyuyor; prompt açıkça “Secure counterexample” ve “Known vulnerable example” diye ayırıyor.

CWE-639 için Python/JavaScript/Java'da nesne kimliğiyle kayıt seçen API'lere statik inceleme ipucu eklendi. Bu ipucu bulgu değildir; modelden sahiplik/tenant yetkisini çevre kodda kontrol etmesini ister. Python'da `owner_id` / `user_id` / `tenant_id` filtresi görülen ve sıradan parametreli sorgular bu CWE ipucunu almıyor. CWE-639 için tam tarama recall'ı yine düşük kaldığından, kural ve örnekler daha fazla uygulama testiyle genişletilmeli.

### Retrieval tuning — yalnız dev

50 dev sorgusunda retrieval-only ablation:

| Arama | Recall@1 | Recall@3 | Recall@5 | MRR |
|---|---:|---:|---:|---:|
| Dense | 0,600 | 0,700 | 0,760 | 0,665 |
| BM25 | 0,680 | 0,820 | 0,820 | 0,749 |
| RRF, eşit | 0,600 | 0,760 | 0,840 | 0,701 |
| RRF, BM25 2x | 0,620 | 0,780 | 0,840 | 0,714 |
| RRF, BM25 4x | **0,660** | 0,780 | 0,820 | **0,738** |

Bu sonuçla üretimde BM25 ağırlığı 2'den 4'e çıkarıldı; dense arama semantik yedek olarak tutuluyor. Holdout'ta beş sorgunun beşinde BM25 ve hibrit arama doğru CWE ailesini ilk üçte buldu. Bu 5 örneklik sonuç tuning kararına katılmadı ve güvenilir başarı tahmini sayılmaz. Retrieval-only raporları `reports/retrieval_dev_final.json` ve `reports/retrieval_holdout_final.json` altında yerel olarak üretildi.

### Bağlam boyutu adayını dev'de deneme

Kontrollü karşılaştırmada aynı dev seti, model, seed (42), `temperature=0.0` ve GPU ile iki bağlam profili çalıştırıldı. Değişenler yalnızca RAG kotası ve karakter bütçesiydi:

| Profil | Örnek/knowledge/context | TP / FP / FN | Precision | Recall | F1 | Bağlam karakteri | Prompt tokenı | Süre |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Eski geniş profil | 4 / 4 / 14.000 | 39 / 15 / 11 | 0,722 | 0,780 | 0,750 | 118.854 | 54.790 | 394,3 sn |
| Küçük profil | 2 / 2 / 9.000 | 39 / 10 / 11 | 0,796 | 0,780 | 0,788 | 63.960 | 42.363 | 359,6 sn |

Küçük profil bağlam karakterini %46, prompt tokenını %23 azalttı; recall aynı kaldı, precision ve F1 yükseldi. Bu tek eşleşmiş dev deneyi kalite korunumu için önceki kıyaslardan daha güçlü kanıt sağlıyor. Bu nedenle `config.toml` varsayılanı 2/2/9.000 ve `temperature=0.0` yapıldı; sabit sıcaklık Qwen 2.5 Coder'ın GPU benchmark sonuçlarını tekrar etmeyi kolaylaştırıyor (`think=false`). Süre farkı yalnız bir çalışma olduğundan hız kazanımı kesin performans iddiası değildir.

### Eşleşmiş holdout v1 taramaları — RTX 4060 Laptop GPU (tarihsel)

Aynı 10 holdout dosyası, final profili (`top_k_examples=2`, `top_k_knowledge=2`, `max_context_chars=9000`, `temperature=0.0`), aynı model (`qwen2.5-coder:7b`), BGE-M3 indeksi ve üç eşleşmiş seed (42/43/44) üzerinde hints açıkken RAG'li ve RAG'siz çalıştırıldı. Ollama `ollama ps` her analiz/embedding modelini `100% GPU` gösterdi; VRAM kullanımı yaklaşık 6 GB / 8 GB idi. RAG'siz ölçümde `context_chars=0` olması beklenir.

| Koşul | Precision ort. ± std | Recall ort. ± std | F1 ort. ± std | TP / FP / FN (ort.) | Güvenli dosya FP (ort.) | Süre ort. ± std |
|---|---:|---:|---:|---:|---:|---:|
| Hints, RAG yok | 0,800 ± 0,000 | 0,800 ± 0,000 | 0,800 ± 0,000 | 4 / 1 / 1 | 0 | 27,5 ± 0,3 sn |
| Hints + RAG | 0,800 ± 0,000 | 0,800 ± 0,000 | 0,800 ± 0,000 | 4 / 1 / 1 | 0 | 33,7 ± 0,5 sn |

Bu küçük holdout'ta RAG, beş zafiyetin dördünü her koşuda buldu; RAG'siz koşu da aynı dört etiketi buldu. Final profilde precision/recall/F1 aynı kaldı; RAG ortalama süreyi 6,2 saniye artırdı. Burada uçtan uca kalite artışı gözlenmedi, fakat önceki geniş bağlam profilinde görülen yanlış alarm artışı final profilde yok. Kaçırılan açık üç koşuda da C# CWE-639 örneğiydi. Bu bulgu, IDOR için doğrudan sahiplik kontrolü muhakemesi ve daha çeşitli framework örnekleri gerektiğini gösteriyor.

± değerler n=3 için popülasyon standart sapmasıdır. Süre varyansı no-RAG için 0,082 sn²; RAG için 0,202 sn² oldu. Precision/recall/F1 varyansı bu tekrar kümesinde 0'dır. Bunlar güven aralığı/istatistiksel anlamlılık iddiası değildir. `temperature=0.0` ve `think=false` altında seed değişse de çıktılar aynı kaldı; sıfır metrik varyansı model genelleme değişkenliğini değil, bu dar testin tekrarlanabilirliğini gösteriyor. Holdout daha önce eski bağlam profiliyle de incelendiği için final profil sonucu kör, bağımsız holdout değerlendirmesi değildir. Tam raporlar `reports/bench_qwen2.5-coder-7b_{rag-hints,hints}_20261208-*.json` altında yerel olarak tutuldu ve Git/zip'e alınmadı.

### GPU / CPU durumu

Sistem CPU'ya sabitlenmiş değil. Ollama modeli otomatik olarak GPU'ya offload ediyor; son benchmark serisi sırasında Qwen ve BGE için `100% GPU`, NVIDIA RTX 4060 Laptop'ta yaklaşık 6 GB / 8 GB bellek görüldü. CPU'da çalışan daha eski sonuçlarla bu GPU sürelerini aynı hız testi gibi kıyaslamayın.

### Buradan sonraki teknik işler

1. Holdout'u her CWE için en az 20 bağımsız zafiyetli örneğe ve eşleşmiş güvenli örneğe büyütün; mümkünse farklı repo ve framework'lerden alın.
2. Özellikle CWE-639 için Python/JS/Java/C# framework bazlı sahiplik kontrolü testleri ekleyin. Bulgu kalitesi kadar güvenli karşı örneklerdeki FP'leri de izleyin.
3. Context bütçesini ve retrieval ağırlıklarını yalnız dev'de tekrar seçin; tek denemeyle varsayılan değiştirmeyin.
4. Bu holdout daha önce incelendiği için yeni, daha büyük ve dokunulmamış test reposu ayırın; orada en az 5 eşleşmiş GPU tekrarı ve per-CWE metrikleri raporlayın.
5. Bu haliyle proje ölçüm/öğrenme prototipidir; gerçek CI'da tek başına güvenlik kapısı olarak kullanılmamalıdır.

## 9. Yeni holdout v2, C# IDOR ve demo doğrulaması

### Güncel test ayrımı ve etiket kapsamı

`benchmark/splits.json` artık 30 dev dosyası (55 açık etiketi, 15 güvenli dosya) ile 50 yeni holdout dosyasını (25 açık ve 25 güvenli) ayırıyor; toplam 80 dosya / 80 açık etiketi / 7 dil var. Eski holdout v1 örnekleri artık dev'de. Holdout v2'de CWE-22, CWE-78, CWE-79, CWE-89 ve CWE-639'un her birinden farklı dillerde beşer zafiyetli dosya ve beşer güvenli karşı örnek bulunuyor. Dosyalar birbirinden ayrı; `tests/test_rag_improvements.py` split'lerin kesişmediğini, holdout dosya/etiket sayılarını ve CWE başına beş etiket bulunduğunu doğruluyor.

Holdout v2 kodları proje içinde kontrollü hazırlanmış, yeni fixture'lardır; farklı gerçek GitHub depolarından çekilmiş örnekler değildir. Böylece dosya bazlı bağımsız bir ayrım elde edildi, fakat framework ve depo genellemesi hâlâ test edilmedi. Sonraki güçlü ölçüm bu setten ayrı, farklı gerçek depolardan etiketlenmiş yeni bir holdout gerektirir.

### C# IDOR geliştirmesi (yalnız dev'de)

C# `FindAsync(id)` / `FindById(id)` türü nesne lookup'larına, sahiplik/tenant kontrolünün çevre kodda incelenmesini isteyen CWE-639 ipucu eklendi. Lambda içinde `Id == id && OwnerId == userId` kontrolü yapan sorgu bu ipucunu almıyor. `python -m vulnscan bench --split dev --only csharp/idor_` iki dev dosyasında bir açık etiketi ölçtü: TP/FP/FN 1/0/0, recall 1,00, süre 16,4 sn. Bu küçük dev örneği kuralın hedef satırdaki faydasını doğruluyor; tek başına C# genel başarısını kanıtlamıyor.

### Retrieval ölçümü: 55 dev ve 25 yeni holdout sorgusu

BM25 4x ağırlığı dev'de en iyi hibrit MRR'yi vermeye devam etti. Yeni holdout'ta saf BM25, RRF'den daha iyi sıraladı. Ağırlık holdout'a bakarak değiştirilmedi.

| Split / arama | Sorgu | Recall@1 | Recall@3 | Recall@5 | MRR |
|---|---:|---:|---:|---:|---:|
| Dev — BM25 | 55 | 0,709 | 0,836 | 0,836 | 0,772 |
| Dev — RRF, BM25 4x | 55 | 0,691 | 0,800 | 0,836 | 0,761 |
| Holdout v2 — BM25 | 25 | 0,840 | 0,880 | 0,880 | 0,864 |
| Holdout v2 — RRF, BM25 4x | 25 | 0,760 | 0,800 | 0,800 | 0,799 |

Bu fark önemli: dev'de seçilen hibrit yöntem, taze holdout'ta en iyi retrieval yöntemi olmadı. Ancak sonuçtan sonra holdout'a göre ayar seçmedik. Tekrarlanabilir retrieval raporları yerel `reports/retrieval_dev_v2.json` ve `reports/retrieval_holdout_v2.json` dosyalarındadır.

### Eşleşmiş tam tarama: üç GPU tekrarı

Aynı 50 holdout v2 dosyası, final config (`qwen2.5-coder:7b`, `bge-m3:latest`, 2 örnek/2 bilgi/9.000 karakter, sıcaklık 0, `think=false`) ve hints açıkken üç seed (42/43/44) ile RAG/no-RAG tarandı. Qwen ve BGE benchmark sırasında Ollama'da `100% GPU` kullandı; VRAM yaklaşık 6 GB / 8 GB idi. Her çalışmada hata/truncation yoktu.

| Koşul | Precision ort. ± std | Recall ort. ± std | F1 ort. ± std | TP / FP / FN (ort.) | Güvenli dosya FP | Süre ort. ± std | Süre varyansı |
|---|---:|---:|---:|---:|---:|---:|---:|
| Hints, RAG yok | 0,800 ± 0,000 | 0,960 ± 0,000 | 0,873 ± 0,000 | 24 / 6 / 1 | 5 | 168,2 ± 3,2 sn | 10,50 sn² |
| Hints + RAG | 0,742 ± 0,000 | 0,920 ± 0,000 | 0,821 ± 0,000 | 23 / 8 / 2 | 7 | 208,2 ± 10,2 sn | 104,20 sn² |

Bu holdout'ta RAG'siz tarama RAG'a göre 1 fazla açık buldu, 2 daha az yanlış alarm üretti ve F1'i 0,052 daha yüksek oldu. RAG ortalama süreyi yaklaşık 40 saniye artırdı. RAG bağlamı promptu ortalama 64.585 token / 134.818 karaktere çıkardı; no-RAG 34.711 prompt tokenı kullandı. Bu veri üzerinde RAG uçtan uca taramayı iyileştirmedi.

| CWE | RAG TP / FP / FN | RAG'siz TP / FP / FN |
|---|---:|---:|
| CWE-22 path traversal | 5 / 0 / 0 | 5 / 2 / 0 |
| CWE-78 command injection | 5 / 4 / 0 | 5 / 3 / 0 |
| CWE-79 XSS | 5 / 0 / 0 | 5 / 0 / 0 |
| CWE-89 SQL injection | 5 / 2 / 0 | 5 / 1 / 0 |
| CWE-639 IDOR | 3 / 1 / 2 | 4 / 0 / 1 |
| Diğer | 0 / 1 / 0 (CWE-601) | 0 / 0 / 0 |

RAG'ın doğruluk sorunu en belirgin şekilde IDOR'da kaldı: 5 örneğin 3'ünü buldu; RAG'siz koşul 4'ünü buldu. Her iki koşul da Go IDOR'u kaçırdı; RAG ayrıca PHP IDOR'u kaçırdı. C# IDOR dev örneğindeki ipucunun tutması, farklı dillerdeki IDOR muhakemesinin çözüldüğü anlamına gelmiyor. Bu CWE için daha fazla framework/dev örneği ve sahiplik kontrolü yakın-miss testleri gerekiyor. Bu holdout sonuçlarını gördükten sonra Go/PHP kurallarını bu sete göre değiştirmedik; bunları iyileştirmek için yeni dev örnekleri eklenmeli.

n=3 için standart sapmalar ve süre varyansları popülasyon hesabıdır; güven aralığı veya anlamlılık testi değildir. Sıcaklık 0 ve seed değişse de aynı kalite çıktıları elde edildi; sıfır metrik sapması bu sabit decoding koşulunun tekrarlanabilirliğini gösteriyor, veri çeşitliliğini değil. Holdout v2 sentetik fixture'lardan oluştuğundan sonuçlar gerçek depo taramalarına genellenemez. Ham raporlar `reports/bench_qwen2.5-coder-7b_{rag-hints,hints}_20261208-21*.json` adıyla yerel `reports/` altındadır ve teslim arşivine konmaz.

### Demo akışı doğrulandı

Bu güvenli gösterim akışı gerçek CLI ile çalıştırıldı; kaynak örnekler yürütülmez, tarayıcı yalnızca metin dosyasını okur:

```bash
python -m vulnscan context benchmark/src/python/shop_api.py --lang tr
python -m vulnscan scan benchmark/src/python/shop_api.py --lang tr
```

`context` çıktısı riskli satır ipuçlarını, CWE-89 için güvenli/açıklı karşı örnekleri ve CWE bilgilerini gösterdi. `scan` çıktısı 5 bulgu ve Markdown/JSON/SARIF raporları üretti. Bu bir demo örneğidir; 5 bulgu, dosyadaki tüm benchmark etiketlerinin bulunduğu anlamına gelmez.

## 10. Hata analizi, dev prompt iyileştirmesi ve tekrar ölçümü

### Önceki holdout hatalarının sınıflandırılması

Önceki, prompt değişikliğinden önceki holdout v2 raporları dosya bazında incelendi. Bu holdout'tan kural türetip geliştirme yapılmadı; sınıflandırma yalnızca önceki ölçümün nedenlerini açıklamak içindir.

| Hata örüntüsü | Gözlenen durum | Muhtemel hata türü |
|---|---|---|
| Güvenli sink'in riskli sanılması | Güvenli örneklerde allow-list ile sınırlandırılmış shell komutu, parametrik SQL, framework ile güvenli dosya sunumu gibi vakalarda CWE-78/89/22 uyarıları | Sink/API adına aşırı ağırlık verme; kaynak-sink akışındaki korumayı atlama |
| Güvenli karşı örneğin yine alarm üretmesi | RAG bağlamında güvenli örnekler bulunmasına rağmen bazı güvenli dosyalarda yanlış alarm sürmesi | Örnekleri bağlam olarak görüp mevcut koddaki kontrolü doğrulamama; benzer CWE bilgisinin ankraj etkisi |
| IDOR açıklamasının yanlış CWE'ye kayması | PHP IDOR örneğinde CWE-639 yerine CWE-601 alarmı ve aynı açık için FN | Zayıf CWE ayrımı ve eksik nesne sahipliği/tenant kontrolü muhakemesi |
| IDOR'un tamamen kaçması | Go örneği iki koşulda; PHP örneği RAG koşulunda kaçtı | Çıktı satırını ve bulgu CWE'sini nesne bazlı yetkilendirme kusuruna bağlayamama |
| Güvenli CWE-78 örneklerinde alarm | Birden fazla dilde doğrulanmış/sabit argümanlı komut çağrıları riskli sınıfa atandı | Güvensiz API ile gerçek saldırgan kontrollü argüman akışını ayırt edememe |

Bu bulgular kontrol akışını ve exploit edilebilirliği açıkça doğrulayan daha kuvvetli bir analiz talimatını gerekçelendirdi. Geliştirme kuralı holdout çıktısından değil, aşağıdaki dev alt kümesindeki doğrudan kod incelemesinden çıkarıldı.

### Prompt değişikliği ve geliştirme seti sonucu

Dev'deki güvenli `notes_api_safe.py` örneğinde dinamik SQL identifier'ı kapalı `SORT_COLUMNS` allow-list'inden geliyor; dosya indirme `send_from_directory` kullanıyor; webhook hedefi izinli host'larla kısıtlı. Model bu kontrolleri gözden kaçırdığı için prompt'a, bulgudan önce aynı route içindeki kaynak-sink akışını ve kontrolü doğrulama; riskli API tek başına kanıt saymama; hangi kontrolün eksik/bypass edilebilir olduğunu belirtme talimatı eklendi.

İlk, dar dev karşılaştırması aynı 6 Python dosyasını ve 8 etiketi kullandı:

| Prompt profili / koşul | TP / FP / FN | F1 | Süre | Güvenli dosyadaki FP |
|---|---:|---:|---:|---:|
| Önceki prompt, no-RAG | 6 / 3 / 2 | 0,71 | 42,9 sn | 1 |
| Önceki prompt, RAG+hints | 6 / 4 / 2 | 0,67 | 57,9 sn | 3 |
| Yeni prompt, no-RAG | 5 / 1 / 3 | 0,71 | 31,3 sn | 0 |
| Yeni prompt, RAG+hints | 6 / 1 / 2 | 0,80 | 41,7 sn | 1 |

Yeni prompt ile bu alt kümede RAG koşulunun FP sayısı 4'ten 1'e indi ve F1 0,67'den 0,80'e çıktı; no-RAG F1'i 0,71 kaldı. Ancak recall 0,75 seviyesinde kaldı, no-RAG recall'ı 0,62'ye düştü. Yalnızca 6 Python dosyası olduğu, birkaç vaka sonucu kolayca değiştirebildiği için bu sonuç RAG'in genel olarak üstün olduğunu kanıtlamaz. Prompt holdout taramasından önce sabitlendi; holdout'a bakarak ek değişiklik yapılmayacak.

### Yeni prompt ile eşleşmiş holdout GPU tekrarları

Prompt adayı sabitlendikten sonra aynı 50 holdout dosyası, model (`qwen2.5-coder:7b`), RAG indeksi (`bge-m3:latest`), hints ayarı ve GPU profiliyle seed 42/43/44 üç eşleşmiş no-RAG/RAG koşusunda çalıştırıldı. Ollama süreç kontrolünde iki model de `100% GPU` olarak raporlandı; VRAM yaklaşık 6/8 GB idi. Altı çalışmada hata ve truncation yoktu.

| Koşul | Precision | Recall | F1 | TP / FP / FN | Güvenli dosya FP | Ortalama süre ± pop. std | Prompt token ort. | Bağlam karakter ort. |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Yeni prompt, hints, no-RAG | 0,840 | 0,840 | 0,840 | 21 / 4 / 4 | 2 | 136,5 ± 3,0 sn | 41.211 | 0 |
| Yeni prompt, hints + RAG | 0,719 | 0,920 | 0,807 | 23 / 9 / 2 | 7 | 203,4 ± 6,2 sn | 71.085 | 134.818 |

Her seed'de sayımlar aynıydı. Yeni prompt + RAG, no-RAG'e göre iki fazla açığı yakalayıp kaçırılan açık sayısını ikiden dörde düşürdü; buna karşılık beş fazla yanlış alarm üretti ve F1'i 0,033 düşürdü. RAG koşulu ortalama yaklaşık 67 saniye daha uzun sürdü ve prompt token sayısını yaklaşık %72 artırdı. En belirgin hata CWE-639'da: RAG dört açık etiketini buldu, iki yanlış alarm verdi, iki IDOR'u kaçırdı. Güvenli IDOR örneklerinde de iki fazla yetkilendirme alarmı üretildi. RAG ayrıca yanlış CWE sınıflandırması ve güvenli command/SQL örneklerinde uyarılar üretti.

Bu yeni prompt dev alt kümesinde iyi görünmesine rağmen holdout'ta genel kazanım sağlamadı. Önceki §9'daki eski prompt sonuçlarıyla karşılaştırıldığında da yeni prompt altında no-RAG F1 0,873'ten 0,840'a, RAG F1 0,821'den 0,807'ye indi. Bu nedenle prompt adayı **kabul edilmedi ve `vulnscan/prompts.py` içinden geri alındı**; teslim edilen uygulama önceki prompt'u kullanır. §9 ve bu bölüm ayrı profilleri raporlar.

Metodolojik sınır: holdout v2 daha önce §9'da eski prompt'la değerlendirilmişti; aynı holdout üzerinde aday prompt'un ölçümü yeni ve kör bir final test değildir. Bu karşılaştırma yalnızca adayın daha önceki çıktıya göre regresyonunu teşhis eder. Gelecekte prompt seçimi dev'de yapılmalı ve sonucu yeni, bağımsız depo/proje kaynaklı holdout'ta bir kez doğrulanmalıdır. Tekrarlardaki aynı sayımlar sıcaklık 0 koşulunun deterministikliğini gösterir; farklı veri kümelerindeki genellemeyi göstermez. Ham raporlar `reports/bench_qwen2.5-coder-7b_{rag-hints,hints}_20261208-22*.json` altındadır ve arşive alınmaz.

## 11. OWASP BenchmarkJava dosya-seviyesi geliştirme pilotu

Harici OWASP BenchmarkJava 1.2 deposundan dört CWE (22, 78, 79, 89) için her CWE/etiket hücresinden beş örnek seçildi: toplam 20 vulnerable + 20 safe dosya. Aynı 40 dosya `qwen2.5-coder:7b`, hints açık ve aynı yerel config ile no-RAG ve RAG koşullarında tarandı. Dataset GPL-2.0 olduğundan kaynak kodu bu repoya veya `rag.zip`'e kopyalanmadı. Bu, tek upstream Java test paketi üzerindeki geliştirme pilotudur; bağımsız holdout değildir ve dosya seviyesinde skorlanmıştır.

| Koşul | TP / FP / FN | Precision | Recall | F1 | Safe-file FP | Prompt tokenı | Context | Süre* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Qwen 7B + hints, no-RAG | 16 / 18 / 4 | 0,471 | 0,800 | 0,593 | 17 | 62.484 | 0 | 291,5 sn |
| Qwen 7B + RAG + hints | 14 / 16 / 6 | 0,467 | 0,700 | 0,560 | 15 | 81.562 | 81.447 karakter | 225,9 sn |

Eşleşmiş farkta RAG **2 daha az FP** üretti, ancak **2 TP kaybetti** ve FN sayısını 4'ten 6'ya çıkardı; F1 0,033 düştü. Prompt tokenı yaklaşık %31 yükseldi. Tek koşu süreleri arasında RAG 65,6 sn daha kısa görünse de bu tek örnekli zamanlama farkı hız iddiası için yeterli değildir; GPU yükü ve model yanıt uzunluğu kontrol edilerek tekrarlanmalıdır.

| CWE | No-RAG TP / FP / FN | RAG TP / FP / FN | Gözlem |
|---|---:|---:|---|
| CWE-22 | 3 / 3 / 2 | 1 / 2 / 4 | RAG'de iki TP kaybı; öncelikli hata incelemesi |
| CWE-78 | 5 / 5 / 0 | 5 / 5 / 0 | Değişmedi |
| CWE-79 | 3 / 5 / 2 | 3 / 4 / 2 | Bir FP azaldı |
| CWE-89 | 5 / 5 / 0 | 5 / 5 / 0 | Değişmedi |

Bu pilotta toplam yanlış alarm çok yüksek kaldı ve RAG genel skoru yükseltmedi. Bu sonuç RAG'in tüm diller/CWE'lerde başarısız olduğunu göstermez; ancak “daha çok retrieved context daha iyi” varsayımını desteklemez. Sonraki iş, CWE-22'de kaybolan iki bulgunun retrieval trace ve gerçek prompt içeriğini incelemek, safe/vulnerable örneklerin ilgili satıra uygunluğunu işaretlemek ve yalnız dev verisinde tek değişkenli ablation yapmaktır. Bu harici set tuning hedefi olarak kullanılacaksa örnek seçimi/tekrarları değiştirilmelidir; holdout gibi sunulmamalıdır.

Raporların yeniden üretimi:

```bash
python scripts/benchmark_owasp_java.py --per-class 5 --condition both
```

JSON ham çıktıları gitignore altındaki yerel `reports/owasp_java_5perclass_20261208-230755_{no-rag,rag}.json` dosyalarındadır; arşive girmez.

### Retrieval trace tanısı ve no-hint knowledge ablation'ı

RAG'li CWE-22 alt kümesinde 10 dosyanın hiçbirinde mevcut statik hint kuralı eşleşmedi. Bu nedenle code-example retrieval sorgusu ve örnek seçimi boş kaldı. Buna rağmen mevcut ayarda generic knowledge semantic fallback'i çalıştı. Örneğin `BenchmarkTest00001.java` için en üst bilgi belgesi CWE-79 XSS referansıydı (dense similarity 0,655); benzer Java code-example sorgusunun üst sıraları CWE-565 ve CWE-642 idi. Bunlar path traversal için doğrudan kanıt değildi. Bu, `hints yokken` mevcut retrieval'ın güvenlik sınıfını temellendirmeden genel benzerliği CWE bağlamı gibi sunduğunu gösteriyor.

Aynı 10 CWE-22 dosyasında `top_k_knowledge=0` ile tek değişkenli RAG deneyi yapıldı: TP/FP/FN=3/3/2, F1=0,545, context karakteri=0. 40 dosyalık pilotun no-RAG CWE-22 hücresi de 3/3/2 idi. Varsayılan RAG'nin 10'luk tekrarında sonuç 2/2/3 (F1=0,444) oldu; önceki 40'lık tam koşudaki CWE-22 RAG hücresi 1/2/4'tü. Temp=0 olmasına karşın bu yeni örnekte tekrarlı RAG sayımları değişti; model/çalıştırma deterministikliği varsayılmamalı, kritik adaylar en az birkaç eşleşmiş tekrar ile ölçülmeli.

Bu bulguya göre `knowledge_without_hints=false` varsayılanı eklendi: CWE ipucuyla temellenmeyen genel OWASP/knowledge belgeleri parça prompt'una eklenmiyor. İpuçusuz parçada kod örneği retrieval'ı da kapalı; trace bu kararı `suppressed_no_cwe_hint` olarak kaydediyor.

Politika değişikliğinin ardından aynı 40 dosyada tam RAG koşusu yeniden yapıldı. Trace'te 30 chunk ipuçusuzdu ve sıfır knowledge/örnek aldı; 10 chunk ipucu ile retrieval yaptı. Yeni RAG koşusu no-RAG başlangıç koşusuyla tamamen aynı sayımları verdi: TP/FP/FN=16/18/4, F1=0,593, safe-file FP=17; tüm dört CWE'nin kırılımı da aynıydı. RAG prompt'u 70.568 tokena çıktı (no-RAG 62.484); getirilen bağlam 36.741 karakterdi. Süre 267,9 sn ve no-RAG 291,5 sn olarak ölçüldü, ancak tek koşu sürelerinden hız sonucu çıkarılmamalı. Yani bu politika önceki RAG regresyonunu giderdi ve sonucu no-RAG düzeyine getirdi; bu pilotta ilave RAG kazancı göstermedi.

Ek teşhis olarak Java path-traversal sink kuralı, OWASP Benchmark'ın fully-qualified `new java.io.FileInputStream(...)` kullanımını kaçırıyordu. Java path hint'ine qualified package öneki eklendi ve bu kalıp için test yazıldı; gerçek OWASP örneğinde `BenchmarkTest00001.java` artık CWE-22 ipucu üretiyor. Bu hint değişikliği, yukarıdaki 40 dosyalık ölçüm başladıktan sonra yapıldığı için o ölçümde etkin değildi. CWE-22 üzerinde güncel hint ile no-RAG/RAG eşleşmiş teşhis koşusu sonraki adım.

### CWE-22 için güncel hint ve pair fallback karşılaştırması

Güncel Java hint'iyle aynı 10 CWE-22 dosyasında eşleşmiş no-RAG/RAG çalıştırıldı. No-RAG TP/FP/FN=5/4/0, precision=0,556, recall=1,0, F1=0,714 verdi. İlk koşudaki RAG de aynı sayımı verdi; güvenli dosya FP'si 4 kaldı. RAG prompt'u 23.616 token / 31.571 context karakteri kullandı; no-RAG 17.350 token kullandı.

Trace, bir hint'li dosyada Java path traversal için güvenli eşe ulaşırken diğer altı hint'li dosyada yalnız vulnerable örnek seçildiğini gösterdi. `paired` stratejisi için, fusion sadece bir tarafı bulduğunda indeks içinden aynı dil ve CWE family'ye ait counterpart getiren fallback eklendi. Ayrıca vulnerable kayıtların saklanan JSON'unda `example_kind` bulunmaması düzeltilerek trace/selection tür bilgisi metadata'dan tamamlandı. Yeni pair fallback'li ve generic knowledge semantic fallback kapalı eşleşmiş koşu yine TP/FP/FN=5/4/0, F1=0,714 verdi; RAG 23.468 token / 31.701 karakter kullandı. Trace artık yedi hint'li chunk'ın yedisinde Java vulnerable örneğine `java-file-traversal:safe` eşini ekliyor; üç hint'siz chunk'ta context yok. Pair kapsamı düzeldi ama bu 10 dosyada modelin dört safe FP kararını değiştirmedi.

Bu deneme şunu ayırıyor: retrieval artık eşleşmiş ve CWE bağlamı tutarlı materyal sağlayabiliyor; ancak 7B model bu materyali güvenli data-flow sonucuna çevirmedi. F1 kazanımı için prompt'u aynı küçük holdout'a göre ayarlamak yerine daha çeşitli dev örneklerinde ablation ve hata incelemesi yapılmalı. Ek bağlamın token maliyeti ölçülmeli.

### Güncel hint ve pair fallback ile tam 40 dosya tekrarı

Java fully-qualified path hint'i, CWE-mismatched generic knowledge fallback'inin kapatılması ve safe/vulnerable pair fallback birlikte etkin durumdayken aynı 40 OWASP BenchmarkJava dosyası yeniden tarandı. `20261208-234431` koşusunun no-RAG ve RAG raporlarında hata veya truncation yoktur; iki koşu da aynı model ve aynı sabit 40 dosyalık manifesti kullanır.

| Koşul | TP / FP / FN | Precision | Recall | F1 | Safe-file FP | Prompt tokenı | Context | Süre* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Güncel hints, no-RAG | 18 / 19 / 2 | 0,487 | 0,900 | 0,632 | 18 | 62.852 | 0 | 234,5 sn |
| Güncel hints + pair RAG | 18 / 19 / 2 | 0,487 | 0,900 | 0,632 | 18 | 76.539 | 66.506 karakter | 312,0 sn |

TP/FP/FN ve F1 farkı sıfırdır. RAG 13.687 ek prompt tokenı (no-RAG'e göre yaklaşık %21,8) ve 77,5 sn daha uzun tek koşu süresi kullandı. Süreler tek çalıştırmadır; hız iddiası olarak yorumlanmamalıdır. Trace'te 40 chunk'ın 17'sinde CWE hint'i, 17'sinde kod örneği çifti ve 17'sinde knowledge bağlamı vardır; kalan 23 hint'siz chunk bağlam almamıştır. Dolayısıyla pair fallback kapsamı gerçekten genişletmiştir, fakat bu eşleşmiş geliştirme pilotunda LLM kararlarını ve uçtan uca metrikleri değiştirmemiştir.

Bu yeni koşunun CWE hücreleri no-RAG ve RAG için de aynıdır: CWE-22 5/4/0, CWE-78 5/5/0, CWE-79 3/5/2, CWE-89 5/5/0 (TP/FP/FN). Dosya bazlı tek upstream geliştirme seti olduğundan sonuçlar başka diller, CWE'ler veya depolar için genellenemez. RAG'in burada gösterdiği şey skor artışı değil, ipucu bulunan parçalara eşlenmiş örnek ve ilgili bilgi getirme davranışıdır; bunun ek token/süre maliyeti var.

Yeniden üretim için harici GPL dataset'i yerelde bulundurun ve aynı sample manifestini kullanın:

```bash
python scripts/benchmark_owasp_java.py --per-class 5 --condition both
```

Ham rapor ve retrieval trace `reports/` altındadır; GPL kaynak kodu gibi bunlar da yeniden dağıtım ZIP'ine dahil edilmez.

## 12. Güvenli/açıklı retrieval örnek türü pilotu

Retrieval benchmark aracına `--include-safe-pairs` eklendi. Böylece aynı split'ten 25 vulnerable sorguya ek olarak 25 reviewed safe holdout fixture'ı da query olarak kullanılabiliyor. Raporlama artık üç şeyi ayırıyor: aynı CWE ailesi, tam CWE eşleşmesi ve aynı CWE ailesinde istenen `example_kind` (safe sorguya safe, vulnerable sorguya vulnerable kayıt). Hibrit 4x-BM25 sonucu dil ve CWE'ye göre de ayrıştırılıyor. Yeni ölçüm komutu:

```bash
python scripts/benchmark_retrieval.py --split holdout --include-safe-pairs \
  --output reports/retrieval_holdout_safe_pairs_v1.json
```

Mevcut `qwen2.5-coder:7b` tarama modeli ve `bge-m3:latest` embedding indeksi gerektirmeyen retrieval-only pilot 50 sorgu üzerinde tamamlandı. Aşağıdaki değerler aynı CWE ailesi için Recall@1, istenen safe/vulnerable türü için Recall@1 ve tür eşleşmesi için Recall@3'tür:

| Arama | CWE ailesi R@1 | Hedef örnek türü R@1 | Hedef örnek türü R@3 |
|---|---:|---:|---:|
| Dense | 0,70 | 0,46 | 0,80 |
| BM25 | 0,82 | 0,68 | 0,84 |
| RRF | 0,74 | 0,52 | 0,78 |
| BM25 ağırlığı 2x | 0,76 | 0,62 | 0,78 |
| BM25 ağırlığı 4x | 0,76 | 0,62 | 0,78 |

En iyi top-1 CWE-family sonucu ile doğru safe/vulnerable türü başarısı aynı değildir: mevcut 4x RRF, CWE ailesini ilk sırada %76 bulurken doğru örnek türünü %62 buldu. BM25 iki ölçütte daha yüksek çıktı. Ancak bu retrieval seti aynı holdout üzerinde daha önceki incelemelerden sonra hazırlanmıştır; **holdout'tan konfigürasyon seçilmedi ve bu sonuçları bağımsız final doğrulaması olarak kullanmayın**. 50 sorgu da manuel relevance judgement değildir: geçici relevance etiketi, manifestte gözden geçirilmiş CWE ve örnek türü metadata'sından türetilmiştir. Kod örneğinin gerçekten aynı source/sink ve mitigation mekanizmasına uygun olup olmadığı elle derecelenmedi. Bu pilot, retrieval ölçümünde güvenli ve açık örnek türünü ayırmanın gerekli olduğunu gösteren bir teşhistir; gerçek relevance veya uçtan uca tarama başarısı iddiası değildir.

4x RRF alt kırılımlarında query sayısı dil başına 2–10, CWE başına 10'dur; küçük hücreler kararlı dil/CWE sıralaması çıkarmaya yetmez. Sonraki tuning yalnız dev verisinde, en az 50 örneklik insan tarafından relevance-etiketlenmiş ve self/pair/source-group kayıtları dışlanmış ayrı bir set oluşturulduktan sonra yapılmalıdır. Holdout'a bu turda başka tuning yapılmayacaktır.

### Dev'de güvenli/açıklı retrieval karşılaştırması

Aynı yeni metriklerle `--split dev --include-safe-pairs` çalıştırması 63 sorgu üretti (55 vulnerable etiketli pencere ve hedef CWE'si tekil biçimde çıkarılabilen 8 paired-safe dosya). Bu dev ölçümünde hedef örnek türü Recall@1 BM25 için 0,667 (42/63), mevcut 4x-BM25 RRF için 0,635 (40/63); Recall@3 BM25 0,810, 4x RRF 0,778 oldu. CWE-family MRR ise BM25 0,801, 4x RRF 0,784'tür. Bu ölçüm, eski fusion tercihini dev'de yeniden incelemeye değer kılıyor; henüz üretim RAG ayarı değiştirilmedi. Bir sonraki karar, ranker farkını aynı dev örneklerinde tam taramaya taşıyıp TP/FP/FN, safe-file FP ve prompt maliyetini ölçtükten sonra verilecek.

Dev sorgularında da relevance etiketi kod akışının elle derecelenmesine değil manifest CWE ve `example_kind` metadata'sına dayalıdır. Ayrıca initial-commit'ten gelen 14 legacy dev fixture için source group doğrulanamamıştır; bu nedenle bu değerler kesin genelleme ölçüsü değildir. Human relevance judgement ve bilinen source-group kayıtlarını dışlayan ikinci ölçüm açık kalır.

### Çoklu CWE safe counterexample'larıyla genişletilmiş dev retrieval ölçümü

Manifest incelemesinden sonra safe dosyalar birden fazla güvenli CWE kontrolünü taşıyabiliyor; retrieval query üretimi `safe_counterexamples[]` içindeki her CWE için ayrı sorgu çıkaracak şekilde genişletildi. Tam dev çalıştırması 55 vulnerable penceresi ve 54 safe/CWE sorgusu olmak üzere 109 sorgu üretti. Metadata-proxy hedef örnek-türü sonuçları:

| Arama | Target-kind Recall@1 | Target-kind Recall@3 | MRR (CWE family) |
|---|---:|---:|---:|
| BM25 | 0,450 | 0,624 | 0,590 |
| BM25 ağırlığı 4x RRF | 0,422 | 0,587 | 0,577 |

Bu daha geniş set, önceki 63 sorguluk provisional ölçümde görülen farkı aynı yönde gösteriyor: BM25-only arama beklenen safe/vulnerable örnek türünü daha sık üst sıralara koydu. Top-1 farkı 3 sorgudur; bunun retrieval-only proxy'si ve tek dev kümesi olduğu göz önünde bulundurulmalı. Full dev taramasında iki ağırlık profili aynı TP/FP/FN/F1 verdiği için hiçbir ranking varsayılanı değiştirilmedi. 109 sorgu da manuel relevance judgement değildir; safe/vulnerable ve CWE metadata'sı üzerinden oluşturulmuştur. İlk-commit'ten gelen 14 fixture source group'u hâlâ unknown olduğundan, bu çalışma source-group-bağımsızlığı iddiası taşımaz.

### Retrieval ağırlığı için eşleşmiş tam dev taraması

Dev retrieval pilotunda BM25'in metadata-proxy örnek-türü Recall@1'i mevcut 4x fusion'dan biraz yüksekti. Bunun gerçek taramaya etkisini ölçmek için aynı 30 dev dosyası, Qwen2.5-Coder 7B, hints, prompt, indeks ve paired selection ile üç kez tarandı: no-RAG; mevcut `0.5 / 0.5 / 4.0` (language dense / global dense / BM25) ağırlıklı RRF; ve yalnızca ana fusion ağırlıkları `0 / 0 / 1` olan BM25-only aday. Pair fallback davranışı aynıdır; fallback karşı örneği gerektiğinde dense arama çağrısı yapabilir, dolayısıyla aday “dense altyapısının hiç çalışmadığı” anlamına gelmez.

| Koşul | TP / FP / FN | Precision | Recall | F1 | Safe-file FP | Prompt tokenı | Context | Süre* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Hints, no-RAG | 42 / 15 / 13 | 0,737 | 0,764 | 0,750 | 12 | 35.186 | 0 | 356,5 sn |
| Hints + varsayılan RRF | 46 / 12 / 9 | 0,793 | 0,836 | 0,814 | 9 | 49.856 | 66.559 karakter | 398,1 sn |
| Hints + BM25-only ana ranking | 46 / 12 / 9 | 0,793 | 0,836 | 0,814 | 9 | 49.849 | 66.580 karakter | 363,0 sn |

Bu tek eşleşmiş dev çalıştırmasında iki RAG ranking profili aynı tarama sayımlarını verdi; BM25-only ana ranking RAG/no-RAG farkını değiştirmedi. Her iki RAG koşulu no-RAG'e göre +4 TP, -3 FP, -4 FN ve +0,064 F1 gösterdi; safe-file FP 12'den 9'a indi. RAG yaklaşık 14,7K daha fazla prompt tokenı ve 66,6K context karakteri ekledi. Tek zamanlama tekrarından BM25-only'nin daha hızlı olduğu sonucu çıkarılmamalıdır.

Sonuç: BM25-only değişikliği retrieval-only proxy'sinde daha iyi görünse de tam tarama kazanımı getirmedi; bu nedenle varsayılan RRF ağırlıkları **değiştirilmedi**. Bu iç dev sonucu tuning kanıtıdır, final/bağımsız sonuç değildir. Daha güçlü safe/vulnerable human relevance judgement'ı, initial-commit 14 dosyasında source group'u belirsizliği, birden çok tekrar ve yeni bağımsız kaynak holdout'u bekliyor. Git kökeni taramasındaki diğer 16 dev fixture'ın 8 pair'i source/sink/mitigation açısından da elle incelendi; tüm 80 fixture için code-flow metadata review tamamlandı. Ham raporlar yerel `reports/bench_qwen2.5-coder-7b_{hints,rag-hints}_20261209-000614.json`, `...001259.json`, `...001911.json` adlarıyla bulunur; arşivlenmez.

## 13. OWASP BenchmarkJava 200 dosyalık eşleşmiş RAG ve SQLi ablation'ları

Küçük 40 dosyalık ilk pilotun ardından aynı OWASP BenchmarkJava v1.2 kaynağından dört CWE için 25 vulnerable + 25 safe dosya seçildi (200 dosya toplam). No-RAG ve varsayılan paired-RAG koşuları aynı deterministik vaka manifestini, model (`qwen2.5-coder:7b`), prompt, hint kuralları ve GPU kullanımıyla çalıştırdı. Upstream revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`; değerlendirme birimi dosya düzeyindeki `expectedresults-1.2.csv` etiketidir. Bu tek Java kaynağı geliştirme ölçümüdür; satır-localization veya bağımsız holdout sonucu değildir. GPL-2.0 kaynak kodu yalnız yerel `data/external/` dizininde tutuldu.

Bu koşular proje commit'i `6563c730282acab7cd34155a2654708b8bc5c48d` ve varsayılan `config.toml` SHA-256 `e965cedf709a788ff2f4e64de1c1aec358cd443b44c13f8ccdebb5fc681be5dd` üzerindedir. Sabit seçilmiş vaka manifesti SHA-256 `c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691`. OWASP adapter'i bundan sonra config, project revision/dirty durumu ve sample manifest hash'ini raporlara otomatik ekleyecek.

| Koşul | TP / FP / FN | Precision | Recall | F1 | Safe-file FP / 100 | Prompt tokenı | Context karakteri | Süre |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Hints, no-RAG | 79 / 75 / 21 | 0,5130 | 0,7900 | 0,6220 | 67 | 327.201 | 0 | 1.125,8 sn |
| Hints + paired RAG | 83 / 78 / 17 | 0,5155 | 0,8300 | 0,6360 | 72 | 391.162 | 311.357 | 1.221,9 sn |

Bu ölçümde RAG +4 doğru bulgu, +3 yanlış alarm, -4 kaçırılan bulgu ve +0,0140 F1 verdi. Beş ilave güvenli dosyada en az bir yanlış bulgu oluştu; prompt tokenı 63.961 arttı ve tek koşu süresi 96,1 saniye uzadı. Kazançların tamamı CWE-89 hücresindedir; CWE-22, CWE-78 ve CWE-79 TP/FP/FN hücreleri değişmedi. CWE-89'da no-RAG 21/22/4 (20 safe-file FP), paired RAG 25/25/0 (25 safe-file FP) oldu.

### CWE-89 için 50 aynı dosyada örnek ve knowledge ablation'ı

Her profil aynı 25 vulnerable + 25 safe OWASP SQLi dosyasını kullandı; varsayılan dışındaki ayarlar yalnız tabloda belirtilen tek farkı taşıdı.

| Profil | Değişen ayar | TP / FP / FN | F1 | Safe-file FP / 25 | Prompt tokenı | Context karakteri |
|---|---|---:|---:|---:|---:|---:|
| Paired RAG | Varsayılan: safe + vulnerable örnek, knowledge açık | 25 / 25 / 0 | 0,6667 | 25 | 102.357 | 90.095 |
| Safe-only | Yalnız örnek seçimi `safe_only` | 25 / 25 / 0 | 0,6667 | 25 | 102.357 | 90.095 |
| Örnekler-only | `top_k_knowledge=0` | 25 / 25 / 0 | 0,6667 | 25 | 102.296 | 90.464 |
| Knowledge-only | `top_k_examples=0` | 23 / 23 / 2 | 0,6479 | 23 | 94.745 | 51.052 |
| Grounding yönergesi | Paired RAG'e source-to-sink doğrulama yönergesi eklendi | 25 / 25 / 0 | 0,6667 | 25 | 118.779 | 141.604 |
| Source zorunlu şeması | Paired RAG'de `source` alanı zorunlu ve boş olamaz | 25 / 25 / 0 | 0,6667 | 25 | 112.829 | 141.604 |

Safe-only ve örnekler-only profilinin 25 safe dosyanın tamamındaki yanlış alarmları azaltmaması, retrieved secure counterexample'ların tek başına yeterli olmadığını gösteriyor. Knowledge-only profili iki safe alarmı ve iki doğru TP'yi azalttı; F1 de geriledi. Grounding yönergesi finding sayısını değiştirmedi. `source` alanını şemada zorunlu yapmak 50 finding'in tamamına kaynak metni yazdırdı; fakat 25 safe SQLi yanlış alarmı da kaldı. Bu nedenle boş source alanı ölçümünde kullanılabilir bir post-filter değildir ve source zorunluluğu şu an varsayılan yapılmadı.

Trace'te 200 dosyanın 84'ünde Java CWE hint'i vardı; bu chunk'ların hepsinde code examples ve CWE knowledge seçildi. Özellikle CWE-89'daki beş yeni safe-file false positive, `PreparedStatement`/bound parameter kullanmasına rağmen modelin bir input'un SQL sink'e ulaştığını varsaydığı vakalardı; örnekler ve CWE etiketi source-to-sink kanıtı olarak kullanılamaz. İlgili 50 dosyanın profil raporları, 200-vaka manifesti ve trace `reports/` altındadır ve teslim arşivine eklenmez.

**Karar:** Üretim RRF ağırlıkları ve varsayılan paired seçimi değişmedi. 200 dosyalık sonuç RAG'in recall'ı yükseltebildiğine dair daha büyük bir geliştirme sinyali verdi, fakat safe-file FP ve token maliyeti de arttı. RAG'in genel olarak iyileştiği iddiası çıkarılamaz. Sonraki işler: 50 dev sorgusunun relevance puanlamasını tamamlamak; RAG safe false-positive trace'lerini daha büyük, kaynak-grubu ayrılmış veride incelemek; yeni bir prompt/reranker/context profili önermeden önce aynı paired ölçüm kapılarını uygulamak.

## 14. Java SQLi guard karşı-örneği: korpus deneyi

CWE-89 trace'lerinde Java JDBC için yalnızca tek genel safe/vulnerable çiftin tekrarlandığı görüldü. Bu çeşitlilik boşluğunu hedeflemek üzere `data/curated/java.yaml` dosyasına aynı `Statement`/string birleştirme biçimini kullanan yeni bir eşleşmiş çift eklendi: vulnerable varyantta request parametresi erişilebilir branch üzerinden SQL'e ulaşıyor; safe varyantta sabit koşul request branch'ini erişilemez kılıyor. İndeks 767 code-example kaydı ile yeniden kuruldu ve trace, yeni çiftin ilk iki örnek arasında seçildiğini doğruladı.

Aynı deterministik 25 vulnerable + 25 safe OWASP BenchmarkJava CWE-89 geliştirme örneğindeki paired-RAG tekrarında sonuç **22 TP / 20 FP / 3 FN**, F1 **0,6567**, safe-file FP **20/25** oldu. Önceki paired-RAG koşusu 25/25/0, F1 0,6667 ve 25/25 safe-file FP vermişti; no-RAG koşusu 21/22/4, F1 0,6176 ve 20/25 safe-file FP vermişti. Vaka bazında yeni çift beş önceki safe false positive'i kaldırdı (BenchmarkTest00333, 00592, 01213, 01305, 02637), fakat üç önceki true positive'i kaçırdı (BenchmarkTest00595, 00839, 01718). Böylece paired-RAG'e göre toplam F1 hafif düştü; no-RAG'e göre F1 arttı fakat safe-file FP aynı kaldı.

**İlk karar:** Çift, daha geniş benchmark ve hata analizi için geçici olarak ana korpusa eklendi. İlk 50-vaka sonucu precision lehine / recall aleyhine tradeoff gösterdiğinden varsayılan retrieval ayarları değiştirilmedi; geniş kabul ölçümü beklemeye alındı. Sonraki ölçümler §14.1'dedir. Metrik, vaka listesi ve retrieval trace yerel `reports/` dizinindedir; generated çıktılar teslim ZIP'ine eklenmez.

### Aynı korpus değişikliğinin 200 dosyalık ölçümü

Yeni indeksle aynı OWASP vaka manifesti tekrar çalıştırıldı. Manifest hash'i önceki 200 dosyalık koşuyla aynı: `c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691` (200 satır); upstream dataset revision yine `cf1a3e951c25e07dee587d5d6f5474f22f81928c`. Güncel rapor commit `4153fe35b7a08a35dd852ee36eef2fceeeff7c08`, temiz tracked tree ve config hash `97a0065cf2f215587e1304b6308157dc6032b2abfa4d3c803bd62be8ba88d8ee` ile kaydedildi.

| Profil | TP / FP / FN | F1 | Safe-file FP / 100 | Prompt tokenı | Context karakteri | Süre |
|---|---:|---:|---:|---:|---:|---:|
| Önceki index, no-RAG | 79 / 75 / 21 | 0,6220 | 67 | 327.201 | 0 | 1.125,8 sn |
| Önceki index, paired RAG | 83 / 78 / 17 | 0,6360 | 72 | 391.162 | 311.357 | 1.221,9 sn |
| Guard çifti ekli index, paired RAG | 80 / 73 / 20 | 0,6324 | 67 | 397.058 | 339.009 | 993,9 sn |

Önceki paired-RAG'e kıyasla tüm sekiz değişen dosya CWE-89'dadır: beş güvenli dosyanın alarmı kalktı (FP -5), fakat üç açık dosyanın tespiti de kayboldu (TP -3; FN +3). CWE-22/78/79 ölçümleri değişmedi. Güncel paired-RAG, eski paired-RAG F1'ini 0,0036 geride bıraktı; no-RAG'e kıyasla F1 +0,0104 ve TP +1, FP -2, FN -1 verdi, fakat toplam safe-file FP no-RAG ile aynı 67 kaldı. Prompt tokenı önceki RAG'e göre 5.896 arttı. Bu nedenle yeni çiftin etkisi tutarlı bir precision/recall tradeoff'udur; genel RAG iyileştirmesi veya varsayılanı değiştirme kanıtı değildir. Tek bir sabit sample'da ölçüm yapıldı; sonuçlar geliştirme verisidir.

200 dosyalık güncel JSON, vaka manifesti ve retrieval trace yalnız yerel `reports/` altındadır. Trace'te değişen sekiz vakanın retrieval ve finding gerekçesi incelenecek; ardından yeni bir source-group holdout gerekir. Ölçüm raporunun tam yolu `reports/owasp_java_25perclass_20261209-025300_rag.json` olarak kaydedildi.


### Top-4 retrieval ablation ve adayın reddi

Yeni çift mevcutken yalnızca `top_k_examples` 2'den 4'e çıkarılarak aynı 50 CWE-89 vakasında ek paired-RAG koşusu yapıldı. Sonuç yine 22/20/3, F1 0,6567 ve 20 safe-file FP oldu; top-2 aday koşusuna göre context 169.345'ten 173.851 karaktere (+4.506), prompt tokenı 118.712'den 119.666'ya (+954) çıktı. Kayıp üç vulnerable tespit geri gelmedi. Trace'te ek örnekler seçilse de sonuç değişmedi.

Bu nedenle yeni guard çifti `data/curated/java.yaml` ana korpusundan çıkarıldı. Ölçüm ve örnek açıklaması burada deney kaydı olarak kalır; asıl korpus/index varsayılanı 200-vaka benchmark'ında daha iyi F1 veren eski paired-RAG profiline döndürülüyor. Bu, yeni veri fikrinin tuning/dev setinde reddedildiği anlamına gelir; bağımsız veriyle doğrulama olmadan genel bir retrieval kuralı çıkarılmaz.

### Adayı çıkarma sonrası geri dönüş doğrulaması

Ana korpus 108 curated pair / 765 code-example kaydıyla yeniden kurulduktan sonra aynı 50 CWE-89 vakası tekrar çalıştırıldı. Güncel paired-RAG sonucu **25/25/0**, F1 **0,6667**, safe-file FP **25/25**; önceki paired-RAG ablation'ıyla aynı. Böylece kötü tradeoff yaratan deney çifti ana indeks davranışından çıkarıldı. Bu, safe false-positive sorununu çözmez; yalnızca ölçülmüş recall kaybı olmayan mevcut profile geri dönüldüğünü doğrular.

## 15. OWASP BenchmarkJava 400 dosyalık eşleşmiş ölçüm

200 dosyalık geliştirme kesitinin güvenli örnekleri ve hata sayısı kararlı bir karar için dar kaldığından, aynı benchmark sürümünde her CWE × etiket hücresinden 50 dosya seçildi: CWE-22, CWE-78, CWE-79, CWE-89; toplam 200 vulnerable + 200 safe dosya. `no-rag` ve `rag` aynı sıralı, dengeli 400-vaka manifestini kullandı. Sample manifest SHA-256 `650b1e58cd942d5a0be6e7c41884b598fcfbc7eddf6de3549676ee4e892f0a46`; dataset revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`; proje revision `945f1b79cac1219ba308f2b80701a5418ee8b180`; config hash her iki koşuda da `97a0065cf2f215587e1304b6308157dc6032b2abfa4d3c803bd62be8ba88d8ee`. Proje tracked tree temizdi. Model `qwen2.5-coder:7b`, embedding `bge-m3:latest`, yerel GPU.

| Koşul | TP / FP / FN | Precision | Recall | F1 | Safe-file FP / 200 | Prompt tokenı | Context karakteri | Süre |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Hints, no-RAG | 158 / 165 / 42 | 0,4892 | 0,7900 | 0,6042 | 142 | 657.501 | 0 | 1.930,7 sn |
| Hints + paired RAG | 162 / 159 / 38 | 0,5047 | 0,8100 | 0,6219 | 147 | 793.602 | 660.391 | 2.048,6 sn |

Eşleşmiş fark: RAG **+4 TP, -6 toplam FP, -4 FN ve +0,0177 F1** verdi. Safe-file FP beş arttı; bu artış yalnız CWE-89'da (43→48) oldu. CWE-89 toplam FP 53'ten 48'e inerken bu düşüş vulnerable dosyalardaki yanlış CWE/fazla bulgu sayısının azalmasından geldi; güvenli dosyalara daha fazla SQLi alarmı eklendi. CWE-22'de +1 TP/-1 FP/-1 FN; CWE-78 ve CWE-79 hücrelerinde değişim yok. Prompt tokenı +136.101 (%20,7), süre +117,9 sn (%6,1). Bu kesitte paired RAG F1'i ve vulnerability recall'ı artırdı, fakat güvenli dosyalardaki alarm oranını kötüleştirdi.

Vaka bazında sınıflandırma değişikliği dokuz dosyada oldu: dört vulnerable vaka no-RAG miss'ten RAG hit'e döndü (BenchmarkTest00785, BenchmarkTest00594, BenchmarkTest01002, BenchmarkTest02171); buna karşı beş safe vaka yeni alarm aldı (BenchmarkTest00592, BenchmarkTest01717, BenchmarkTest02172, BenchmarkTest02271, BenchmarkTest02637). RAG trace'i 88 CWE-89 ipuçlu chunk'ın tamamında aynı Java JDBC safe/vulnerable çiftinin seçildiğini gösterdi. Java curated korpusunda CWE-89 için yalnız JDBC ve JPQL başlıklı iki pair bulunuyor; retrieval sonucu JDBC çiftinde yoğunlaşıyor. Bu tekrar, mekanizma çeşitliliğini ve manuel relevance incelemesini öncelikli kılıyor.

**Karar:** 400 vaka, 200 vakadaki dar örüntünün yönünü doğruluyor: paired RAG toplam F1/recall kazancı sağlarken güvenli dosyalardaki SQLi yanlış alarmlarını artırıyor. Varsayılan retrieval profili olduğu gibi kalır; henüz “RAG her açıdan iyileşti” denemez. Örneklem tek GPL-2.0 OWASP Java kaynağından ve sıralı/eşit aralıklı seçimle oluşturuldu; farklı repository/template source group'u veya diller arası genelleme kanıtı değildir. Bu 400 dosyalık ölçüm yine geliştirme ölçümüdür, bağımsız holdout değildir. `reports/owasp_java_50perclass_20261209-032430_{no-rag,rag}.json`, 400 satırlı vaka manifesti ve retrieval trace rapor klasöründe tutulur; teslim ZIP'ine dahil edilmez. Retrieval relevance review sheet'teki 361 adayın henüz hiçbiri insan tarafından etiketlenmedi; bu kapı tamamlanmadan BM25/dense/RRF sıralaması değiştirilmemelidir.

## 16. CWE-89 prompt grounding ablation (reddedildi)

400-vaka trace'i SQLi yanlış alarmlarının prepared statement ve string concatenation'ın birlikte bulunduğu safe path'lerde toplandığını gösterdi. Aynı 100 CWE-89 dosyasında (50 vulnerable + 50 safe), yalnızca `rag.grounding_instructions` alanına kaynak-sink odaklı daha ayrıntılı bir kural eklendi: PreparedStatement'ın yalnız `?` placeholder'larına uygulandığını, konkatenasyon değerlerinin reachable source akışının tek tek izlenmesini ve sadece güvenlik sınıfından ötürü bulgu üretilmemesini istedi.

Bu prompt koşusu **50/49/0**, F1 **0,6711**, safe-file FP **49/50** verdi. Aynı vaka manifestindeki varsayılan paired RAG **50/48/0**, F1 **0,6757**, safe-file FP **48/50** idi. Prompt bir safe alarmı kaldırdı, iki safe alarm ekledi; vulnerable tespit sayısı değişmedi. Prompt tokenı 246.448 oldu. Dolayısıyla yönerge fayda getirmedi ve config varsayılanına alınmadı. Önceden denenen genel source-to-sink instruction ve zorunlu `source` alanı da aynı hata örüntüsünü düzeltmemişti (§13). Bu, daha uzun yönergelerin tek başına RAG grounding sorununu çözmediğine dair dev ölçümüdür.

## 17. Juliet tabanlı trusted-constant SQLi karşı-örneği

Resmî NIST SARD sayfasından [Juliet Java 1.1.1 suite #28](https://samate.nist.gov/SARD/test-suites/28) indirildi. Sayfa suite'i 57 MB, 23.957 vaka, 113 CWE ve public domain olarak tanımlıyor; yerel arşiv SHA-256'sı `d49fa8086bbaa395df2ab912b948929e13b4317950fbcb648e973ca70aab2e68` ile resmî hash'e eşleşti. Ham arşiv yalnız `data/external/` altında tutuluyor ve Git/`rag.zip`'e eklenmiyor. Deney girdisi suite'in `CWE89_SQL_Injection__connect_tcp_executeBatch_01` trusted hardcoded source / raw SQL sink karşıtlığından esinlenen, repoda ayrıca yazılmış kısa örnektir; suite'in binlerce dosyası indekslenmedi.

Yeni pair aynı SQL string concatenation/`Statement` yapısını iki akışta karşılaştırıyor: vulnerable method'a caller/request-controlled name geliyor; safe karşılıkta değer sabit `"guest"`. RAG index 109 curated pair / 767 example kaydıyla yeniden kuruldu. Aynı 100 CWE-89 geliştirme dosyası (400-vaka benchmark'ın aynı 100 case ID'si) yeniden çalıştırıldı:

| Profil | TP / FP / FN | F1 | Safe-file FP / 50 |
|---|---:|---:|---:|
| Eski paired RAG, pair yok | 50 / 48 / 0 | 0,6757 | 48 |
| Juliet-inspired constant contrast ekli paired RAG | 50 / 46 / 0 | 0,6849 | 46 |

Vulnerable tespit kaybı olmadı; iki safe-file alarmı kalktı (BenchmarkTest00592, BenchmarkTest02089), aynı sample'daki safe-file alarmlardan hiçbiri yeni eklenmedi. Trace'te yeni çift 100 dosyanın 88 CWE-89-hinted chunk'ında 83 kez seçildi; önceki JDBC pair 42 kez seçildi. Bu, targeted dev koşusunda retrieval context için **no-regression ve iki safe false-positive azalması** gösterir. Ancak bu aynı OWASP kaynağı üzerinde tune edilen geliştirme sonucu; varsayılan RAG'in genel/bağımsız başarısı sayılmaz. Pair korpusta aday olarak tutuluyor; kabul için daha önce görülmemiş, source-group ayrılmış Juliet/Java holdout'unda TP/FN korunurken safe FP avantajının tekrarlanması gerekir.

## 18. Juliet CWE-89 template-group holdout pilotu

### Veri hazırlama ve sızıntı kontrolleri

`scripts/benchmark_juliet_java.py` NIST arşivini yerel, SHA-256 kontrollü ZIP'ten okur; suite'i projeye veya indekse kopyalamaz. Her vaka için erişilebilir `bad()` ya da `good()` method path'ini ve yerel helper'larını çıkarır, suite yorumlarını ve sınıf/metot adlarından gelen açık etiket ipuçlarını temizler. Aynı dosyadaki vulnerable/safe yollar ayrı vakadır; bu nedenle sonuçlar **method-flow/file-level** ölçümüdür, satır-localization başarısı değildir. Template source-group split'i sabittir: 47 dev ve 13 holdout grup. Curated Juliet-inspired örneğin template'i dev'de tutulur.

2026-12-09 holdout manifestinde 13 template group, 52 method-flow case (26 vulnerable, 26 safe) yer aldı. No-RAG ve RAG aynı manifest SHA `7d4aab1b60fb242753a747a2b74797d43fd9a76d3fd6fb1a2b78dfd93ca3f388`, config SHA `97a0065cf2f215587e1304b6308157dc6032b2abfa4d3c803bd62be8ba88d8ee` ve 7B modelle tarandı. Split assignment SHA `df936fc934be7b0dc20e9ffef15f77ac15e956da54422c0215828be11eafb6ba`. 24 holdout source dosyasından uygun bad/good path çıkarılamadığı için adapter bunları atladı. Generated vakalar ve ham arşiv `reports/`/`data/external/` altında ignore edilir; teslim ZIP'ine girmez.

### Paired sonuç

| Koşul | TP / FP / FN | Precision | Recall | F1 | Güvenli vaka alarmı | Prompt tokenı | Süre |
|---|---:|---:|---:|---:|---:|---:|---:|
| No-RAG | 26 / 63 / 0 | 0,2921 | 1,0000 | 0,4522 | 26 / 26 | 331.430 | 577,0 sn |
| RAG | 26 / 61 / 0 | 0,2989 | 1,0000 | 0,4602 | 26 / 26 | 399.638 | 655,7 sn |

Paired delta: iki false finding azaldı, TP/FN aynı kaldı ve F1 +0,0080 oldu. RAG +68.208 prompt tokenı (yaklaşık +20,6%) ve +78,7 sn kullandı. Fakat **hiçbir güvenli dosyanın alarm durumu düzelmedi**; 26 güvenli method-flow vakanın tümü iki koşulda da en az bir CWE-89 finding aldı. Vaka bazında dört dosyanın finding sayısı değişti: iki safe dosyada birer finding azaldı, bir safe dosyada bir arttı ve bir vulnerable dosyada da bir artış oldu. Bu küçük düşüş safe-file precision problemini çözmüyor.

Bu, 13 template grubundan alınan sentetik NIST subset'idir; gerçek repo genellemesi değildir. Holdout sonuçları artık görüldüğü için bu gruplarda prompt/retrieval tuning yapılmamalıdır. Sonuç, mevcut adayı bir miktar koruyor ancak default RAG değişikliği için yeterli kanıt sunmuyor. OWASP 400-vaka geliştirme koşusunda görülen güvenli CWE-89 alarmı artışıyla birlikte yorumlandığında ana çalışma sırası şudur: (1) vakaya bağlı retrieval trace ve insan relevance incelemesi, (2) safe-flow FP/FN taksonomisi, (3) sadece dev'de tek değişkenli relevance ve end-to-end ablation, (4) yeni source-group'lardan bağımsız holdout.

## 19. Juliet 47-template dev baseline'ı ve context ablation'ları

Bu bölüm, görülen holdout'u tekrar kullanmadan `dev` split'indeki 47 template grubunun her birinden bir bad/good varyantı (94 method-flow vaka) kullanır. No-RAG, paired-RAG ve examples-only koşullarında üretilen kaynak SHA'ları ve case sırası aynıdır. Model `qwen2.5-coder:7b`, embedding `bge-m3:latest`, yerel RTX 4060 Laptop GPU; değerlendirme file/method-flow düzeyindedir.

### Eşleşmiş sonuçlar

| Profil | Tek değişken | TP / FP / FN | F1 | Safe-file FP / 47 | Prompt tokenı | Context karakteri | Süre |
|---|---|---:|---:|---:|---:|---:|---:|
| No-RAG | RAG bağlamı kapalı, statik hint aynı | 47 / 54 / 0 | 0,6351 | 47 | 324.714 | 0 | 676,7 sn |
| Paired RAG baseline | 2 örnek + 2 knowledge | 47 / 54 / 0 | 0,6351 | 47 | 402.707 | 387.894 | 741,7 sn |
| Paired RAG, examples-only | `top_k_knowledge=0` | 47 / 54 / 0 | 0,6351 | 47 | 369.272 | 221.403 | 688,9 sn |
| Branch-flow yönergesi | Yalnız `grounding_instructions` | 47 / 56 / 0 | 0,6267 | 47 | 424.003 | 387.894 | 746,4 sn |

Paired baseline ile examples-only arasında bulgu etiketleri ve sayıları aynıydı. Knowledge belgelerini kaldırmak tokenı 33.435 (%8,3), context karakterini 166.491 (%42,9) ve süreyi 52,8 sn (%7,1) azalttı; 47 güvenli vakanın hiçbirini temiz hale getirmedi. Bu, bu Juliet dev kesitinde bir **maliyet azaltma adayıdır**, tespit kalitesi artışı değildir.

Sabit-boolean/source-to-sink yönergesi baseline RAG'e göre FP'yi 54'ten 56'ya çıkardı; F1 0,6351'den 0,6267'ye düştü, safe-file FP değişmedi. Dolayısıyla reddedildi ve default prompt'a eklenmeyecek. Bu, benzer OWASP CWE-89 prompt denemelerindeki olumsuz/etkisiz sonuçlarla uyumludur.

### Retrieval trace teşhisi ve yorum

Baseline RAG trace'i 176 analiz chunk'ı içerdi; 99 chunk'ta CWE-89 hint'i, 77 chunk'ta hint yoktu. Hint'li chunk'lar 198 kod örneği seçimi yaptı, fakat yalnız dört kayıt kullanıldı: Juliet-inspired trusted-constant çifti vulnerable/safe 74/51 kez; genel JDBC Statement çifti vulnerable/safe 25/48 kez seçildi. Knowledge seçimleri toplam 149 kez üç belgeye dağıldı: CWE-89 tanımı 99, SQL Injection Basic örneği 40, Procedure Calls örneği 10. Bu yoğunlaşma retrieval'in dar bir Java SQLi örnek havuzuna dayandığını gösterir; insan relevance etiketi olmadan seçimleri doğru/yanlış diye sınıflandırmayın.

No-RAG ile baseline RAG'in 94 vakadaki bulgu listeleri birebir aynıydı. RAG bu dev koşusunda +77.993 token (+24,0%) ve +65,0 sn (+9,6%) maliyet ekledi, tespit kalitesi değiştirmedi. Examples-only bağlamı azaltmasına rağmen kalite metrikleri ve case-level bulgular aynı kaldı. Güvenli örneklerde görülen aday örüntüler, sabit (`"foo"`) değerin SQL string'ine katılması ve untrusted parametrenin prepared-statement placeholder'ına bağlanmasıdır; bunlar insan doğrulaması gereken hata taksonomisi etiketleridir, otomatik ground truth değildir.

Bu sonuçlar 47 NIST Juliet template grubundan oluşan tek Java/CWE-89 dev kesitiyle sınırlıdır. `top_k_knowledge=0` genel varsayılan yapılmayacak; önce aynı çok-CWE OWASP dev sample'ında ölçülmeli ve 361 pooled retrieval adayının insan relevance incelemesi tamamlanmalıdır. Rapor ve ham vaka çıktıları ignore edilen `reports/` dizinindedir, Git/teslim ZIP'ine eklenmez.

## 20. Örnekler-only profilinin 200-vaka OWASP çok-CWE doğrulaması

Juliet ablation'ındaki `top_k_knowledge=0` context verimliliği adayını sınamak için aynı sabit 200-vaka OWASP BenchmarkJava dev manifestinde (CWE-22/78/79/89, her hücrede 25 vulnerable + 25 safe) iki yalnız-RAG koşusu çalıştırıldı. Her iki raporda sample manifest SHA `c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691`, dataset revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`, model `qwen2.5-coder:7b`, embedding `bge-m3:latest`, GPU kullanımı ve aynı source/case sırası vardı. Tek config farkı `top_k_knowledge=2` → `0` idi.

| Profil | TP / FP / FN | F1 | Safe-file FP / 100 | Prompt tokenı | Context karakteri | Süre |
|---|---:|---:|---:|---:|---:|---:|
| Paired RAG (knowledge açık) | 83 / 76 / 17 | 0,6409 | 70 | 392.275 | 320.606 | 999,8 sn |
| Paired RAG, examples-only | 83 / 76 / 17 | 0,6409 | 70 | 369.591 | 211.973 | 995,4 sn |

Per-CWE TP/FP/FN ve safe-file FP değerleri de aynı kaldı: CWE-22 19/16/6 ve 16 safe FP; CWE-78 25/24/0 ve 24; CWE-79 14/13/11 ve 7; CWE-89 25/23/0 ve 23. Knowledge belgelerini kapatmak 22.684 token (%5,8) ve 108.633 context karakteri (%33,9) azalttı; toplam süre 4,4 sn (%0,4) daha kısa oldu. Bu, 200-vaka dev ölçümünde **kalite kaybı olmadan daha kısa prompt/context** sağladı; hiçbir safe-file yanlış alarmını temizlemedi ve F1'i artırmadı.

Juliet 94-vaka dev sonucu da aynı yönü destekliyor: examples-only kaliteyi ve vaka tahminlerini korudu; token %8,3, context %42,9 ve süre %7,1 azaldı (§19). İki kaynağın bu geliştirme sonuçları, knowledge kapatmayı context verimliliği için güçlü bir aday yapar, fakat daha az bağlamın başka dillerde/CWE'lerde veya görülmemiş source-group'ta aynı kalacağını kanıtlamaz. Üretim config'i bu aşamada değiştirilmedi; independent holdout/final review ve 361 retrieval adayının insan relevance etiketleri hâlâ bekliyor. Bu iki OWASP raporu ve trace `reports/` altında kalır; GPL-2.0 kaynak verisi repoya veya ZIP'e alınmaz.

## 21. Güncel 200-vaka RAG / no-RAG farkı ve kısmi parametreleme çifti

2026-12-09'da önceki 200-vaka OWASP BenchmarkJava geliştirme manifesti yeniden no-RAG tarandı ve güncel ana RAG profiliyle eşleştirildi. İki rapor da aynı vaka manifestini (`c313cd99bea6332071fe3b96d61ac4698284d721d74aacc7117e7cc783a9c691`), OWASP revision `cf1a3e951c25e07dee587d5d6f5474f22f81928c`, Qwen2.5-Coder 7B ve BGE-M3 kullandı.

| Profil | TP / FP / FN | F1 | Safe-file FP / 100 | Prompt tokenı | Süre |
|---|---:|---:|---:|---:|---:|
| no-RAG | 79 / 75 / 21 | 0,6220 | 67 | 327.201 | 901,6 sn |
| Ana paired RAG | 83 / 76 / 17 | 0,6409 | 70 | 392.275 | 999,8 sn |

RAG dört vulnerable vakayı ek olarak buldu, üç safe dosyada yeni alarm verdi. Değişen yedi kararın hepsinde aynı trusted-constant / JDBC prepared-statement contrast çifti ve CWE-89 bilgi belgesi seçilmişti. Bu sonuç RAG'in bu geliştirme örneklemindeki recall/F1 artışını ve safe-file yanlış alarm maliyetini birlikte gösterir; bağımsız holdout sonucu değildir.

Ardından `PreparedStatement` içindeki bir `?` parametresiyle beraber sorgunun başka bir parçasına string birleştirme yapan, safe/vulnerable eşleşmiş yeni bir SQLi çifti geçici ve izole bir indekste denendi. Aday, 200-vaka manifestinde ana RAG'e göre 83/77/17, F1 0,6385 ve 71 safe-file FP verdi; ana RAG 83/76/17, F1 0,6409 ve 70 safe-file FP idi. Hiçbir yeni vulnerable vaka yakalanmadı; safe `BenchmarkTest01213` yeni yanlış alarma dönüştü. İzde model, sabit koşulun güvenli constant dalını seçtiğini göremedi. Çift reddedildi; ana curated corpus ve ana index değiştirilmedi. İzole deneyde BGE-M3'ün mevcut knowledge belgelerinden bir embedding isteği NaN nedeniyle hata verdi; knowledge koleksiyonu kopyalanıp yalnız yeni code-example koleksiyonu yeniden gömülerek aday taraması tamamlandı. Bu geçici indeks `reports/` altındadır ve teslim dışıdır.

**Karar ve sonraki adım:** Yeni pair retrieval'in kendi başına safe-flow muhakemesini düzeltmedi; bu yüzden yeni örnek eklemek yerine safe yanlış alarm akışlarını sınıflandırmak gerekir. Öncelik, 400-vaka ölçümündeki RAG ile değişen beş safe dosyanın ve bu güncel ölçümdeki üç yeni safe alarmın source → guard/transform → SQL sink zincirini iki değerlendiriciyle kaydetmek; sonra 361 pooled retrieval adayından SQLi altkümesini bağımsız etiketlemektir. Retrieval ağırlığı, prompt, model veya ana korpus bu değerlendirmeden önce değiştirilmemelidir.

## 22. İnsan vaka incelemesi için körlenmiş SQLi paketi

Güncel 200-vaka karşılaştırmasında no-RAG ile ana RAG arasında bulgu kararı değişen yedi vaka ve yalnız reddedilen kısmi-parametrizasyon pair koşusunda değişen bir vaka için iki ayrı reviewer JSONL formu hazırlandı. Paket, her vaka için Java kaynak akışını, o koşulda seçilen RAG örneklerinin kodunu ve source-to-sink / güvenli-açık kararı / mekanizma uygunluğu / hata taksonomisi alanlarını içerir. Kaynak kopyalarından yorumlar, test kimliği ve etiket ipuçları temizlendi; expected ve model sonuçları ayrı cevap anahtarında tutuldu. Böylece değerlendiriciler ilk etiketlerini model sonucunu görmeden girebilir.

Bu, etiketleme işini başlatmaya hazırlar; **etiketleme tamamlandı anlamına gelmez**. Sekiz vaka aynı OWASP BenchmarkJava geliştirme kaynağından gelir ve bağımsız holdout sayılamaz. Reviewer paketleri ve cevap anahtarı yalnız ignore edilen `reports/` altındadır; üçüncü taraf kaynak kodu Git'e veya MIT teslim ZIP'ine eklenmemelidir. İnsan incelemesinden sonra anlaşmazlıklar uzlaştırılmalı ve yalnız sonra cevap anahtarı açılarak model hatalarıyla karşılaştırılmalıdır.

İki reviewer formunun eksiksiz ve referans bazında aynı olduğunu doğrulayıp cevap anahtarını okumadan Cohen kappa (vulnerability assessment), quadratic weighted kappa (0–3 relevance), exact agreement ve hata taksonomisi Jaccard özetini üreten `scripts/merge_sqli_flow_reviews.py` eklendi. Birleştirici otomatik uzlaşma yapmaz; birleşik JSONL'de boş `adjudication` alanı bırakır. Formlar hâlâ boş olduğundan bu turda agreement skoru veya hata etiketi üretilmedi.

JSONL formunu tarayıcıda daha kolay doldurmak için `scripts/build_sqli_flow_review_ui.py` eklendi. Her reviewer için ayrı üretilen yerel HTML formu kodu, retrieved safe/vulnerable örnekleri, source-to-sink alanını, relevance puanlarını ve hata türü kutularını gösterir; autosave ve JSONL içe/dışa aktarmayı destekler. Paket, ingestion sırasında türetilen safe kayıtları da açarak toplam 18 retrieved code-example varyantının tamamını gösterir. Local autosave anahtarı reviewer ve girdi JSONL hash'ine göre ayrılır; yeni bir packet eski tarayıcı taslağını üstüne yazmaz. Üretilen HTML yalnız `reports/` altına yazılır ve answer key'i içermez. Bu turda iki HTML arayüzü üretildi; bu, browser üzerinden insan etiketlemesi yapıldığı anlamına gelmez.

## 23. NaN embedding hatasının teşhisi ve ingest kurtarması

Önceki izole pair deneyinde görülen BGE-M3 HTTP 500 hatası tam veriyle yeniden üretildi. 5.642 knowledge belgesinin başlangıçta kaldığı aralıktaki batch'ler ikiye bölünerek incelendi; hatanın tek tetikleyicisi `owasp-zero_trust_architecture_cheat_sheet-41` (`Zero Trust Architecture Cheat Sheet - Compliance Benefits`) kaydıydı. Metin veya başlık tek başına embedding alıyordu; başlık ve kısa metnin varsayılan birleşimi `unsupported value: NaN` veriyordu. `Title: ...\nContent: ...` etiketli düzen ise başarılı oldu.

`vulnscan/ingest.py` artık yalnız NaN hatasında sorunlu kayda kadar batch'i bisection ile küçültür, başlık/içerik etiketli düzenle tek kez yeniden dener ve kayıt ID'sini `manifest.json` içindeki `embedding_fallbacks` alanına yazar. Kayıt atılmaz. API hatası başka türdense işlem durur. Ayrıca koleksiyon, bütün embeddingler doğrulanmadan silinmediği için bu embedding aşamasındaki hata var olan koleksiyonu bırakır.

İzole `reports/vectordb_embedding_recovery` index'inde uygulama doğrulandı: 5.642 knowledge belgesinin tamamı ingest edildi; manifestte tek fallback ID'si vardı; Chroma'da fallback vektörü 1.024 boyutlu ve tüm değerleri sonluydu; “zero trust architecture compliance requirements” sorgusu hedef cheat-sheet kaydını ilk sırada buldu. Ana `vectordb/` dokunulmadı. Bu, index oluşturma dayanıklılığıdır; detector F1, precision/recall veya RAG kalite kazanımı ölçümü değildir. Üçüncü taraf kaynaklar, geçici index ve test config'i `reports/` altında ignore edildi.


### Retrieval provenance exclusion diagnostic (2026-12-09)

`scripts/benchmark_retrieval.py` now supports `--exclusion-view self|pair|source-group|all`. The benchmark manifest supplies query provenance; indexed code-example records carry normalized-code SHA-256, curated-pair IDs, source-group IDs, and an explicit verified flag. With an exclusion view, dense and BM25 search retrieve the complete language-filtered candidate pool, remove matching records, truncate each channel to top-k, then recompute RRF. The ordinary `none` path retains its prior top-k retrieval semantics. This is a diagnostic option and does not change scanner defaults.

An isolated index containing 767 code-example records was used; the main `vectordb/` was not changed. On 109 dev queries (55 vulnerable + 54 safe/CWE metadata-proxy queries), the `all` exclusion view removed 0 self, 0 pair, and 0 verified source-group candidates. Baseline 4x-BM25 RRF target-kind Recall@1/3/5 remained 0.422/0.587/0.688; the exclusion view returned the same values because it removed nothing. Sixteen queries had verified source-group metadata; fourteen legacy dev fixtures have unknown upstream provenance and this result does not establish that they are independent. Although 767/767 indexed records had populated metadata, that only verifies the identifiers constructed from current curated/MITRE record IDs; it is not a corpus-wide leakage audit.

The retrieval implementation and isolated benchmark are a completed diagnostic step, not evidence that RAG quality improved. The human relevance worksheet still has no ratings, so no ranking/default change is justified. Continue with independent reviewer labels, source-to-sink relevance adjudication, and only then dev-only retrieval/end-to-end candidate comparisons.


### Retrieval review draft and import integrity (2026-12-09)

The local retrieval review UI now derives its browser storage namespace from a SHA-256 digest of the exact review packet. A legacy draft is migrated only when query and candidate IDs match the current packet in order; changed packets cannot silently load a same-sized stale draft. JSONL import validates the complete query/candidate ID set, rejects a different packet, and merges only non-empty ratings/notes, so a reviewer export with blank fields cannot erase another reviewer's saved labels. Existing local drafts are retained; the currently exported 50-query sheet still has 0 rated candidates. This is an annotation-workflow integrity improvement, not a relevance result.


### Judgement sheet regeneration safeguards (2026-12-09)

`prepare_retrieval_judgements.py` previously rewrote both the code preview and code-free rating sheet without checking whether reviewers had entered labels. It now stores a query-code hash in each sheet row and validates the exact query IDs, candidate IDs, and candidate-code hashes before carrying annotations into a regenerated sheet. If the old sheet has annotations but the packet differs, the command stops before writing either output; `--force-overwrite` is required to discard those labels deliberately. Unannotated legacy sheets can be refreshed. Preview and sheet output paths must differ. This protects review work; it does not supply or score human labels.


### Review-set clustering and uncertainty reporting (2026-12-09)

A local audit of the prepared relevance sheet found 50 queries (25 vulnerable, 25 safe), 360 pooled candidate records in the refreshed packet, but only 11 distinct `case_group_id` clusters. Several safe/vulnerable queries intentionally share a controlled pair/group, so 50 must not be presented as 50 independent examples. The language/CWE quotas are balanced within available dev metadata but the seven language totals are uneven (Ruby has only two queries, both CWE-639); per-cell counts need to accompany scores.

The relevance scorer now reports unweighted and linear/quadratic weighted Cohen's kappa for the ordinal 0–3 mechanism ratings, plus binary kind-match kappa. Once every candidate label is adjudicated, it also computes paired method-difference intervals with a deterministic bootstrap resampling `case_group_id` clusters. It withholds these intervals for incomplete labels and identifies them as exploratory fixture-group uncertainty, not repository-level generalization. No labels or retrieval scores were created by this update.


### Faster human relevance review navigation (2026-12-09)

The review interface for the refreshed 360-candidate packet now has a reviewer-specific “Next unrated” action and keyboard shortcuts: 0–3 for mechanism relevance, Y/N for expected-kind match, left/right arrows to navigate, and U to jump to the next incomplete candidate. The completion counter remains tied to both required reviewer fields; note entry and adjudication controls are unchanged. This reduces navigation overhead but does not change the rubric, blinding, candidate pool, or retrieval results. Browser interaction was not manually tested.


### Refreshed provenance-aware reviewer packet (2026-12-09)

The prior local reviewer packet was stale: it had 361 pooled candidates from an earlier index build. The current main code-example index has 767 records but no provenance metadata; a new isolated copy was built with pair/source-group/hash metadata. The current 50-query packet was regenerated from that isolated index. Its 360 pooled candidates have verified provenance fields (91 unique candidate pair IDs and 91 unique source-group IDs); all candidate IDs and dense/BM25/RRF ranks exactly matched a fresh packet generated from the active main index, so metadata enrichment itself did not alter retrieval results. Compared with the old packet, two query candidate pools changed; therefore the old packet was backed up locally before replacement.

The refreshed sheet has query-code hashes and current candidate provenance; it still has 0 human ratings. It contains 50 queries across 11 case groups, eight queries with verified source-group provenance, and 36 unique normalized query-code snippets; repeated safe-file queries ask about different CWE flows. The current 360-candidate UI and sheet remain local under ignored `reports/`; no code or candidate snippets were committed.


### Blinded review packet for five new safe SQLi alarms in the 400-case run (2026-12-09)

The paired 400-case result reports five safe-file CWE-89 cases that had no finding in no-RAG and gained one finding in main RAG. `scripts/prepare_owasp_sqli_review.py` regenerates a focused blinded flow-review packet from the exact run JSON, case manifest, retrieval trace, local processed corpus, and external OWASP checkout. It verifies model, embedding model, dataset revision, and sample-manifest hash agree across paired reports. Each reviewer receives the same five cases in a different deterministic order; expected labels and model outputs stay in a separate answer key. Comments, BenchmarkTest identifiers, and the `/sqli-NN/` route fragment are removed from the review copy. The shown context is reconstructed from the examples actually selected in each case's trace.

The generated local forms contain five unique references per reviewer, ten displayed retrieved examples per form, empty annotation fields, different case order, and no `BenchmarkTest` identifier in blinded code. All five traces selected the same JDBC safe/vulnerable contrast pair. Existing reviewer JSONLs are not overwritten without `--force-overwrite`; output is constrained to ignored `reports/`. This prepares human diagnosis; no reviewer has annotated it and it is not an independent holdout.


### Batched exact-query embedding prefetch (2026-12-09)

On the pinned 400-file OWASP development manifest, the production query builder generated 363 code-example query vectors; 72 occurrences repeated an identical query string (19.8% of code-example inputs). Across code-example and knowledge embeddings, the retrieval path had 539 vector inputs, of which the bounded exact-text cache reduced unique embeddings to 467. Cache-only timing was 59.06 seconds without cache and 58.59 seconds with cache, so caching without request batching was not a meaningful speed improvement.

The scanner now prefetches each 64-chunk retrieval batch's code-example and knowledge query embeddings through the existing Ollama batch API, then serves `for_chunk` from a bounded, configurable exact-query cache (`rag.embedding_cache_size`, default 512; set to 0 to disable). This preserves the query strings, filters, retrieval algorithms, and prompt context. Two retrieval-only paired runs on the same 400 chunks measured 59.25 / 59.74 seconds with per-chunk embedding calls and 24.08 / 24.25 seconds with prefetch (means 59.50 / 24.17 seconds; 59.4% lower). The order was reversed in the second run. Selected example IDs, knowledge selections, rankings, and complete traces were structurally identical in both comparisons. This is not an end-to-end scan speed claim, and it changes no detection-quality metric or default ranking.

Scan/evaluation output now records prefetch time and cache hit/miss/eviction counts. Local generated datasets, traces, and vector indexes remain under ignored `reports/` / `data/external/` and are not delivered.

### End-to-end scanner integration pilot (2026-12-09)

The real `Scanner` path was run on an eight-file OWASP sample (one safe and one vulnerable file for each of four CWE families) with the same Qwen2.5-Coder 7B model, BGE-M3 index, prompt-token count, and context size. With cache disabled, the first run took 38.9 seconds and returned TP/FP/FN 4/2/0; a repeated run with the exact same config took 31.5 seconds and returned 3/2/1. Prefetch took 31.3 seconds and also returned 3/2/1. The CWE-22 vulnerable file was the only changed model decision; identical cache-disabled repeats therefore show that the local model output can vary even with configured temperature 0 and seed 42. The result difference cannot be attributed to prefetch.

This small integration pilot confirms the prefetch path runs and logs its fields, but is too small and too variable to establish full-scan latency or detection-quality gain. The separate 400-chunk retrieval-only comparison remains the supported speed result; its complete retrieval outputs were identical in both repetitions. Larger end-to-end evaluation and human relevance labels remain open.

### Multilingual dev retrieval equivalence (2026-12-09)

The same prefetch path was then compared on all 30 controlled dev files, covering C#, Go, Java, JavaScript, PHP, Python, and Ruby (30 chunks). Retrieval-only time was 6.337 seconds with cache disabled and 2.668 seconds with 512-entry prefetch (57.9% lower). The uncached path embedded 80 vectors; prefetch embedded 75 unique vectors and reused 85 cached/batch duplicate inputs. Selected examples, knowledge records, rankings, and full traces were exactly equal. This checks behavior across the currently supported language adapters, but remains a small controlled fixture set and is not a detection-quality benchmark.

### Juliet Java constant-flow aid and full dev rerun (2026-12-09)

The targeted failure analysis showed why literal-branch masking alone was insufficient: several Juliet files labelled safe contain SQL string concatenation, but the concatenated local `data` value is a trusted literal such as `"foo"`. Masking unreachable branches preserves this value but did not make the model stop reporting the syntactic concatenation as SQL injection. The scanner now conservatively masks only braced Java branches whose conditions are literal booleans or numeric/boolean literal comparisons. A flow note is added only when a declared method-local String/var has exactly one literal assignment, is not a parameter, and the same SQL sink statement references it. Unknown conditions, non-literal assignments, fields, method parameters, and multiple assignments receive no flow note. The source file is not changed; the prompt copy retains line breaks and original finding line numbers.

The first targeted RAG-only run on 12 safe and 7 vulnerable cases tested branch masking without the flow annotation: it preserved 7/7 positives but left all 12 safe-file alarms (30 findings). Adding the flow note reduced the safe-file alarms to 11/12 while preserving 7/7 positives. The final conservative version emitted 24 findings on the same targets (down from 30) and retained the same 7/7 positive cases. A preliminary version was tightened before the final full run to exclude fields and require the variable to occur in the sink statement.

The full RAG-only run used 282 cases across 47 template groups, with 141 safe and 141 vulnerable files. The prior baseline and new run match on all case IDs, expected labels, template groups, selected variants, source and generated hashes, dataset hash, split assignment hash, and config hash. No Juliet holdout or no-RAG scan was used. Results:

| Metric | Previous RAG baseline | Constant-flow RAG | Change |
|---|---:|---:|---:|
| TP / finding FP / FN | 141 / 390 / 0 | 141 / 176 / 0 | TP/FN unchanged; 214 fewer finding-level FP |
| Safe files with at least one FP | 141 / 141 | 120 / 141 | 21 fewer safe files alarmed; no new safe alarms |
| Precision / recall / F1 | 0.2655 / 1.0000 / 0.4196 | 0.4448 / 1.0000 / 0.6157 | F1 +0.1961 |
| Prompt tokens | 2,652,552 | 2,351,739 | 300,813 fewer |
| Wall time | 4,085.0 s | 2,877.7 s | Observed decrease; not claimed as a controlled speedup |

The final scanner folded 940 provably dead branch bodies and emitted 180 constant-flow annotations. The full run had 1,068 chunks, completed on the local GPU, and reported no errors. The baseline and candidate run used the same Qwen2.5-Coder 7B model, BGE-M3 index, config, data and split. Both runs are within the same synthetic Juliet development suite; this is evidence for the Java literal-constant false-positive gap, not proof of generalization to other repositories or languages. Safe-file FP remains high at 120/141, so the broader false-positive problem is not solved. The heldout split remains untouched.

Local JSON reports and retrieval traces remain under ignored `reports/` and are not included in Git or `rag.zip`. Unit coverage checks literal folding, line preservation, comment/string handling, unknown conditions, and safe constant-flow eligibility; the complete repository test suite is checked separately before packaging.
