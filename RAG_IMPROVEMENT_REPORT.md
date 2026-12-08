# RAG kalite ve hız iyileştirme kaydı

Bu belge, RAG arama ve bağlam oluşturma katmanında yapılan ölçümleri kaydeder. Kod tarama benchmarkı için sabit koşul: `qwen2.5-coder:7b`, `bge-m3:latest`, `num_ctx=8192`, `num_predict=2048`, `think=false`, `seed=42`, ipuçları açık; 14 dosya / 47 etiket / 7 dil. Yerel JSON raporları `reports/` altında üretilir ve `.gitignore` nedeniyle Git'e eklenmez.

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

1. **Test setini büyüt:** Öncelik CWE-639 (5/5 kaçtı), CWE-22 (5 FP) ve düşük recall görülen JavaScript/Python. Önce bu sınıflara birden fazla bağımsız dosya ve her zafiyet için benzer ama güvenli bir karşı örnek ekle. Aynı dosyanın parçalarını dev/holdout'a bölme; dosya veya depo bazında ayır.
2. **Güvenli örnekleri de indeksle:** Şu an `code_examples` koleksiyonu esasen açıklı örneklerden oluşuyor. Güvenli karşı örnekleri açıkça `safe` etiketiyle ekleyip prompt'ta “güvenli örnek” olarak tanıt; zafiyetli örnekle karıştırma. Bu, özellikle CWE-22 yanlış alarmlarını değerlendirmek için yararlı.
3. **Retrieval ayarlarını dev setinde seç:** BM25 ağırlığı, top-k, dil filtresi ve bağlam sınırını yalnız geliştirme kümesinde karşılaştır. Son test kümesini ayar seçerken kullanma.
4. **Bağlamı alakaya göre sınırla:** Örnek sayısını sabit doldurmak yerine CWE ailesi, dil ve retrieval skoru ile seç; 45.273 prompt tokenını azaltırken F1/recall'ın korunup korunmadığını ölç.
5. **GPU tekrarı yap:** Varsayılan config sabit kalırken no-RAG ve RAG koşullarını en az üç kez çalıştır; F1/precision/recall ortalaması ve değişkenliğini, retrieval/LLM süresini birlikte kaydet. Mevcut tek paired GPU koşusu performans işareti verir, istatistiksel kesinlik vermez.
