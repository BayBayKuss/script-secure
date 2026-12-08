# RAG kalite ve hız iyileştirme kaydı

Bu belge, RAG arama ve bağlam oluşturma katmanında yapılan ölçümleri kaydeder. Kod tarama benchmarkı için sabit koşul: `qwen2.5-coder:7b`, `bge-m3:latest`, `num_ctx=8192`, `num_predict=2048`, `think=false`, `seed=42`, ipuçları açık; 14 dosya / 47 etiket / 7 dil. Yerel JSON raporları `reports/` altında üretilir ve `.gitignore` nedeniyle Git'e eklenmez.

## 1. Ölçümün tekrarlanması

| Koşul | TP | FP | FN | F1 | Konum recall | Süre |
|---|---:|---:|---:|---:|---:|---:|
| No-RAG önceki koşu | 28 | 19 | 19 | 0,596 | 0,66 | 1.497,7 sn |
| No-RAG tekrar | 28 | 19 | 19 | 0,596 | 0,66 | 1.719,8 sn |

Kalite sayımları aynıdır. Süre farkı, CPU'da çalışan yerel çıkarımın ortam yüküne duyarlı olduğunu gösterir.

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
| CWE ile eşleşen örnekler, ipucusuz chunk'ta örnek yok | **35** | **14** | **12** | **0,729** | **0,809** | **13** | **351,0 sn** |

No-RAG tekrarına kıyasla son RAG koşusu 7 fazla doğru bulgu, 5 az yanlış alarm, 7 az kaçırma verdi; F1 0,596'dan 0,729'a çıktı. Önceki RAG sürümüne göre F1 0,055 yükseldi; güvenli dosya FP 11'den 13'e çıktı. Ara sürümün gürültüsü daha yüksek olduğu için alakasız örnekleri kota doldurmak amacıyla eklememe kararı korundu.

### Son koşunun süre ve bağlam ölçümleri

| Toplam süre | Retrieval | LLM | Prompt token | Bağlam karakteri | Output token | Chunk | Kesilme / hata |
|---:|---:|---:|---:|---:|---:|---:|---|
| 351,0 sn | 8,1 sn | 342,9 sn | 45.273 | 92.935 | 6.594 | 14 | 0 / 0 |

Retrieval, toplam sürenin yaklaşık %2,3'ü; kalan zaman model analizinde harcandı. İlk iyileştirilmiş sürümde bağlam karakter toplamı 102.672, prompt tokenı 47.703 idi; son sürümde bunlar sırasıyla 92.935 ve 45.273 oldu. Önceki RAG raporundaki prompt tokenı 56.752 idi. GPU etkinliği ve yük farklı olduğundan 2.991,7 sn olan eski RAG koşusuyla ham saniyeleri doğrudan hızlanma oranı olarak karşılaştırmıyoruz; aynı yeni koşuda retrieval/LLM faz süreleri ölçülebilir durumda.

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

Mevcut set 14 dosya içeriyor: yedi dilin her birinde bir güvenli, bir zafiyetli dosya. Toplam 47 etiket 19 CWE'ye dağılıyor; CWE başına etiket sayısı 1 ile 7 arasında. Dil düzeyinde dosya sayısı dengeli, CWE düzeyinde değil. Nadir kategoriler için sonuçlar yön gösterir; güvenilir genelleme için her CWE ailesinde daha çok, bağımsız güvenli ve açık örnekleri gerekir.
