# VulnScan — Yerel LLM ve RAG ile Kod Güvenliği Taraması

## Ders ve ekip bilgileri

- Ders: Script Language ve Secure Coding ortak projesi
- Grup: 1
- Üyeler:
  - 22118080085 — Muhammed Aksoy
  - 22118080047 — Ömer Furkan Tümkaya
- Lisans: MIT (`LICENSE`)

## Proje

VulnScan, kaynak kodunu Ollama üzerinde çalışan yerel bir dil modeliyle analiz eder. RAG katmanı, CWE ve OWASP güvenlik kaynaklarını ve açıklı/güvenli kod örneklerini indeksler; tarama sırasında ilgili içerikleri bulup modele bağlam olarak verir. Kod, bulut tabanlı bir modele gönderilmez.

Desteklenen hedef diller: Python, JavaScript/TypeScript, Java/Kotlin, PHP, C#, Go ve Ruby. Araç, riskli olabilecek kod yolları için bulgu ve düzeltme önerileri üretir; sonuçlar geliştirici tarafından incelenmelidir.

## RAG akışı

1. Güvenlik kaynaklarını indir ve ortak biçime dönüştür (`download`, `build`).
2. Metin parçaları için embedding üretip yerel ChromaDB indeksini oluştur (`ingest`).
3. Kod dosyasını tara: statik ipuçları ve hibrit arama ilgili bağlamı seçer; yerel LLM Markdown, JSON ve SARIF raporları üretir.

4. Statik ipucu olan ama bulgu çıkmayan satırları modele tek tek sor (`--no-followup-hints` ile kapatılabilir).
5. Her bulgu için modele ikinci bir soru sor: kodda bu akışı engelleyen bir kontrol var mı? Bulgu yalnızca modelin alıntıladığı satır kodda gerçekten varsa elenir. Elenenler JSON ve Markdown raporlarında ayrıca listelenir. Bu adım `--no-verify-findings` ile kapatılabilir.

RAG model ağırlıklarını eğitmez veya değiştirmez. İndeksleme ve örnek tarama adımları [Ubuntu/WSL rehberinde](HOW_TO_RAG_UBUNTU_WSL.md) anlatılmıştır.

## Teslim dosyaları

- [`rag.zip`](rag.zip): taşınabilir proje kaynakları
- [`HOW_TO_RAG_UBUNTU_WSL.md`](HOW_TO_RAG_UBUNTU_WSL.md): kurulum, RAG indeksleme, arama ve örnek kod tarama rehberi
- [18 düzeltme önerisinin incelemesi](DUZELTME_INCELEMESI.md) ve [iki öneriyi SQLite ile sınayan betik](scripts/check_demo_fixes.py)

Arşive yerel model dosyaları, indirilmiş veri setleri veya ChromaDB indeksi dahil değildir. Rehber, bunları yeniden oluşturma adımlarını içerir.

## Hızlı başlangıç

Ubuntu/WSL kurulumu, Ollama modelleri ve ilk örnek tarama için [kurulum rehberini](HOW_TO_RAG_UBUNTU_WSL.md) izleyin. Aşağıdaki komutları sanal ortamı etkinleştirdikten ve `bge-m3:latest` ile `knowledge` ve `code_examples` koleksiyonlarını indeksledikten sonra çalıştırın.

```bash
python -m vulnscan search "untrusted input concatenated into SQL query" -c knowledge
python -m vulnscan context demo/shop_api.py --lang tr --prompt
python -m vulnscan scan demo/shop_api.py --lang tr
```

İlk komut indekslenmiş güvenlik bilgisinde arama yapar. `context` embedding modelini kullanarak bağlamı getirir ve tam mesajı `reports/prompt_shop_api.md` dosyasına yazar. Bu adım kod modelini çağırmaz. `scan` yerel LLM analizi yapıp `reports/` altına rapor yazar. Etiketsiz `demo/shop_api.py` yalnızca kaynak kodu incelemesi içindir. Dosyayı çalıştırmayın.

## Testler

Ollama modeli gerektirmeyen testleri proje kökünde çalıştırın:

```bash
python -m unittest discover -s tests
```

Çok dilli benchmark kapsamı, dev/holdout ayrımı, etiket doğrulama ve tekrarlanabilir model çalıştırma komutları için [benchmark protokolüne](BENCHMARK_PROTOCOL.md) bakın. Benchmark, dokuz hedef dilde beş CWE ailesini içerir; test derinliği ve vaka sayısı protokolde açıklanır.

**Final sonucu.** Ayarlarda kullanılmamış 40 dosyada (20 açık, 20 güvenli; 4 dil, 5 CWE):

| Koşu | Precision | Recall | F1 |
|---|---:|---:|---:|
| İlk final koşusu (`6584587`) | 0,846 | 0,550 | 0,667 |
| Teslim edilen sürüm | 0,706 | 0,600 | 0,649 |

Araç açıkların yaklaşık yarısını kaçırır; insan incelemesinin yerini tutmaz. Ayrıntılar ve sınırlar [protokoldedir](BENCHMARK_PROTOCOL.md).

**Ölçüm notu.** Eski benchmark sonuçlarında dosya adları beklenen cevabı açığa çıkardığı için bu sonuçları kullanmayın. `bench` artık modele nötr adlar gönderir. `compare` yalnızca `neutral-v1` raporlarını karşılaştırır.

## Lisans ve veri kaynakları

Proje MIT lisanslıdır. CWE, OWASP ve diğer harici kaynakların kendi lisans/atıf koşulları ayrıca geçerlidir. İndirilmiş kaynaklar ve oluşturulmuş indeks yerel kurulumda tutulur; teslim arşivine eklenmez.
