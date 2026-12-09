# 282 Dosyalık RAG Karşılaştırması — Yapılacaklar

Amaç: Aynı Juliet CWE-89 geliştirme vakalarında no-RAG ve mevcut RAG koşullarını eşleştirerek ölçmek. Bu çalışma yeni RAG ayarı seçmez; yalnız mevcut farkı daha fazla varyantta ölçer.

## Deneyin sınırı

- Veri: NIST Juliet Java CWE-89, yalnız `dev` split.
- Kapsam: 282 kod dosyası; 141 vulnerable ve 141 safe vaka.
- Grup yapısı: 47 template/source grubunun her birinden 3 vulnerable + 3 safe varyant. Dosyalar 282 gözlem olsa da bağımsız grup sayısı 47'dir.
- Önceki ilerleme çubuğundaki `1074`, dosya sayısı değil tarama parçalarının toplamıdır.
- Holdout'a dokunulmayacak. Model, embedding modeli, prompt, index, config ve örnek seçimi değiştirilmeyecek.
- Tahmini süre: Tam GPU offload doğrulanırsa yaklaşık 2 saat (iki koşul toplamı); makine/model hızına göre değişebilir.
- Ham vakalar ve sonuç raporları `reports/` altında kalır, Git'e veya `rag.zip`'e eklenmez.

## A. Önce GPU/Ollama durumunu düzelt

- [x] Önceki yarım benchmark'ın durduğu doğrulandı; aynı anda ikinci benchmark çalışmıyor.
- [x] Kullanıcı `sudo systemctl restart ollama` çalıştırdı.
- [x] Kısa model isteği `OK` döndürdü; ancak Ollama GPU'yu kullanmadığı için bu GPU geçişini sağlamadı.
- [ ] Tam Ubuntu sistemini yeniden başlat: `sudo reboot`. Bu adımda açık işlerini kaydet; servis restart'ı CUDA'yı düzeltmedi.
- [ ] Sistem açıldıktan sonra modeli kısa bir istekle yükle: `ollama run qwen2.5-coder:7b "Yalnızca OK yaz."`.
- [ ] `ollama ps` ile modelin tam GPU'da çalıştığını doğrula. `CPU/GPU` karışık görünüyorsa veya CPU gösteriyorsa benchmark'a geçme.
- [ ] `nvidia-smi` çıktısında model çalışırken GPU belleği/kullanımının arttığını doğrula.
- [ ] Ollama günlüklerinde `CUDA error`, `failed to initialize CUDA`, `runner terminated` veya model isteğinde HTTP 500 olmadığını doğrula.

**GPU geçiş kapısı:** `ollama ps` GPU'yu doğrulamıyor veya CUDA hatası sürüyorsa burada dur. Uzun CPU/GPU karışık koşuyu başlatma; servis/GPU sorunu giderilip kısa istek tekrar doğrulanmalı.

## B. Eşleşmiş benchmark'ı çalıştır

GPU geçiş kapısı tamamlandıktan sonra repo kökünde tek komutla iki koşulu aynı manifest üzerinde başlat:

```bash
python scripts/benchmark_juliet_java.py \
  --split dev \
  --per-group 3 \
  --condition both \
  --output-dir reports
```

- [ ] Başlangıç envanterinde `generated_cases=282`, `groups_in_selected_split=47` ve aynı manifestte `141 vulnerable / 141 safe` olduğunu doğrula.
- [ ] Çalışma sırasında GPU kullanımını ve benchmark sürecini izle; model koşarken CPU-only veya CUDA hata durumuna düşerse durdur ve sonuç raporu varmış gibi değerlendirme.
- [ ] No-RAG ve RAG raporlarının ikisinin de tamamlanmasını bekle. Yalnız biri biterse karşılaştırma tamamlanmış sayılmaz.
- [ ] İki raporda model, dataset SHA, `manifest_sha256`, split, config hash ve errors alanlarını kontrol et. Aynı run içindeki iki koşul aynı manifest/config/model kullanmalı; `errors` sıfır olmalı.

## C. Sonuçları karşılaştır ve kararı kaydet

- [ ] Tamamlanan aynı-run raporlarını çift olarak doğrula ve grup bazında özet çıkar:

```bash
python scripts/compare_juliet_reports.py \
  reports/<run>_no-rag.json \
  reports/<run>_rag.json
```

  Araç; koşul adlarını, model/dataset/manifest/config hash eşleşmesini, case ID ve template gruplarını, errors alanlarını doğrular; global ve template-grup TP/FP/FN/safe-file-FP farklarıyla değişen vakaları JSON verir.
- [ ] TP, FP, FN, precision, recall, F1, safe-file FP, süre, prompt tokenı ve context karakterlerini yan yana çıkar.
- [ ] Yalnız toplam skora bakma: 47 template grubunun her birinde hangi kararların değiştiğini ve hata türlerini incele.
- [ ] Bu Juliet koşusunu aynı sentetik veri ailesindeki bir geliştirme ölçümü olarak raporla. 282 dosyayı 282 bağımsız proje veya yeni dış doğrulama diye sunma.
- [ ] Önceki 94-vaka Juliet dev sonucu ile birlikte yorumla. Juliet holdout'u tuning amacıyla kullanma.
- [ ] Ölçüm sonucu ne olursa olsun bu koşudan sonra retrieval default'unu otomatik değiştirme. RAG kalitesi için karar değişikliği gösteren vakalar, insan etiketi veya başka bağımsız kanıtla incelenmeli.
- [ ] Tarih, komut, model, GPU durumu, manifest/config hash'leri, iki rapor yolu, metrikler, hata/uyarılar ve sınırlamaları `WORK_LOG.md`'ye ekle.

## Mevcut durum

- [x] 282 vakalık `dev`, `per-group=3` manifesti hazırlandı; 47 grup ve 141/141 dengeli etiket doğrulandı. Bu manifest yerel ve ignored `reports/` altındadır.
- [x] İlk büyük koşu kullanıcı duraklatmasıyla 424/1074 parçadayken kesildi; ikinci koşu CUDA hatasıyla 1/1074 parçadayken durduruldu. İkisinde de geçerli metrik raporu oluşmadı.
- [ ] Ollama GPU offload'ını düzelt ve doğrula. **Güncel bulgu:** Kullanıcı `sudo systemctl restart ollama` sonrasında kısa istekte `OK` aldı, ancak `ollama ps` `100% CPU`, `nvidia-smi` 15 MiB model GPU belleği gösteriyor. Yeni Ollama günlüğünde CUDA discovery runner'ı çöktüğü için `GPULayers=[]` ve CPU fallback var; eski runner için Xid 31 kaydı duruyor. Servis restart yeterli olmadı.
- [ ] Aynı koşuyu no-RAG + RAG birlikte tamamla.
- [ ] Tam raporları analiz et ve çalışma kaydına ekle.

**Kullanıcı terminalinde gereken adım:** Açık işleri kaydedip Ubuntu'yu `sudo reboot` ile yeniden başlat. Sistem açılınca kısa Qwen isteği ve `ollama ps`/`nvidia-smi` kontrollerini tekrarla. Hâlâ CPU fallback varsa benchmark'ı başlatma; GPU sürücüsü/Ollama CUDA teşhisini sürdür.
