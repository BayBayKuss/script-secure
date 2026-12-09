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
- [x] Ubuntu yeniden başlatıldı; kısa `qwen2.5-coder:7b` isteği `OK` döndürdü.
- [x] `ollama ps` modelin `100% GPU` kullandığını doğruladı (Qwen, context 8192).
- [x] `nvidia-smi` model çalışırken yaklaşık 4.8 GiB GPU belleği kullanımını doğruladı. Benchmark sırasında da Qwen GPU'da çalıştı; CUDA/HTTP hatası veya rapor `errors` alanında hata yok.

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

- [x] Başlangıç envanteri: `generated_cases=282`, `groups_in_selected_split=47`, `141 vulnerable / 141 safe`.
- [x] Benchmark sırasında GPU ve süreç izlendi; koşu tamamlandı, iki rapor da yazıldı.
- [x] No-RAG ve RAG raporlarının ikisi de tam; her ikisinde `errors=[]`.
- [x] Model, embedding modeli, dataset SHA, manifest SHA, split assignment SHA, split, config SHA ve dosya sayısı eşleşti.

## C. Sonuçları karşılaştır ve kararı kaydet

- [x] Tamamlanan aynı-run raporlarını çift olarak doğrula ve grup bazında özet çıkar:

```bash
python scripts/compare_juliet_reports.py \
  reports/<run>_no-rag.json \
  reports/<run>_rag.json
```

  Araç; koşul adlarını, model/dataset/manifest/config hash eşleşmesini, case ID ve template gruplarını, errors alanlarını doğrular; global ve template-grup TP/FP/FN/safe-file-FP farklarıyla değişen vakaları JSON verir.
- [x] TP, FP, FN, precision, recall, F1, safe-file FP, süre, prompt tokenı ve context karakterleri karşılaştırıldı.
- [x] 47 template grubu incelendi: metrikler 6 grupta değişti (5 grupta FP azaldı, 1 grupta bir FP arttı; net -8); diğer 41 grubun TP/FP/FN/safe-file-FP değerleri aynı. 58 vakada bulgu imzası değişti; bunun 46'sında FP/FN/TP vaka sayısı aynı kalıp satır/kod imzası farklıydı.
- [x] Sonuç aynı sentetik Juliet ailesinde geliştirme ölçümü olarak yorumlandı; 282 dosya bağımsız proje sayılmadı. Önceki 94-vaka dev ölçümü ve Juliet holdout sınırı çalışma kaydında belirtildi.
- [x] Juliet holdout tuning için kullanılmadı; retrieval default'u değiştirilmedi.
- [x] Tarih, komut, model/GPU gözlemi, hash'ler, rapor yolları, metrikler ve sınırlamalar `WORK_LOG.md`'ye eklendi.

## Tamamlanan koşu

- Run: `juliet_java_cwe89_dev_3pergroup_20261209-141121`; model `qwen2.5-coder:7b`, embedding `bge-m3:latest`.
- Manifest SHA-256: `04a9bef0bc0f0d4311018e87caccb508b79cb6c61c150e8942533bc24705b6fd`; config SHA-256: `779eafb929a028c55989070d9425d76a84f1e9108a4065ab61cbd6169af8a921`.
- No-RAG: TP/FP/FN `141/398/0`, precision `0.2616`, recall `1.0`, F1 `0.4147`, 141/141 safe dosyada FP, 3,783.7 sn, 2,207,005 prompt tokenı, context `0` karakter.
- RAG: TP/FP/FN `141/390/0`, precision `0.2655`, recall `1.0`, F1 `0.4196`, 141/141 safe dosyada FP, 4,085.0 sn (retrieval 49.5 sn; LLM 4,032.6 sn), 2,652,552 prompt tokenı, 2,214,775 context karakteri.
- Eşleşmiş fark: TP/FN ve safe-file FP aynı; FP `-8`, F1 `+0.0049`. Toplam süre RAG'da yaklaşık `%8` daha uzun. Sonuç küçük metrik farkıdır; safe dosyalardaki yaygın yanlış alarm sorununu çözmedi.
- Her iki raporda 282 dosya, 47 template grubu, aynı data/config/manifest hash'leri ve boş errors listesi var. Ham raporlar `.gitignore` kapsamındaki `reports/` altında tutulur, Git/ZIP'e girmez.
- [x] Root-cause the 12 targeted safe-file alarms: the SQL string was concatenated, but its local value was assigned a trusted literal; masking dead branches alone did not change model decisions.
- [x] Implement conservative Java literal-branch masking plus a method-local constant-flow annotation. Preserve newline count and finding line positions; leave unknown conditions and non-constant or multiply assigned values unchanged.
- [x] Run focused unit tests for literal conditions, comments and strings, line preservation, unknown paths, and constant-flow eligibility (7 tests passed).
- [x] Run the targeted RAG check on 12 safe and 7 positive cases. Branch-only candidate: 7/7 TP retained, 12/12 safe alarms remained. Final constant-flow candidate: 7/7 TP retained, safe alarms 12/12 → 11/12 and findings 30 → 24.
- [x] Since the targeted candidate improved without losing a positive case, run a full 282-case RAG-only Juliet dev validation. After tightening annotation eligibility to declared local values used by the sink statement, rerun the full scan on that final code; do not run no-RAG and do not use holdout.
- [x] Verify the previous and new manifests match on every case ID, label, template group, variant, source member, and source/generated hash; dataset, split assignment, and config hashes also match.
- [x] Record full results in `RAG_IMPROVEMENT_REPORT.md` and `WORK_LOG.md`; keep benchmark traces/reports ignored and out of the delivery archive.
- [x] Rebuild and validate `rag.zip` after the implementation and documentation changes.

### Completed result

The previous RAG baseline was TP/FP/FN `141/390/0`, F1 `0.4196`, and 141/141 safe-file alarms. The final constant-flow RAG candidate was `141/176/0`, F1 `0.6157`, and 120/141 safe-file alarms. It preserved all 141 positive files, removed 21 safe-file alarms, and introduced no new safe-file alarms. The scanner folded 940 literal dead branches and added 180 constant-flow notes. This is a Java/Juliet dev-set improvement only; 120 safe files still alarm and the holdout remains untouched. The final RAG run took 2,877.7 seconds with no errors.
