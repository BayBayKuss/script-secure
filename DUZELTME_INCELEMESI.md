# 18 düzeltme önerisinin incelemesi

27 Aralık 2026'da WSL'de `qwen2.5-coder:7b` ve `bge-m3:latest` ile RAG ve statik ipuçları açıkken üretilen önerileri inceledik. **En önemli sonuç** — Doğru bir bulgu hatalı bir düzeltme önerebiliyor. Ürünlerde sıralama ve faturalarda sahiplik kontrolü buna iki örnek.

İlk altı satır [etiketsiz demodaki](demo/shop_api.py) tüm önerileri, kalan 12 satır nötr dosya adlarıyla çalışan `dev` kümesinden seçilen örnekleri gösterir. Bu örneklemden modelin genel başarısı hesaplanamaz.

**Değerlendirme ölçütü** — Öneri, gösterilen kodda hedef riski gideriyor mu ve geçerli girdilerle mevcut işlevi sürdürüyor mu? Dosya adında `holdout` geçen örnekler de `benchmark/splits.json` içinde `dev` olarak atanmıştır. İlk iki satırı geçici SQLite tablolarıyla sınadık. Diğer satırlar kaynak kodu incelemesine dayanır. Tam uygulamaları çalıştırmadık.

| Kaynak ve satır | Modelin önerisi | Açığı kapatır mı? | Davranışa etkisi ve karar |
|---|---|---|---|
| [Demo 32](demo/shop_api.py#L32) | `ORDER BY ?` kullan | Kısmen | Mevcut çağrıda bir parametre eksik. İkincisi bağlansa bile sıralama bozulur. İzinli sütunu sabit bir eşlemeden seç. |
| [Demo 43](demo/shop_api.py#L43) | `row['user_id']` ile oturumu karşılaştır | Hayır | Sorgu sadece `pdf_name` döndürüyor. Alan okununca `IndexError` oluşuyor. Sahipliği oturumdaki kullanıcıyla sorguda sınırla. |
| [Demo 46](demo/shop_api.py#L46) | PDF için `basename` kullan | Kısmen | Veritabanındaki yolun dışarıdan değiştirilebildiği gösterilmemiş. Alt klasör bilgisi kaybolur. Gerçek yolun izinli dizinde kaldığını doğrula. |
| [Demo 65](demo/shop_api.py#L65) | `ping` için kabuksuz argüman listesi kullan | Evet, kabuk için | Normal adreslerde çağrı korunur. Seçenek olarak yorumlanabilecek girdileri de reddet. |
| [Demo 74](demo/shop_api.py#L74) | Yönetici kontrolü ekle | Yanlış alarm | Aynı kontrol zaten var. Tekrarı gereksiz. Satır 76'daki YAML yükleyicisi için ayrıca `safe_load` ve veri biçimi kontrolü gerekir. |
| [Demo 87](demo/shop_api.py#L87) | URL'yi doğrula ve temizle | Yetersiz | Hedef ve yönlendirme kuralları belirsiz. Model SSRF'yi CWE-502 diye etiketlemiş. Hedef politikasını CWE-918 kapsamında tanımla. |
| [C# 2](benchmark/src/csharp/holdout_v3/holdout_v3_cwe79_csharp_vuln.cs#L2) | `name` için `HtmlEncoder` kullan | Evet | HTML metnindeki özel karakterler doğru görünür. Sadece değişkeni kodla. |
| [C# 2](benchmark/src/csharp/holdout_v3/holdout_v3_cwe78_csharp_vuln.cs#L2) | `ProcessStartInfo.ArgumentList` ve girdi kontrolü | Koşullu | `cmd.exe /c` kalırsa yeterli olmaz. `ping` doğrudan çalışmalı ve adres doğrulanmalı. |
| [Go 4](benchmark/src/go/holdout_v3/holdout_v3_cwe79_go_safe.go#L4) | `name` değerini önceden HTML kodla | Belirsiz | İçe aktarılan paket görünmüyor. [`html/template`](https://pkg.go.dev/html/template) kullanılıyorsa ikinci kodlama metni bozar. |
| [Go 3](benchmark/src/go/holdout_v5/holdout_v5_cwe639_go_vuln.go#L3) | Faturayı döndürmeden sahibi kontrol et | Evet | `OwnerID` zaten okunuyor. Kimliği doğrulanmış `userID` ile eşleşmeyen kaydı reddet. |
| [Go 2](benchmark/src/go/holdout_v3/holdout_v3_cwe89_go_vuln.go#L2) | E-postayı sorguya parametreyle bağla | Evet | Sürücünün desteklediği yer tutucuyu seç ve değeri `db.Query` çağrısına ilet. Geçerli sorgu korunur. |
| [Java 3](benchmark/src/java/sql_dev_safe.java#L3) | Hazırlanmış sorguya geç | Yanlış alarm | [`JdbcTemplate.query`](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/jdbc/core/JdbcTemplate.html) zaten `?` ile e-postayı bağlıyor. Değişiklik gereksiz. |
| [Java 4](benchmark/src/java/holdout_v5/holdout_v5_cwe78_java_vuln.java#L4) | `ProcessBuilder` ve ayrı argümanlar kullan | Evet, kabuk için | `nslookup` doğrudan çağrılır ve hedef doğrulanırsa normal sorgu korunur. `sh -c` kaldırılmalı. |
| [JavaScript 2](benchmark/src/javascript/idor_holdout_vuln.js#L2) | `findOne` içine `_id` ve `userId` koy | ORM’ye bağlı | [Sequelize](https://sequelize.org/docs/v6/core-concepts/model-querying-finders/) kullanılıyorsa doğrudan alanlar filtre oluşturmaz. İki koşulu `where` içinde, gerçek sütun adlarıyla belirt. |
| [PHP 4](benchmark/src/php/holdout_v5/holdout_v5_cwe22_php_vuln.php#L4) | `realpath()` ile sınırı kontrol et | Koşullu | Çözümleme hatasında dur. Gerçek kök ve hedefi dizin ayracı sınırıyla karşılaştır. Yalnız yolu çözmek yetmez. |
| [Ruby 3](benchmark/src/ruby/holdout_v3/holdout_v3_cwe22_ruby_safe.rb#L3) | `realpath` yerine `File.join` kullan | Hayır | Mevcut dizin kontrolünü zayıflatır. Ayrıca [`send_file`](https://api.rubyonrails.org/classes/ActionController/DataStreaming.html) içerik yerine doğrulanmış dosya yolunu bekler. |
| [Ruby 3](benchmark/src/ruby/holdout_v3/holdout_v3_cwe22_ruby_vuln.rb#L3) | Dosya adındaki özel karakterleri sil | Kısmen | Nokta da silindiğinden `rapor.pdf` bozulur. Geçersiz adı reddet ve izinli dosya yolunu doğrula. |
| [TypeScript 2](benchmark/src/typescript/holdout_v3/holdout_v3_cwe639_typescript_vuln.ts#L2) | `findByPk` çağrısına `where` ekle | Hayır, Sequelize v6’da | [v6 uygulaması](https://raw.githubusercontent.com/sequelize/sequelize/v6/src/model.js) ek `where` koşulunu desteklemiyor. `findOne` ile kimlik ve sahipliği birlikte sorgula. Oturumu da doğrula. |

## Tekrarlanabilir iki kontrol

`python scripts/check_demo_fixes.py` komutu yalnızca bellekteki örnek veriyi kullanır. Windows ve WSL'de gözlenen sonuçlar aşağıdadır.

- `ORDER BY ?` mevcut tek parametreyle `ProgrammingError` verdi. İkinci değer olarak `price` bağlanınca kimlikler `1, 2, 3` geldi. Sabit `price` sütunuyla doğru sıra `2, 3, 1` oldu. Eşit sıralama anahtarlarında ilk sıranın garantisi yoktur.
- Fatura sorgusuna `AND user_id = ?` eklendiğinde yalnızca sahibi kaydı alabildi. Başka kullanıcı ve var olmayan fatura için kayıt dönmedi.

## İnceleme dayanakları

Sorgularda [SQL parametreleri ve sabit sütun seçimi](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) ile [nesne düzeyinde yetkilendirme](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) ayrı ayrı kontrol edildi. Sistem çağrıları ve çıktı üretimi için [komut argümanları](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html), [dosya yolu sınırları](https://cwe.mitre.org/data/definitions/22.html) ve [bağlama göre HTML kodlama](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) esas alındı. Demodaki ek kontroller [YAML yükleme](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) ve [SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) rehberlerine dayanır.

Yerel inceleme kayıtları `scan_shop_api.py_20261227-155721.json` ve `bench_qwen2.5-coder-7b_rag-hints_20261227-160653.json` dosyalarıdır. Kaynak satırları tablodan erişilebilir. Raporlar teslim arşivine dahil değildir.
