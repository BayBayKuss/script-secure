"""Fixed, general fix guidance per weakness, shown alongside the model's own suggestion.

The text depends only on the CWE, not on the scanned code, so it can be reviewed once and never varies.
"""
from __future__ import annotations

import re

from .cwe_groups import same_family

_CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.I)

GUIDANCE: dict[str, dict[str, str]] = {
    "CWE-22": {
        "en": (
            "Resolve the real canonical path of both the base directory and target file, stop if resolution fails, "
            "and verify the target stays inside the base directory using a path-separator boundary (or "
            "`Path.is_relative_to`). Checking only a string prefix without a trailing separator, relying on string "
            "filtering of `../`, or calling `realpath` without a containment check can still allow traversal."
        ),
        "tr": (
            "Hem temel dizinin hem hedef dosyanın gerçek (kanonik) yolunu çözün, çözümleme başarısız olursa işlemi "
            "durdurun ve hedefin temel dizin içinde kaldığını dizin ayracı sınırıyla (veya `Path.is_relative_to` ile) "
            "doğrulayın. Sonunda dizin ayracı olmadan önek karşılaştırmak, yalnızca `../` metnini temizlemek ya da "
            "`realpath` sonrası sınır kontrolü yapmamak dizin aşımını engellemez."
        ),
    },
    "CWE-78": {
        "en": (
            "Invoke the executable directly with an argument array without a shell (`shell=False`, no `sh -c` or "
            "`cmd.exe /c`), and validate untrusted inputs against a strict allow-list. Even without a shell, "
            "untrusted values starting with `-` can inject command options unless you reject leading dashes or pass "
            "`--` when the target program supports it."
        ),
        "tr": (
            "Programı kabuk kullanmadan ayrı argüman listesiyle doğrudan çalıştırın (`shell=False`, `sh -c` veya "
            "`cmd.exe /c` olmadan) ve güvenilmeyen girdileri sıkı bir izin listesiyle doğrulayın. Kabuk olmasa bile "
            "`-` ile başlayan girdiler komut seçeneği enjekte edebilir; başındaki `-` karakterini reddedin veya hedef "
            "program destekliyorsa `--` ayracı kullanın."
        ),
    },
    "CWE-79": {
        "en": (
            "Use an auto-escaping template engine or apply context-appropriate output encoding (HTML text, attribute, "
            "JavaScript, or URL) at render time rather than encoding on input. Avoid blacklisting `<script>` tags or "
            "using HTML-only escaping inside `href`/`src` URLs (validate `http`/`https` schemes) or raw script "
            "blocks, and do not double-encode values already escaped by the template engine."
        ),
        "tr": (
            "Girdiyi kaydederken değiştirmek yerine, çıktı üretirken otomatik kaçış yapan bir şablon motoru veya "
            "bağlama uygun kodlama (HTML metni, öznitelik, JavaScript veya URL) kullanın. Yalnızca `<script>` "
            "etiketini engellemek ya da `href`/`src` URL'lerinde (`http`/`https` şemasını doğrulamadan) ve ham betik "
            "bloklarında sade HTML kodlaması yapmak yetersizdir; şablon motorunun zaten kaçış uyguladığı değerleri "
            "ikinci kez kodlamayın."
        ),
    },
    "CWE-89": {
        "en": (
            "Bind all untrusted data values with parameterized queries / prepared statements instead of string "
            "concatenation or interpolation. SQL identifiers and keywords such as table names, `ORDER BY` columns, "
            "or sort directions cannot be bound as parameters (`ORDER BY ?` binds a string literal and breaks "
            "sorting), so map them through a fixed allow-list."
        ),
        "tr": (
            "Güvenilmeyen tüm veri değerlerini metin birleştirme yerine parametreli sorgularla (prepared statements) "
            "bağlayın. Tablo adları, `ORDER BY` sütunları veya sıralama yönü gibi SQL tanımlayıcıları parametre "
            "olarak bağlanamaz (`ORDER BY ?` sabit metin bağlar ve sıralamayı bozar); bunları sabit bir izin "
            "listesinden seçin."
        ),
    },
    "CWE-639": {
        "en": (
            "Enforce object ownership or tenant isolation using the authenticated user/tenant ID from the server-side "
            "session directly in the query (e.g., `WHERE id = ? AND user_id = ?` or ORM `findOne` with both "
            "conditions). Do not trust a caller-supplied owner ID from request parameters, and ensure any post-query "
            "ownership check reads a column actually selected by the query."
        ),
        "tr": (
            "Nesne sahipliğini veya kiracı izolasyonunu, istemci girdisinden değil sunucu tarafındaki oturumdan "
            "alınan kullanıcı/kiracı kimliğiyle doğrudan sorguda zorunlu kılın (ör. `WHERE id = ? AND user_id = ?` "
            "veya iki koşulu birlikte alan `findOne`). İstek parametrelerinden gelen kullanıcı kimliğine güvenmeyin "
            "ve sorgu sonrası kontrol yapılıyorsa ilgili sahiplik alanının gerçekten sorguda çekildiğinden emin olun."
        ),
    },
    "CWE-502": {
        "en": (
            "Avoid native object deserialization (`pickle`, `yaml.load`, Java `ObjectInputStream`, PHP `unserialize`) "
            "on untrusted data; use a safe data-only format like JSON or a safe loader such as `yaml.safe_load`, and "
            "validate the decoded structure against a strict schema. Relying on a blocklist of dangerous classes or "
            "obfuscating client-controlled data does not make unsafe deserializers secure."
        ),
        "tr": (
            "Güvenilmeyen verilerde yerel nesne seri durumdan çıkarma (`pickle`, `yaml.load`, Java "
            "`ObjectInputStream`, PHP `unserialize`) kullanmayın; bunun yerine JSON veya `yaml.safe_load` gibi "
            "yalnızca veri okuyan güvenli bir yükleyici kullanıp sonucu sıkı bir şemaya göre doğrulayın. Tehlikeli "
            "sınıfları kara listeye almak veya veriyi yalnızca gizlemek güvensiz seri durumdan çıkarıcıları güvenli "
            "hale getirmez."
        ),
    },
    "CWE-601": {
        "en": (
            "Restrict redirect targets to a fixed allow-list of internal route keys or relative paths, or parse the "
            "URL and verify both an allowed scheme and an exact host match. Do not rely on `startswith('/')` alone, "
            "which is bypassed by protocol-relative URLs like `//evil.com` or `/\\evil.com`, or on a hostname prefix "
            "check."
        ),
        "tr": (
            "Yönlendirme hedeflerini sabit bir rota anahtarı izin listesiyle sınırlayın ya da URL'yi ayrıştırıp hem "
            "izinli şemayı hem tam alan adı eşleşmesini doğrulayın. Tek başına `startswith('/')` kontrolü "
            "`//evil.com` veya `/\\evil.com` gibi protokol-göreli adreslerle, alan adı önek kontrolü ise "
            "`trusted.com.evil.com` gibi adreslerle aşılabilir."
        ),
    },
    "CWE-611": {
        "en": (
            "Disable DTD processing and external general/parameter entities on the XML parser itself (e.g., "
            "`disallow-doctype-decl`, `defusedxml`, or `DtdProcessing.Prohibit` with `XmlResolver = null`). "
            "Regex-stripping `<!ENTITY` or disabling only one entity feature while leaving DTDs or XInclude enabled "
            "is easily bypassed."
        ),
        "tr": (
            "XML ayrıştırıcısının kendi ayarlarıyla DTD işlemeyi ve dış genel/parametre varlıklarını tamamen kapatın "
            "(ör. `disallow-doctype-decl`, `defusedxml` veya `DtdProcessing.Prohibit` ile `XmlResolver = null`). "
            "`<!ENTITY` metnini düzenli ifadeyle silmek ya da DTD ve XInclude açıkken yalnızca tek bir varlık "
            "ayarını kapatmak kolayca aşılabilir."
        ),
    },
    "CWE-798": {
        "en": (
            "Load secrets and API keys from a secret manager or environment variables at runtime, fail startup if a "
            "required secret is missing, and rotate any credential that was committed to source control. Avoid "
            "leaving a hard-coded fallback default (such as `os.getenv('SECRET', 'default')`) that silently activates "
            "in production."
        ),
        "tr": (
            "Parola ve API anahtarlarını çalışma zamanında bir sır yöneticisinden veya ortam değişkenlerinden okuyun, "
            "zorunlu bir değer eksikse uygulamayı başlatmayın ve kaynak koda girmiş anahtarları yenileyin. Üretimde "
            "sessizce devreye girebilecek sabit yedek varsayılanlar (`os.getenv('SECRET', 'default')` gibi) bırakmayın."
        ),
    },
    "CWE-918": {
        "en": (
            "Parse the URL, require an allowed scheme (`https`/`http`) and exact host allow-list match, resolve DNS "
            "and block loopback, link-local, metadata, and private IP ranges before connecting, and disable or "
            "re-validate HTTP redirects. A string prefix check like `url.startswith('https://trusted.com')` is not "
            "enough because it is bypassed by `https://trusted.com.evil.com` or redirects."
        ),
        "tr": (
            "URL'yi ayrıştırıp izinli şemayı (`https`/`http`) ve tam alan adı izin listesini doğrulayın, bağlantı "
            "öncesi DNS çözümlemesiyle loopback, link-local, metadata ve özel IP aralıklarını engelleyin ve HTTP "
            "yönlendirmelerini kapatın (veya her adımda yeniden doğrulayın). `url.startswith('https://trusted.com')` "
            "gibi metin önek kontrolleri `https://trusted.com.evil.com` veya yönlendirmelerle aşılır."
        ),
    },
    "CWE-1321": {
        "en": (
            "Copy only explicitly allow-listed keys during object merges, use `Map` or `Object.create(null)` for "
            "untrusted key-value dictionaries, and reject dangerous keys (`__proto__`, `constructor`, `prototype`). "
            "Blocking only `__proto__` is insufficient because `constructor.prototype` can still pollute the "
            "prototype chain."
        ),
        "tr": (
            "Nesne birleştirirken yalnızca açıkça izin verilen anahtarları kopyalayın, güvenilmeyen anahtar-değer "
            "eşlemeleri için `Map` veya `Object.create(null)` kullanın ve `__proto__`, `constructor`, `prototype` "
            "anahtarlarını reddedin. Yalnızca `__proto__` anahtarını engellemek yetersizdir; `constructor.prototype` "
            "üzerinden prototip kirliliği sürdürülebilir."
        ),
    },
    "CWE-915": {
        "en": (
            "Explicitly allow-list the fields a user is permitted to modify by mapping request input into a dedicated "
            "DTO or picking permitted keys before calling ORM `create`/`update`. Removing a few sensitive fields with "
            "a blocklist (such as deleting `isAdmin`) is fragile because new privileged attributes are exposed by "
            "default."
        ),
        "tr": (
            "ORM `create`/`update` çağrılarından önce istek gövdesini doğrudan iletmek yerine, kullanıcının "
            "değiştirebileceği alanları açık bir izin listesiyle veya özel bir DTO ile seçin. Yalnızca birkaç hassas "
            "alanı kara listeyle çıkarmak (`isAdmin` alanını silmek gibi) yetersizdir; modele eklenen yeni yetkili "
            "alanlar varsayılan olarak açıkta kalır."
        ),
    },
    "CWE-328": {
        "en": (
            "Replace broken hash functions such as MD5 or SHA-1 with SHA-256/SHA-3 for integrity checks, "
            "HMAC-SHA256 for message authentication, or Argon2id/scrypt/bcrypt for passwords. Do not use a fast hash "
            "alone for passwords or concatenate a secret with a plain hash instead of HMAC."
        ),
        "tr": (
            "MD5 veya SHA-1 yerine bütünlük kontrolü için SHA-256/SHA-3, mesaj doğrulaması "
            "için HMAC-SHA256, parolalar için ise Argon2id/scrypt/bcrypt kullanın. Hızlı özet algoritmalarını tek "
            "başına parola saklamak için kullanmayın ve HMAC yerine anahtarı düz özete birleştirmeyin."
        ),
    },
    "CWE-916": {
        "en": (
            "Hash passwords with a dedicated memory-hard or slow password hashing function (Argon2id, scrypt, or "
            "bcrypt) using a unique random salt per password and compare digests in constant time. Plain or salted "
            "fast hashes like MD5, SHA-1, or SHA-256 are too fast to resist offline brute-force cracking."
        ),
        "tr": (
            "Parolaları her parola için benzersiz rastgele tuzla birlikte Argon2id, scrypt veya bcrypt gibi yavaş ve "
            "bellek yoğun bir parola özetleme algoritmasıyla saklayın ve sabit zamanlı karşılaştırma yapın. "
            "Tuzlanmış bile olsa MD5, SHA-1 veya SHA-256 gibi hızlı özetler çevrimdışı kaba kuvvet saldırılarına "
            "karşı yetersizdir."
        ),
    },
    "CWE-338": {
        "en": (
            "Use a cryptographically secure random generator (`secrets`, `crypto.randomBytes`, `SecureRandom`, "
            "`crypto/rand`) for tokens, session IDs, keys, nonces, and password resets. Non-cryptographic generators "
            "such as `random`, `Math.random()`, or `java.util.Random`—even when seeded with the current time—are "
            "predictable."
        ),
        "tr": (
            "Belirteçler, oturum kimlikleri, anahtarlar, nonce değerleri ve parola sıfırlama kodları için "
            "kriptografik olarak güvenli rastgele üreteç (`secrets`, `crypto.randomBytes`, `SecureRandom`, "
            "`crypto/rand`) kullanın. `random`, `Math.random()` veya `java.util.Random` gibi üreteçler zaman "
            "damgasıyla tohumlansa bile tahmin edilebilir."
        ),
    },
    "CWE-347": {
        "en": (
            "Always verify signatures against a trusted server-side key and enforce an explicit allow-list of "
            "expected algorithms (e.g., `algorithms=['RS256']`) before reading token claims or webhook payloads. Do "
            "not use unverified decoding (`verify=False`) or trust the `alg` or `kid` header from an untrusted token."
        ),
        "tr": (
            "Belirteç alanlarını veya webhook yüklerini kullanmadan önce imzayı sunucu tarafındaki güvenilir "
            "anahtarla ve açıkça izin verilen algoritmalar listesiyle (ör. `algorithms=['RS256']`) doğrulayın. "
            "Doğrulamasız çözümleme (`verify=False`) yapmayın ve gelen belirteçteki `alg` veya `kid` başlıklarına "
            "güvenmeyin."
        ),
    },
    "CWE-295": {
        "en": (
            "Keep TLS certificate chain and hostname verification enabled, and trust internal or self-signed services "
            "by configuring their specific CA bundle or certificate instead of disabling validation. Avoid "
            "`verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, or custom trust-all "
            "verifiers, which expose connections to man-in-the-middle attacks."
        ),
        "tr": (
            "TLS sertifika zinciri ve alan adı doğrulamasını açık tutun; şirket içi veya kendinden imzalı servisler "
            "için doğrulamayı kapatmak yerine yalnızca ilgili CA paketini veya sertifikayı güvenilir olarak "
            "tanımlayın. `verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0` veya tüm "
            "sertifikaları kabul eden doğrulayıcılar bağlantıyı ortadaki adam saldırılarına açar."
        ),
    },
    "CWE-352": {
        "en": (
            "Protect state-changing cookie-authenticated endpoints with framework CSRF tokens (synchronizer token or "
            "signed double-submit) alongside `SameSite=Lax`/`Strict` cookies, and keep `GET` endpoints read-only. "
            "Relying solely on `Content-Type` checks or custom headers without proper CORS/CSRF enforcement, or "
            "mutating state on `GET`, still leaves requests vulnerable."
        ),
        "tr": (
            "Çerezle kimlik doğrulanan ve durum değiştiren uç noktaları `SameSite=Lax`/`Strict` çerezleriyle birlikte "
            "çerçevenin CSRF belirteçleriyle (synchronizer token veya imzalı double-submit) koruyun ve `GET` "
            "isteklerini yalnızca okuma amaçlı tutun. Yalnızca `Content-Type` kontrolüne güvenmek veya `GET` üzerinde "
            "durum değiştirmek CSRF riskini ortadan kaldırmaz."
        ),
    },
    "CWE-434": {
        "en": (
            "Validate uploaded files by an allow-list of extensions and actual file content (magic bytes or "
            "re-encoding), store them outside the web root with generated random filenames, and serve them with "
            "`Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. Checking only the request "
            "`Content-Type` header or a blocklist of extensions like `.php` is easily bypassed."
        ),
        "tr": (
            "Yüklenen dosyaları izinli uzantı listesi ve gerçek dosya içeriğiyle (sihirli baytlar veya yeniden "
            "kodlama) doğrulayın, rastgele dosya adlarıyla web kök dizini dışında saklayın ve `Content-Disposition: "
            "attachment` ile `X-Content-Type-Options: nosniff` başlıklarıyla sunun. Yalnızca istemcinin gönderdiği "
            "`Content-Type` başlığını kontrol etmek ya da `.php` gibi uzantıları kara listeye almak kolayca aşılır."
        ),
    },
    "CWE-95": {
        "en": (
            "Remove dynamic code, expression, or template evaluation (`eval`, `exec`, `new Function`, compiling "
            "untrusted template strings) and replace it with structured parsing (`json.loads`, `ast.literal_eval`) "
            "or a fixed operation dispatch table. Filtering keywords or characters before `eval` or passing untrusted "
            "text as a template source instead of template data is routinely bypassed."
        ),
        "tr": (
            "Güvenilmeyen girdilerle dinamik kod, ifade veya şablon değerlendirmesini (`eval`, `exec`, `new Function`, "
            "şablon metnini kullanıcı girdisinden derleme) kaldırın; bunun yerine yapısal ayrıştırma (`json.loads`, "
            "`ast.literal_eval`) veya sabit bir işlem eşleme tablosu kullanın. `eval` öncesi anahtar kelime "
            "filtrelemek ya da kullanıcı metnini şablon verisi yerine şablon kaynağı olarak geçirmek kolayca aşılır."
        ),
    },
}


# Same scoring family, but the family's text would be wrong or off-topic advice for them.
NO_FALLBACK = {"CWE-326", "CWE-327", "CWE-261", "CWE-943", "CWE-287", "CWE-288", "CWE-290", "CWE-303",
               "CWE-306", "CWE-345", "CWE-913", "CWE-1390"}


def _normalize_cwe(cwe: str | int | None) -> str:
    if cwe is None:
        return ""
    text = str(cwe).strip()
    if not text:
        return ""
    match = _CWE_RE.search(text)
    if match:
        return f"CWE-{int(match.group(1))}"
    return f"CWE-{int(text)}" if text.isdigit() else ""


def guidance(cwe: str | int | None, language: str = "en") -> str:
    """Return short general fix guidance for a CWE (preferring an exact entry, then same family), or ''."""
    normalized = _normalize_cwe(cwe)
    if not normalized:
        return ""
    entry = GUIDANCE.get(normalized)
    if entry is None and normalized not in NO_FALLBACK:
        for key, candidate in GUIDANCE.items():
            if same_family(normalized, key):
                entry = candidate
                break
    if entry is None:
        return ""
    lang = (language or "en").strip().lower()
    if lang.startswith("tr"):
        return entry["tr"]
    return entry["en"]
