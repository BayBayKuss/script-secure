"""Lightweight regex detector for security-sensitive APIs ("sinks").

Hints are NOT findings. They point the retriever and the LLM at lines that call risky APIs; the LLM
decides whether attacker-controlled data really reaches them. Every pattern is linear (no nested
quantifiers) so the scanner itself is not exposed to ReDoS on hostile input.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .languages import family


@dataclass(frozen=True)
class Hint:
    line: int
    cwe: str
    rule: str
    message: str
    code: str


@dataclass(frozen=True)
class Rule:
    id: str
    langs: tuple[str, ...]
    cwe: str
    pattern: re.Pattern
    message: str
    require: re.Pattern | None = None


def _r(rule_id: str, langs: str, cwe: str, pattern: str, message: str, require: str | None = None,
       flags: int = 0) -> Rule:
    return Rule(rule_id, tuple(langs.split()), cwe, re.compile(pattern, flags), message,
                re.compile(require, re.I) if require else None)


SECRETISH = r"token|otp|passw|secret|reset|session|nonce|salt|api_?key|verif|code\b|key\b"
ALL = "python javascript php java csharp go ruby"

RULES: list[Rule] = [
    # ---------------------------------------------------------------- Python
    _r("py-sql-format", "python", "CWE-89",
       r"""\.(execute|executemany|executescript|raw|extra)\s*\(\s*(f["']|("[^"]*"|'[^']*')\s*(%|\+|\.format))""",
       "SQL statement built with string formatting"),
    _r("py-sql-text", "python", "CWE-89",
       r"""\bf"[^"]*\b(?i:select|insert\s+into|update|delete\s+from|order\s+by|where)\b[^"]*\{|\bf'[^']*\b(?i:select|insert\s+into|update|delete\s+from|order\s+by|where)\b[^']*\{|"(?i:select|insert|update|delete)\b[^"]*"\s*(\+|%)\s*[\w(]|'(?i:select|insert|update|delete)\b[^']*'\s*(\+|%)\s*[\w(]""",
       "SQL text combined with a variable"),
    _r("py-os-system", "python", "CWE-78", r"\bos\.(system|popen)\s*\(", "OS command executed through a shell"),
    _r("py-shell-true", "python", "CWE-78", r"shell\s*=\s*True", "subprocess call with shell=True"),
    _r("py-eval", "python", "CWE-95", r"(?<![\w.])(eval|exec)\s*\(", "dynamic code evaluation"),
    _r("py-ssti", "python", "CWE-1336",
       r"\brender_template_string\s*\(|\b(jinja2\.)?Template\s*\(\s*(request|data|body|user|tpl|template|src)",
       "template rendered from a dynamic string"),
    _r("py-deser", "python", "CWE-502",
       r"\b(pickle|cPickle|dill|marshal)\.loads?\s*\(|\bshelve\.open\s*\(|jsonpickle\.decode\s*\(",
       "deserialization of untrusted data"),
    _r("py-yaml-load", "python", "CWE-502",
       r"\byaml\.(load|load_all|unsafe_load|full_load)\s*\((?![^)]*Safe)", "YAML loaded without SafeLoader"),
    _r("py-path", "python", "CWE-22",
       r"\b(open|send_file|send_from_directory|FileResponse|os\.remove|os\.unlink)\s*\([^)]*(request\.|filename|file_name|path|name\b)",
       "file system access with a dynamic path"),
    _r("py-path-join", "python", "CWE-22", r"os\.path\.join\s*\([^)]*(request\.|filename|name\b)",
       "path built from user-controlled data"),
    _r("py-archive", "python", "CWE-22", r"\.extractall\s*\((?![^)]*filter\s*=)",
       "archive extraction without a member filter"),
    _r("py-ssrf", "python", "CWE-918",
       r"""\b(requests|httpx|session|client)\.(get|post|put|head|patch|request)\s*\(\s*(url|target|uri|endpoint|link|f["']|request\.)|\burlopen\s*\(""",
       "outbound HTTP request to a dynamic URL"),
    _r("py-xxe", "python", "CWE-611",
       r"resolve_entities\s*=\s*True|XMLParser\s*\([^)]*(load_dtd\s*=\s*True|no_network\s*=\s*False)|xml\.dom\.(minidom|pulldom)\.parse|xml\.sax\.(make_parser|parse)",
       "XML parser that may resolve external entities"),
    _r("py-redirect", "python", "CWE-601",
       r"\bredirect\s*\(\s*(request\.|next|url|target|return_to|redirect_to|dest)",
       "redirect to a dynamic location"),
    _r("py-xss", "python", "CWE-79",
       r"""\bMarkup\s*\(|\|\s*safe\b|\bmark_safe\s*\(|\bmake_response\s*\(\s*f["']|return\s+f["']\s*<|HTMLResponse\s*\(\s*f["']""",
       "HTML built without escaping"),
    _r("py-weak-hash", "python", "CWE-328", r"""hashlib\.(md5|sha1)\s*\(|hashlib\.new\s*\(\s*["'](md5|sha1)""",
       "weak hash function"),
    _r("py-random", "python", "CWE-338",
       r"\brandom\.(random|randint|randrange|choice|choices|getrandbits|sample)\s*\(",
       "non-cryptographic PRNG", require=SECRETISH),
    _r("py-tls", "python", "CWE-295", r"verify\s*=\s*False|_create_unverified_context|CERT_NONE",
       "TLS certificate verification disabled"),
    _r("py-jwt", "python", "CWE-347",
       r"""jwt\.decode\s*\([^)]*(verify\s*=\s*False|verify_signature["']?\s*:\s*False|(?i:["']none["']))""",
       "JWT decoded without signature verification"),
    _r("py-debug", "python", "CWE-489", r"\.run\s*\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True",
       "debug mode enabled"),
    _r("py-mass-assign", "python", "CWE-915",
       r"setattr\s*\(\s*\w+\s*,\s*(k|key|field|name|attr)\b|\*\*\s*request\.(json|form|values|get_json\(\))",
       "object attributes set from request data"),
    _r("py-nosql", "python", "CWE-943",
       r"""\.(find|find_one|update_one|delete_one|aggregate|count_documents)\s*\(\s*(request\.|data\b|body\b|payload\b|\{[^}]*:\s*(data|body|payload|request\.\w+)\s*[\[.(])|\$where""",
       "MongoDB query built from request data"),
    _r("py-upload", "python", "CWE-434", r"\.save\s*\([^)]*\.filename", "upload saved with its client-supplied name"),
    _r("py-regex-user", "python", "CWE-1333",
       r"\bre\.(compile|match|search|fullmatch|findall|sub)\s*\(\s*(request\.|pattern\b|user|q\b|query\b)",
       "regular expression built from user input"),

    # ---------------------------------------------------- JavaScript / TypeScript
    _r("js-sql", "javascript", "CWE-89",
       r"""\.(query|execute|raw|run|all|get|prepare|exec)\s*\(\s*(`[^`]*\$\{|("[^"]*"|'[^']*')\s*\+)""",
       "SQL statement built with a template literal / concatenation"),
    _r("js-sql-text", "javascript", "CWE-89",
       r"""`\s*(?i:select|insert\s+into|update|delete\s+from)\b[^`]*\$\{|"(?i:select|insert|update|delete)\b[^"]*"\s*\+\s*\w|'(?i:select|insert|update|delete)\b[^']*'\s*\+\s*\w""",
       "SQL text combined with a variable"),
    _r("js-exec", "javascript", "CWE-78",
       r"""\b(exec|execSync)\s*\(\s*(`|["'][^"']*["']\s*\+|\w+\s*\+|cmd\b|command\b)|\bshell\s*:\s*true|child_process\.exec\s*\(""",
       "OS command executed through a shell"),
    _r("js-eval", "javascript", "CWE-95",
       r"""(?<![\w.])eval\s*\(|new\s+Function\s*\(|\bvm\.run\w*\s*\(|set(Timeout|Interval)\s*\(\s*(`|["'])""",
       "dynamic code evaluation"),
    _r("js-deser", "javascript", "CWE-502",
       r"""\bunserialize\s*\(|require\(\s*["']node-serialize["']\s*\)|\bfuncster\b|\bcryo\.parse\s*\(|\byaml\.load\s*\(""",
       "deserialization of untrusted data"),
    _r("js-path", "javascript", "CWE-22",
       r"\b(readFile|readFileSync|createReadStream|sendFile|download|unlink|unlinkSync|writeFile|writeFileSync|rmSync)\s*\([^)]*req\.(query|params|body)|path\.(join|resolve)\s*\([^)]*req\.(query|params|body)",
       "file system access with a request-controlled path"),
    _r("js-ssrf", "javascript", "CWE-918",
       r"\b(axios(\.(get|post|request))?|fetch|got|needle|https?\.get)\s*\(\s*(req\.|url\b|target|uri\b|link|endpoint|`)",
       "outbound HTTP request to a dynamic URL"),
    _r("js-xss", "javascript", "CWE-79",
       r"""res\.(send|write|end)\s*\(\s*(`[^`]*<[^`]*\$\{|["'][^"']*<[^"']*["']\s*\+)|\.innerHTML\s*=|dangerouslySetInnerHTML|<%-""",
       "HTML response built without escaping"),
    _r("js-nosql", "javascript", "CWE-943",
       r"\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(\s*(req\.(body|query|params)|\{[^}]*:\s*req\.(body|query|params)\.)|\$where",
       "MongoDB query built from request data"),
    _r("js-proto", "javascript", "CWE-1321",
       r"\b(merge|extend|defaultsDeep|deepMerge|assignDeep|mergeWith)\s*\([^)]*req\.(body|query)|__proto__|\[\s*(key|k|prop|attr)\s*\]\s*=[^=]",
       "recursive merge / dynamic property assignment"),
    _r("js-redirect", "javascript", "CWE-601",
       r"res\.redirect\s*\(\s*(\d+\s*,\s*)?(req\.(query|body|params)|url\b|next\b|returnTo|redirect\b|target\b)",
       "redirect to a request-controlled location"),
    _r("js-jwt", "javascript", "CWE-347",
       r"""jwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true""",
       "JWT used without proper verification"),
    _r("js-weak-hash", "javascript", "CWE-328", r"""createHash\s*\(\s*["'](md5|sha1)["']""", "weak hash function"),
    _r("js-random", "javascript", "CWE-338", r"Math\.random\s*\(", "non-cryptographic PRNG",
       require=SECRETISH + r"|\bid\b"),
    _r("js-tls", "javascript", "CWE-295", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED",
       "TLS certificate verification disabled"),
    _r("js-cors", "javascript", "CWE-942",
       r"""\borigin\s*:\s*(true|["']\*["'])|Access-Control-Allow-Origin["']?\s*,\s*(req\.headers\.origin|req\.get\(\s*["']origin)""",
       "permissive CORS policy", flags=re.I),
    _r("js-regex-user", "javascript", "CWE-1333", r"new\s+RegExp\s*\(\s*(req\.|input|pattern|query|q\b|search)",
       "regular expression built from user input"),
    _r("js-xxe", "javascript", "CWE-611", r"noent\s*:\s*true", "XML parser with entity expansion enabled"),
    _r("js-mass-assign", "javascript", "CWE-915",
       r"\.(create|update|findByIdAndUpdate|findOneAndUpdate|updateOne|insertOne|build|set)\s*\((\s*[\w.]+\s*,)?\s*(\{\s*\.\.\.req\.body|req\.body\s*[,)])|Object\.assign\s*\(\s*\w+\s*,\s*req\.body",
       "model created/updated straight from the request body"),

    # ---------------------------------------------------------------- PHP
    _r("php-sql", "php", "CWE-89",
       r"""(mysql_query|mysqli_query|mysqli_multi_query|pg_query|->query|->exec|->prepare|sqlsrv_query)\s*\([^;]*(\$_(GET|POST|REQUEST|COOKIE)|["']\s*\.\s*\$|\{\$|"[^"]*\$\w)""",
       "SQL statement built with request data / concatenation"),
    _r("php-sql-text", "php", "CWE-89",
       r""""(?i:select|insert|update|delete)\b[^";]*"\s*\.\s*\$\w|'(?i:select|insert|update|delete)\b[^';]*'\s*\.\s*\$\w|"(?i:select|insert|update|delete)\b[^"]*\$\w""",
       "SQL text combined with a variable"),
    _r("php-cmd", "php", "CWE-78", r"""\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$\w""",
       "OS command execution"),
    _r("php-eval", "php", "CWE-95", r"\b(eval|assert|create_function)\s*\(", "dynamic code evaluation"),
    _r("php-include", "php", "CWE-98",
       r"""\b(include|require)(_once)?\s*\(?\s*\$|\b(include|require)(_once)?\s*\(?\s*["'][^"']*["']\s*\.\s*\$""",
       "file inclusion with a dynamic path"),
    _r("php-unserialize", "php", "CWE-502", r"\bunserialize\s*\(", "PHP object deserialization"),
    _r("php-xss", "php", "CWE-79",
       r"""\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)|<\?=\s*\$(?![^?]*htmlspecialchars)|\b(echo|print)\b(?![^;]*(htmlspecialchars|htmlentities|json_encode))[^;]*(\.\s*\$\w|"[^"]*\$\w)""",
       "output of a variable without HTML encoding"),
    _r("php-file", "php", "CWE-22",
       r"""\b(file_get_contents|fopen|readfile|file|unlink|copy|rename|file_put_contents)\s*\([^;]*(\$_(GET|POST|REQUEST|COOKIE)|\$\w*(file|path|name)\w*)""",
       "file system access with a dynamic path", flags=re.I),
    _r("php-ssrf", "php", "CWE-918", r"CURLOPT_URL\s*,\s*\$|curl_init\s*\(\s*\$|file_get_contents\s*\(\s*\$\w*(url|uri|link)",
       "outbound request to a dynamic URL", flags=re.I),
    _r("php-upload", "php", "CWE-434", r"move_uploaded_file\s*\(", "file upload handling"),
    _r("php-redirect", "php", "CWE-601", r"""header\s*\(\s*["']Location:\s*["']?\s*\.\s*\$|header\s*\(\s*"Location:\s*\$""",
       "redirect to a dynamic location", flags=re.I),
    _r("php-weak-pass-hash", "php", "CWE-916", r"\b(md5|sha1|crc32)\s*\(\s*\$\w*(pass|pwd)",
       "weak password hashing", flags=re.I),
    _r("php-random", "php", "CWE-338", r"\b(rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\(", "non-cryptographic PRNG",
       require=SECRETISH),
    _r("php-loose-compare", "php", "CWE-697",
       r"""\$\w*(pass|hash|token|secret|sig)\w*(\[[^\]]+\])?\s*==\s*[^=]|[^=!]==\s*\$\w*(pass|hash|token|secret|sig)|[^=!]==\s*\$\w+\[\s*["']\w*(pass|hash|token|secret|sig)|\bstrcmp\s*\(""",
       "loose comparison in a security check", flags=re.I),
    _r("php-xxe", "php", "CWE-611", r"LIBXML_NOENT|LIBXML_DTDLOAD|libxml_disable_entity_loader\s*\(\s*false",
       "XML parser with entity loading enabled"),
    _r("php-extract", "php", "CWE-621", r"\bextract\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)|\bparse_str\s*\(\s*[^,)]+\)",
       "variables created from request data"),
    _r("php-tls", "php", "CWE-295", r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(false|0)", "TLS verification disabled",
       flags=re.I),

    # ------------------------------------------------------------ Java / Kotlin
    _r("java-sql", "java", "CWE-89",
       r"""\.(executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|addBatch|queryForObject|queryForList|query|update)\s*\(\s*("[^"]*"\s*\+|\w+\s*\+|String\.format)""",
       "SQL/JPQL built with string concatenation"),
    _r("java-sql-text", "java", "CWE-89",
       r""""(?i:select|insert\s+into|update|delete\s+from)\b[^"]*"\s*\+\s*\w|String\.format\s*\(\s*"(?i:select|insert|update|delete)""",
       "SQL text combined with a variable"),
    _r("java-exec", "java", "CWE-78", r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(", "OS command execution"),
    _r("java-deser", "java", "CWE-502",
       r"new\s+ObjectInputStream\s*\(|\.readObject\s*\(|\bXMLDecoder\b|new\s+XStream\s*\(|enableDefaultTyping|activateDefaultTyping|JsonTypeInfo\.Id\.CLASS|new\s+Yaml\s*\(\s*\)|SerializationUtils\.deserialize",
       "deserialization of untrusted data"),
    _r("java-xxe", "java", "CWE-611",
       r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|XMLReaderFactory)\.new\w*\s*\(|new\s+(SAXBuilder|SAXReader)\s*\(",
       "XML parser created (check that DTDs / external entities are disabled)"),
    _r("java-path", "java", "CWE-22",
       r"(new\s+(?:[\w$]+\.)*File(InputStream|OutputStream|Reader|Writer)?|Paths\.get|Path\.of|Files\.(readAllBytes|readString|newInputStream|delete|write|copy|lines))\s*\([^;]*(\+|getParameter|getOriginalFilename|[Ff]ile[Nn]ame|[Pp]ath\b|name\b)",
       "file system access with a dynamic path"),
    _r("java-ssrf", "java", "CWE-918",
       r"new\s+URL\s*\(\s*\w|\.(getForObject|getForEntity|postForObject|exchange)\s*\(\s*(target|\w*(?i:url|uri))\b|URI\.create\s*\(\s*(target|\w*(?i:url|uri))\b",
       "outbound request to a dynamic URL"),
    _r("java-xss", "java", "CWE-79",
       r"getWriter\(\)\.(print|println|write|append|printf)\s*\([^;]*(getParameter|\+)|th:utext|<%=\s*request\.getParameter",
       "HTML output without encoding"),
    _r("java-expr", "java", "CWE-917",
       r"SpelExpressionParser|\.parseExpression\s*\(|ScriptEngine\w*.*\.eval\s*\(|Ognl\.getValue|ELProcessor|\.createValueExpression\s*\(|Velocity\.evaluate",
       "expression / script evaluation"),
    _r("java-ldap", "java", "CWE-90", r"""\.search\s*\([^;]*"\s*\+|\((uid|cn|mail|sAMAccountName|member)=\s*"\s*\+""",
       "LDAP filter built with string concatenation"),
    _r("java-xpath", "java", "CWE-643", r"""\.(evaluate|compile)\s*\(\s*("[^"]*"\s*\+|\w+\s*\+)""",
       "XPath expression built with string concatenation", require=r"xpath"),
    _r("java-weak-hash", "java", "CWE-328", r"""MessageDigest\.getInstance\s*\(\s*"(MD5|MD2|SHA-?1)"\s*\)""",
       "weak hash function", flags=re.I),
    _r("java-weak-cipher", "java", "CWE-327", r"""Cipher\.getInstance\s*\(\s*"(DES|DESede|RC2|RC4|Blowfish|AES"|AES/ECB)""",
       "weak cipher / ECB mode"),
    _r("java-random-new", "java", "CWE-338", r"new\s+Random\s*\(",
       "java.util.Random is not cryptographically secure (check what it is used for)"),
    _r("java-random", "java", "CWE-338", r"Math\.random\s*\(|RandomStringUtils\.random",
       "non-cryptographic PRNG", require=SECRETISH),
    _r("java-tls", "java", "CWE-295",
       r"(implements|new)\s+X509TrustManager|checkServerTrusted\s*\([^)]*\)\s*(throws\s+\w+\s*)?\{\s*\}|setHostnameVerifier\s*\(|NoopHostnameVerifier|TrustAllStrategy",
       "certificate / hostname validation weakened"),
    _r("java-redirect", "java", "CWE-601", r"""sendRedirect\s*\([^;]*(getParameter|\+|url\b|Url\b)|"redirect:"\s*\+""",
       "redirect to a dynamic location"),
    _r("java-header", "java", "CWE-113", r"(addHeader|setHeader)\s*\([^,]+,\s*[^;]*getParameter",
       "HTTP header built from request data"),
    _r("java-log", "java", "CWE-117", r"(log|logger|LOG|LOGGER)\.(info|warn|error|debug|trace)\s*\([^;]*getParameter",
       "request data written to logs"),
    _r("java-csrf", "java", "CWE-352", r"csrf\(\)\.disable\(\)|csrf\s*\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)",
       "CSRF protection disabled"),
    _r("java-cors", "java", "CWE-942",
       r"""@CrossOrigin\s*\(\s*("\*"|origins\s*=\s*"\*")|allowedOrigins\s*\(\s*"\*"\s*\)|allowedOriginPatterns\s*\(\s*"\*"\s*\)""",
       "permissive CORS policy"),

    # ---------------------------------------------------------------- C#
    _r("cs-sql", "csharp", "CWE-89",
       r"""new\s+(Sql|MySql|Npgsql|Oracle|SQLite|Sqlite|Odbc|OleDb)Command\s*\(\s*(\$"|@?"[^"]*"\s*\+|\w+\s*\+)|CommandText\s*=\s*(\$"|@?"[^"]*"\s*\+)|\.(FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw)\s*\(\s*(\$"|"[^"]*"\s*\+)|\.(Query|QueryAsync|QueryFirst\w*|Execute|ExecuteAsync)(<[\w.]+>)?\s*\(\s*(\$"|"[^"]*"\s*\+)""",
       "SQL statement built with interpolation / concatenation"),
    _r("cs-sql-text", "csharp", "CWE-89",
       r"""\$@?"(?i:select|insert\s+into|update|delete\s+from)\b[^"]*\{|"(?i:select|insert|update|delete)\b[^"]*"\s*\+\s*\w""",
       "SQL text combined with a variable"),
    _r("cs-process", "csharp", "CWE-78", r"Process\.Start\s*\(|new\s+ProcessStartInfo\s*\(|\.Arguments\s*=",
       "OS process execution"),
    _r("cs-deser", "csharp", "CWE-502",
       r"\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\b|TypeNameHandling\s*=\s*TypeNameHandling\.(All|Objects|Auto|Arrays)|new\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver",
       "unsafe deserialization"),
    _r("cs-xxe", "csharp", "CWE-611",
       r"DtdProcessing\s*=\s*DtdProcessing\.Parse|XmlResolver\s*=\s*new\s+XmlUrlResolver|ProhibitDtd\s*=\s*false",
       "XML parser resolving DTDs / external entities"),
    _r("cs-path", "csharp", "CWE-22",
       r"(File\.(ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|Open|WriteAllText|WriteAllBytes|Delete|Copy|Move)|PhysicalFile|new\s+FileStream|Path\.Combine)\s*\([^;]*(\+|[Ff]ile[Nn]ame|[Pp]ath\b|name\b|Request\.|Query\[)",
       "file system access with a dynamic path"),
    _r("cs-object-lookup", "csharp", "CWE-639",
       r"(?i)\b(FindAsync|Find|FirstOrDefaultAsync|SingleOrDefaultAsync|FindById)\s*\(\s*(id|\w+(Id|ID))\s*\)",
       "object selected by identifier; verify ownership or tenant authorization"),
    _r("cs-ssrf", "csharp", "CWE-918",
       r"""\.(GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|SendAsync|DownloadString|DownloadData|OpenRead)\s*\(\s*(target|\w*(?i:url|uri)\b|\$"|new\s+Uri\s*\(\s*\w)|WebRequest\.Create\s*\(""",
       "outbound request to a dynamic URL"),
    _r("cs-xss", "csharp", "CWE-79", r"""Html\.Raw\s*\(|new\s+HtmlString\s*\(|Content\s*\(\s*(\$"|"[^"]*<[^"]*"\s*\+)[^;]*text/html""",
       "HTML output without encoding"),
    _r("cs-redirect", "csharp", "CWE-601",
       r"\bRedirect(Permanent)?\s*\(\s*(returnUrl|url\b|redirectUrl|next\b|target\b|Request\.)",
       "redirect to a dynamic location"),
    _r("cs-weak-hash", "csharp", "CWE-328",
       r"\b(MD5|SHA1)\.Create\s*\(|MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|\b(MD5|SHA1)\.HashData",
       "weak hash function"),
    _r("cs-weak-cipher", "csharp", "CWE-327",
       r"DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider|\bDES\.Create|CipherMode\.ECB",
       "weak cipher / ECB mode"),
    _r("cs-random-new", "csharp", "CWE-338", r"new\s+Random\s*\(",
       "System.Random is not cryptographically secure (check what it is used for)"),
    _r("cs-random", "csharp", "CWE-338", r"Random\.Shared", "non-cryptographic PRNG", require=SECRETISH),
    _r("cs-tls", "csharp", "CWE-295",
       r"ServerCertificateCustomValidationCallback\s*=|ServerCertificateValidationCallback\s*\+?=|DangerousAcceptAnyServerCertificateValidator",
       "certificate validation overridden"),
    _r("cs-ldap", "csharp", "CWE-90", r"""\.Filter\s*=\s*(\$"|"[^"]*"\s*\+)|new\s+DirectorySearcher\s*\([^)]*(\$"|"\s*\+)""",
       "LDAP filter built with string concatenation"),
    _r("cs-anon", "csharp", "CWE-862", r"\[AllowAnonymous\]", "endpoint excluded from authentication"),
    _r("cs-csrf", "csharp", "CWE-352", r"\[IgnoreAntiforgeryToken\]", "anti-forgery validation disabled"),

    # ---------------------------------------------------------------- Go
    _r("go-sql", "go", "CWE-89",
       r"""\.(Query|QueryRow|Exec|QueryContext|ExecContext|QueryRowContext|Raw|Where|Order|Having|Joins)\s*\(\s*(ctx\s*,\s*)?(fmt\.Sprintf|"[^"]*"\s*\+|\w+\s*\+)""",
       "SQL statement built with fmt.Sprintf / concatenation"),
    _r("go-sql-text", "go", "CWE-89",
       r"""fmt\.Sprintf\s*\(\s*"(?i:select|insert\s+into|update|delete\s+from)\b|"(?i:select|insert|update|delete)\b[^"]*"\s*\+\s*\w""",
       "SQL text combined with a variable"),
    _r("go-exec", "go", "CWE-78",
       r"""exec\.Command(Context)?\s*\(\s*(ctx\s*,\s*)?"(sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)"|exec\.Command(Context)?\s*\([^)]*(\+|Sprintf|r\.(URL|Form)|c\.(Query|Param))""",
       "OS command execution"),
    _r("go-path", "go", "CWE-22",
       r"(os\.(Open|OpenFile|ReadFile|Create|Remove|RemoveAll|WriteFile)|ioutil\.(ReadFile|WriteFile)|http\.ServeFile|c\.(File|FileAttachment)|filepath\.Join|path\.Join)\s*\([^)]*(r\.(URL|Form|FormValue)|c\.(Query|Param|PostForm)|\+|name|file|\.Name\b)",
       "file system access with a dynamic path"),
    _r("go-ssrf", "go", "CWE-918",
       r"http\.(Get|Post|Head|PostForm)\s*\(\s*(\w*(?i:url|uri)\b|target|link|endpoint|src\b|r\.|c\.Query|fmt\.Sprintf)|http\.NewRequest(WithContext)?\s*\([^)]*,\s*(\w*(?i:url|uri)\b|target)|\b\w*[Cc]lient\.(Get|Post)\s*\(\s*(\w*(?i:url|uri)\b|target|src\b)",
       "outbound request to a dynamic URL"),
    _r("go-xss", "go", "CWE-79",
       r"""template\.(HTML|JS|URL|HTMLAttr|CSS)\s*\(|"text/template"|fmt\.Fprintf\s*\(\s*w\s*,\s*"[^"]*<[^"]*%[sv]|w\.Write\s*\(\s*\[\]byte\s*\(\s*"[^"]*<""",
       "HTML output without contextual escaping"),
    _r("go-weak-hash", "go", "CWE-328", r"\b(md5|sha1)\.(New|Sum)\s*\(", "weak hash function"),
    _r("go-weak-cipher", "go", "CWE-327", r"\b(des|rc4)\.New\w*Cipher\s*\(", "weak cipher"),
    _r("go-random", "go", "CWE-338", r'"math/rand(/v2)?"|\brand\.(Intn|Int31n|Int63|Uint64|Perm|Shuffle|Seed)\s*\(',
       "math/rand is not cryptographically secure", require=SECRETISH + r"|math/rand"),
    _r("go-tls", "go", "CWE-295", r"InsecureSkipVerify\s*:\s*true", "TLS certificate verification disabled"),
    _r("go-jwt", "go", "CWE-347", r"jwt\.Parse(WithClaims)?\s*\(|ParseUnverified\s*\(",
       "JWT parsing (check signature and signing-method validation)"),
    _r("go-redirect", "go", "CWE-601",
       r"http\.Redirect\s*\(\s*w\s*,\s*r\s*,\s*(r\.(URL|Form|FormValue)|\w*([Uu]rl|[Nn]ext|[Tt]arget|[Rr]edirect)\w*\s*,)|c\.Redirect\s*\([^,]+,\s*c\.(Query|Param|PostForm)",
       "redirect to a dynamic location"),
    _r("go-readall", "go", "CWE-770", r"(io|ioutil)\.ReadAll\s*\(\s*(r|req|c\.Request)\.Body\s*\)",
       "unbounded request body read"),
    _r("go-cors", "go", "CWE-942",
       r"""Access-Control-Allow-Origin"\s*,\s*(r\.Header\.Get\("Origin"\)|"\*")|AllowAllOrigins\s*:\s*true""",
       "permissive CORS policy"),

    # ---------------------------------------------------------------- Ruby
    _r("rb-sql", "ruby", "CWE-89",
       r"""\.(where|find_by_sql|select|order|reorder|group|having|joins|pluck|exists\?|delete_all|update_all|execute|exec_query|from|count_by_sql)\s*\(?\s*"[^"]*#\{|\.(order|reorder|group|pluck|select|from|joins|having|where|find_by_sql|execute)\s*\(\s*params\[|Arel\.sql\s*\(\s*("[^"]*#\{|params)""",
       "SQL fragment built from interpolation / params"),
    _r("rb-sql-text", "ruby", "CWE-89", r'''"[^"]*\b(?i:select|insert\s+into|update|delete\s+from|where)\b[^"]*#\{''',
       "SQL text with string interpolation"),
    _r("rb-cmd", "ruby", "CWE-78",
       r"""\b(system|exec|spawn|IO\.popen|Open3\.(popen3|popen2|capture2|capture2e|capture3))\s*\(?\s*["'][^"']*#\{|`[^`]*#\{|%x[({\[][^)}\]]*#\{""",
       "shell command built from interpolation"),
    _r("rb-open", "ruby", "CWE-78", r"(?<![\w.])(Kernel\.)?open\s*\(\s*(params|url\b|path\b|file\b|uri\b)",
       "Kernel#open with a dynamic argument (a leading '|' runs a command)"),
    _r("rb-eval", "ruby", "CWE-95",
       r"(?<![\w.])(eval|instance_eval|class_eval|module_eval)[\s(]|\.(send|public_send|__send__|try)\s*\(\s*params|\.constantize\b|\.safe_constantize\b",
       "dynamic code evaluation / unsafe reflection"),
    _r("rb-deser", "ruby", "CWE-502",
       r"Marshal\.(load|restore)\s*\(|YAML\.(load|unsafe_load|load_file)\s*\(|Psych\.(load|unsafe_load)\s*\(|Oj\.(load|object_load)\s*\(",
       "deserialization of untrusted data"),
    _r("rb-xss", "ruby", "CWE-79", r"\.html_safe\b|(?<![\w.])raw\s*\(?\s*[@\w]|<%==|render\s+(html|inline)\s*:",
       "output marked as HTML-safe"),
    _r("rb-ssti", "ruby", "CWE-1336", r"ERB\.new\s*\(\s*(params|template|tpl|body|input)|render\s+inline\s*:\s*params",
       "template compiled from user input"),
    _r("rb-path", "ruby", "CWE-22",
       r"(send_file|send_data|File\.(read|open|binread|readlines|delete|unlink|write|join)|IO\.(read|readlines)|Rails\.root\.join|render\s+(file|template)\s*:)\s*\(?[^)\n]*params",
       "file system access with a request-controlled path"),
    _r("rb-redirect", "ruby", "CWE-601", r"redirect_to\s*\(?\s*(params|request\.referer|url\b|session\[:return_to\])",
       "redirect to a request-controlled location"),
    _r("rb-mass-assign", "ruby", "CWE-915",
       r"\.permit!|\.(new|create|create!|update|update!|update_attributes|assign_attributes)\s*\(?\s*params\[:\w+\]\s*\)?\s*$",
       "mass assignment from params"),
    _r("rb-ssrf", "ruby", "CWE-918",
       r"(Net::HTTP\.(get|get_response|post_form|start)|URI\.open|HTTParty\.(get|post)|Faraday\.(get|post)|RestClient\.(get|post))\s*\(?\s*(URI\(\s*)?(params|url\b|uri\b|target|link)",
       "outbound request to a dynamic URL"),
    _r("rb-csrf", "ruby", "CWE-352",
       r"skip_before_action\s+:verify_authenticity_token|skip_forgery_protection|protect_from_forgery\s+with:\s*:null_session",
       "CSRF protection disabled"),
    _r("rb-weak-hash", "ruby", "CWE-328", r"Digest::(MD5|SHA1)\b|OpenSSL::Digest::(MD5|SHA1)", "weak hash function"),
    _r("rb-random", "ruby", "CWE-338", r"(?<![\w.:])rand\s*\(|Random\.(rand|new)", "non-cryptographic PRNG",
       require=SECRETISH),
    _r("rb-tls", "ruby", "CWE-295", r"VERIFY_NONE", "TLS certificate verification disabled"),
    _r("rb-regex", "ruby", "CWE-625", r"format:\s*\{\s*with:\s*/\^|=~\s*/\^|\.match\??\s*\(\s*/\^",
       "regex anchored with ^/$ (line anchors) instead of \\A/\\z"),

    # ------------------------------------------------------- all languages
    # Object IDs from routes/forms need an ownership/tenant check before records are returned.
    # These are investigation hints only; the LLM must inspect the surrounding authorization flow.
    _r("py-object-lookup", "python", "CWE-639",
       r"(?i)^(?!.*\b(owner|user|tenant)_id\b).*\b(select|execute|fetch|filter_by|filter|get_or_404)\b.*\b(id|pk)\b",
       "object selected by identifier; verify ownership or tenant authorization",
       require=r"\b(project|invoice|document|order|record|account)_(id|key)\b"),
    _r("js-object-lookup", "javascript", "CWE-639",
       r"(?i)\b(findByPk|findUnique|findFirst|findOne|findById)\s*\([^;]*(req\.(params|query|body)|request\.(params|query|body))",
       "object selected by request identifier; verify ownership or tenant authorization"),
    _r("java-object-lookup", "java", "CWE-639",
       r"(?i)\b(findById|findOne|findByPk)\s*\([^;]*(request|pathvariable|\bid\b)",
       "object selected by identifier; verify ownership or tenant authorization"),
    _r("secret-assign", ALL, "CWE-798",
       r"""(?i)\b(password|passwd|pwd|secret|secret_key|api_?key|access_?key|auth_?token|private_?key|client_secret|jwt_?secret|signing_?key)\w*["']?\]?\s*(=|:|:=|=>)\s*["'][^"'\s]{8,}["']""",
       "hard-coded credential"),
    _r("secret-bytes", ALL, "CWE-798",
       r"""(?i)\b\w*(secret|key|password|passwd|token)\w*\s*(=|:=)\s*\[\]byte\(\s*"[^"]{8,}"\s*\)""",
       "hard-coded key material"),
    _r("secret-url", ALL, "CWE-798", r"""\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@"']+:[^@\s"'/]{3,}@""",
       "credentials embedded in a connection URL"),
    _r("regex-nested-quantifier", ALL, "CWE-1333", r"\([^()]*[+*][^()]*\)[+*{]",
       "regex with nested quantifiers (catastrophic backtracking)",
       require=r"re\.|regexp|regex|pattern|preg_|=~|\.test\(|\.match|/\^|Regex"),
    _r("secret-material", ALL, "CWE-798",
       r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk_live_[0-9a-zA-Z]{24,}",
       "secret key material in source"),
]

COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*|--)")


def find_hints(code: str, language: str, start_line: int = 1, limit: int = 30) -> list[Hint]:
    lang = family(language)
    rules = [r for r in RULES if lang in r.langs]
    hints: list[Hint] = []
    seen: set[tuple[int, str]] = set()
    for offset, text in enumerate(code.splitlines()):
        if not text.strip() or COMMENT_RE.match(text) or len(text) > 2000:
            continue
        number = start_line + offset
        for rule in rules:
            if (number, rule.cwe) in seen or not rule.pattern.search(text):
                continue
            if rule.require is not None and not rule.require.search(text):
                continue
            seen.add((number, rule.cwe))
            hints.append(Hint(number, rule.cwe, rule.id, rule.message, text.strip()[:160]))
            if len(hints) >= limit:
                return hints
    return hints


def format_hints(hints: list[Hint]) -> str:
    return "\n".join(f"- line {h.line} [{h.cwe}] {h.message}: `{h.code}`" for h in hints)
