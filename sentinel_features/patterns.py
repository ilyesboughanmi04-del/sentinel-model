"""Attack-pattern regular expressions shared by the feature extractor and the
rule-based tagger. All patterns run on decoded, lower-cased text."""

import re

SQL_KEYWORDS = re.compile(
    r"union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select"
    r"|select\s.+?\sfrom\s"
    r"|insert\s+into\s"
    r"|delete\s+from\s"
    r"|drop\s+(table|database)\s"
    r"|update\s+\w+\s+set\s"
    r"|waitfor\s+delay"
    r"|\bsleep\s*\(\s*\d"
    r"|\bbenchmark\s*\("
    r"|\bexec(ute)?(\s|\()"
    r"|\bxp_\w+"
    r"|information_schema"
    r"|\bor\s+\d+\s*=\s*\d+"
    r"|\bor\s+'[^']*'\s*=\s*'"
    r"|\band\s+\d+\s*=\s*\d+"
    r"|'\s*(or|and)\s+'"
    r"|\bchar\s*\(\s*\d"
    r"|\bconcat\s*\("
    r"|\bhaving\s+\d"
    r"|\border\s+by\s+\d",
)
SQL_META = re.compile(r"'|\"|--|;|/\*|\*/|#")

XSS = re.compile(
    r"<\s*script|javascript\s*:|vbscript\s*:|\bon[a-z]{3,20}\s*=|<\s*(img|iframe|svg|body|object|embed|link|style|meta)\b"
    r"|\balert\s*\(|document\s*\.\s*(cookie|location|write)|\beval\s*\(|expression\s*\(|<\s*/\s*\w+\s*>"
)
# Characters with a syntactic role in injection attacks (SQL, HTML/JS, shell, templates).
ATTACK_CHARS = re.compile(r"[<>'\"`;|$(){}\[\]*\\]")

TRAVERSAL = re.compile(r"\.\.[/\\]|[/\\]\.\.(?:[/\\]|$)|/etc/(passwd|shadow|hosts)|c:\\|win\.ini|boot\.ini|/proc/self")

CMD_INJECTION = re.compile(
    r"[;|`]\s*(ls|cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|echo|rm|chmod|powershell|cmd)\b"
    r"|\$\(|`[^`]*`|&&\s*\w|\|\|\s*\w"
)

CRLF = re.compile(r"[\r\n]")
# Control characters other than CR/LF/TAB (null bytes, escape and format bytes).
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Path indicators. Generic scanner/probe vocabulary, no app-specific paths.
BACKUP_EXT = re.compile(
    r"(\.(bak|old|orig|inc|tmp|temp|swp|save|sav|copy|backup|bk|dist|cfg|conf|config|ini|log|sql|db|mdb|env|git|svn|htaccess|htpasswd|ds_store)|~)(/|$)"
)
EXEC_EXT = re.compile(r"\.(asp|aspx|php\d?|cgi|pl|dll|exe|sh|bat|cmd|py|rb|cfm|shtml|idq|ida|htr|stm|printer)(/|$)")
FILE_THEN_PATH = re.compile(r"\.[a-z0-9]{1,5}/[^/]")
PROBE_WORDS = re.compile(
    r"(^|/)(admin|administrator|phpmyadmin|pma|wp-admin|wp-login|wp-content|wp-includes|xmlrpc|cgi-bin|scripts|msadc|"
    r"iissamples|_vti_bin|_vti_pvt|servlet|webapp|examples|manager|jmx-console|web-inf|meta-inf|\.git|\.svn|\.env|"
    r"etc|boot|console|shell|setup|install|config|backup|debug|test|tmp)(/|$|\.)"
)
PATH_ALLOWED = re.compile(r"[a-z0-9/._\-]")
PARAM_NAME_ALLOWED = re.compile(r"^[a-z0-9_\-\[\].]+$")
