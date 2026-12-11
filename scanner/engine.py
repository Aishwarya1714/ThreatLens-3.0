import hashlib, math, ipaddress, json, os
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

def reputation(digest):
    key=os.getenv('VT_API_KEY')
    if not key: return 'VirusTotal not configured.',0
    try:
        req=Request('https://www.virustotal.com/api/v3/files/'+digest,headers={'x-apikey':key})
        with urlopen(req,timeout=8) as response: stats=json.load(response)['data']['attributes']['last_analysis_stats']
        n=int(stats.get('malicious',0)); return f'VirusTotal hash lookup: {n} malicious vendor verdicts.',40 if n else 0
    except Exception: return 'VirusTotal lookup unavailable or hash unknown; no verdict inferred.',0

def file_analysis(data,name):
    findings=[]
    def add(n,w): findings.append((n,w))
    digest=hashlib.sha256(data).hexdigest()
    ext=Path(name).suffix.lower()
    signature='PE executable' if data.startswith(b'MZ') else 'PDF' if data.startswith(b'%PDF-') else 'ZIP' if data.startswith(b'PK\x03\x04') else 'PNG' if data.startswith(b'\x89PNG\r\n\x1a\n') else 'Unknown'
    entropy=-sum((n/len(data))*math.log2(n/len(data)) for n in Counter(data).values()) if data else 0
    add(f'Size: {len(data)} bytes; signature: {signature}; entropy: {entropy:.2f}/8',0)
    add('MD5 (identifier only): '+hashlib.md5(data).hexdigest(),0)
    add('SHA-1 (identifier only): '+hashlib.sha1(data).hexdigest(),0)
    if ext in {'.exe','.bat','.cmd','.ps1','.scr','.js','.vbs','.msi'}: add('Executable or script extension',30)
    if signature=='PE executable': add('Windows executable signature',25)
    if signature=='PE executable' and ext not in {'.exe','.dll','.sys','.scr'}: add('Executable signature conflicts with extension',35)
    if len(data)>1024 and entropy>7.5: add('High entropy; may be compressed or encrypted',10)
    if b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' in data: add('EICAR harmless antivirus test marker',70)
    return digest,findings

def url_analysis(target):
    u=urlsplit(target)
    if len(target)>2048 or u.scheme not in ('http','https') or not u.hostname: raise ValueError('Enter a valid HTTP or HTTPS URL.')
    host=u.hostname; findings=[]
    if u.scheme=='http': findings.append(('Unencrypted HTTP scheme',25))
    if u.username or u.password: findings.append(('Embedded user information',35))
    if 'xn--' in host: findings.append(('Punycode hostname; inspect for impersonation',20))
    if len(host)>60: findings.append(('Unusually long hostname',15))
    try: ipaddress.ip_address(host); findings.append(('IP literal instead of domain',15))
    except ValueError: pass
    findings.append(('Offline structure checks only; destination not contacted',0))
    return findings

def assess(findings):
    score=min(100,sum(w for _,w in findings)); return score,'High' if score>=60 else 'Medium' if score>=25 else 'Low'
