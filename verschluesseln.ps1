# Baut die verschlüsselte Online-Version von PROJECT PETER.
#
#   Lesbarer Code (hier wird gearbeitet):  quelle\index.html, quelle\index-ohne-sounds.html
#   Verschlüsselte Dateien (gehen online): index.html, index-ohne-sounds.html
#
# Aufruf im Projektordner:  powershell -ExecutionPolicy Bypass -File .\verschluesseln.ps1
#
# Ohne Login sieht man nur die Anmeldeseite. Der restliche Inhalt (Missionen, Lösungen, Texte, Passwörter)
# ist mit AES-256 verschlüsselt; der Schlüssel wird aus Benutzername + Passwort berechnet (PBKDF2, SHA-256).
# Jedes Konto aus ACCOUNTS im lesbaren Code bekommt seine eigene verschlüsselte Kopie.

param([int]$Iterationen = 200000)
$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

function New-Bytes([int]$n) { $b = New-Object byte[] $n; $rng.GetBytes($b); return ,$b }

function Protect-Html([string]$html, [string]$user, [string]$pass) {
  $salt = New-Bytes 16
  $iv   = New-Bytes 16
  $kdf  = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
            $utf8.GetBytes($user + "`n" + $pass), $salt, $Iterationen,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256)
  $bits = $kdf.GetBytes(64)
  $aesKey = New-Object byte[] 32; [Array]::Copy($bits, 0,  $aesKey, 0, 32)
  $macKey = New-Object byte[] 32; [Array]::Copy($bits, 32, $macKey, 0, 32)

  $aes = [System.Security.Cryptography.Aes]::Create()
  $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = $aesKey; $aes.IV = $iv
  $plain = $utf8.GetBytes($html)
  $ct = $aes.CreateEncryptor().TransformFinalBlock($plain, 0, $plain.Length)

  $signed = New-Object byte[] ($iv.Length + $ct.Length)
  [Array]::Copy($iv, 0, $signed, 0, $iv.Length)
  [Array]::Copy($ct, 0, $signed, $iv.Length, $ct.Length)
  $mac = (New-Object System.Security.Cryptography.HMACSHA256(,$macKey)).ComputeHash($signed)

  $b = { param($x) [Convert]::ToBase64String($x) }
  return "{s:'$(& $b $salt)',i:'$(& $b $iv)',m:'$(& $b $mac)',c:'$(& $b $ct)'}"
}

function Get-Part([string]$src, [string]$pattern, [string]$name) {
  $m = [regex]::Match($src, $pattern, 'Singleline')
  if (-not $m.Success) { throw "Im lesbaren Code nicht gefunden: $name" }
  return $m.Groups[1].Value
}

$shellScript = @'
(()=>{
  const DATA=__DATA__, ITER=__ITER__;
  const form=document.getElementById('loginForm'), msg=document.getElementById('message'), btn=form.querySelector('button');
  const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  async function open(u,p,e) {
    const enc=new TextEncoder();
    const base=await crypto.subtle.importKey('raw',enc.encode(u+'\n'+p),'PBKDF2',false,['deriveBits']);
    const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:b64(e.s),iterations:ITER,hash:'SHA-256'},base,512));
    const iv=b64(e.i), ct=b64(e.c), signed=new Uint8Array(iv.length+ct.length);
    signed.set(iv); signed.set(ct,iv.length);
    const macKey=await crypto.subtle.importKey('raw',bits.slice(32),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('HMAC',macKey,b64(e.m),signed)) return null;
    const aesKey=await crypto.subtle.importKey('raw',bits.slice(0,32),'AES-CBC',false,['decrypt']);
    return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-CBC',iv},aesKey,ct));
  }
  form.addEventListener('submit',async ev=>{
    ev.preventDefault();
    const u=document.getElementById('username').value.trim().toLowerCase(), p=document.getElementById('password').value;
    // Ton schon beim Klick freischalten (iPhone erlaubt das nur direkt beim Tippen)
    try { const C=window.AudioContext||window.webkitAudioContext;
      if(C&&!window.__PP_CTX) { const c=new C(), s=c.createBufferSource(); s.buffer=c.createBuffer(1,1,22050); s.connect(c.destination); s.start(0); window.__PP_CTX=c; } } catch(e) {}
    if(!window.crypto||!crypto.subtle) { msg.className='error'; msg.textContent='> Dieser Browser kann die Seite nicht entschlüsseln.'; return; }
    btn.disabled=true; msg.className='success'; msg.textContent='> ENTSCHLÜSSELE …';
    let html=null;
    for(const e of DATA) { try { html=await open(u,p,e); } catch(err) { html=null; } if(html) break; }
    btn.disabled=false;
    if(!html) { msg.className='error'; msg.textContent='> ACCESS DENIED // Benutzername oder Passwort falsch.'; return; }
    const auto=JSON.stringify({u,p}).replace(/</g,'\\u003c');
    html=html.replace('<script>','<script>window.__PP_AUTO='+auto+';');
    document.open(); document.write(html); document.close();
  });
})();
'@

$shellTemplate = @'
<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>__TITLE__</title>
  <style>__CSS__
    button:disabled { opacity:.6; cursor:wait; }
  </style>
</head>
<body>
  <main class="panel">
    __TOP__

    __LOGIN__

    __FOOTER__
  </main>
  <script>
__SCRIPT__
  </script>
</body>
</html>
'@

$dateien = @(
  @{ Quelle = 'quelle\index.html';             Ziel = 'index.html' },
  @{ Quelle = 'quelle\index-ohne-sounds.html'; Ziel = 'index-ohne-sounds.html' }
)

foreach ($d in $dateien) {
  $quelle = Join-Path $PSScriptRoot $d.Quelle
  if (-not (Test-Path $quelle)) { Write-Host "Übersprungen (fehlt): $($d.Quelle)"; continue }
  $src = [System.IO.File]::ReadAllText($quelle, $utf8)

  $konten = [regex]::Matches($src, "(\w+):\s*\{\s*password:\s*'([^']*)'")
  if ($konten.Count -eq 0) { throw "Keine Konten (ACCOUNTS) gefunden in $($d.Quelle)" }
  $eintraege = foreach ($k in $konten) { Protect-Html $src $k.Groups[1].Value.ToLower() $k.Groups[2].Value }

  $seite = $shellTemplate.
    Replace('__TITLE__',  (Get-Part $src '<title>(.*?)</title>' 'Titel')).
    Replace('__CSS__',    (Get-Part $src '<style>(.*?)\r?\n\s*\.welcome \{' 'Login-Styles')).
    Replace('__TOP__',    (Get-Part $src '(<div class="top">.*?\n    </div>)' 'Kopfzeile')).
    Replace('__LOGIN__',  (Get-Part $src '(<section id="loginView">.*?</section>)' 'Login')).
    Replace('__FOOTER__', (Get-Part $src '(<div class="footer">.*?</div>)' 'Fußzeile')).
    Replace('__SCRIPT__', $shellScript.Replace('__DATA__', '[' + ($eintraege -join ',') + ']').Replace('__ITER__', "$Iterationen"))

  [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot $d.Ziel), $seite, $utf8)
  Write-Host ("Verschlüsselt: {0} -> {1}  ({2} Konten, {3:N0} KB)" -f $d.Quelle, $d.Ziel, $konten.Count, ($seite.Length / 1KB))
}
