@@SUMMARY@@
#
# 1. BACK UP the files it names. It also keeps copies itself, but don't rely on those alone.
# 2. DRY RUN: it makes the changes in memory only, checks them, and shows what would differ. Read that.
# 3. Only then apply it, and test the programs that use the files.
#
# Dry run, changes nothing:    powershell -ExecutionPolicy Bypass -File .\@@NAME@@
# Change the files:            powershell -ExecutionPolicy Bypass -File .\@@NAME@@ -Apply
# It never shows the old or the new secret.
#
# A value is changed only where the old secret is still in that very setting. Everything else in the file stays as it is.
# The names below are encoded, so that nothing found on a computer can run as part of this script. The dry run shows them.
[CmdletBinding()]
param([switch]$Apply, [switch]$AnyHost)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$planText = '@@PLAN@@'
$newText = '@@SECRET@@' # one for each item, in order; it asks for an empty one

function From-Base64([string]$s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }

# Text of a value as programs read it, with where each character starts in the file's own spelling of it.
function Expand-Text([string]$raw, [string]$kind) {
    $sb = New-Object Text.StringBuilder
    $map = New-Object 'Collections.Generic.List[int]'
    $pattern = if ($kind -eq 'json') { '\\u[0-9a-fA-F]{4}|\\.|[\s\S]' } elseif ($kind -eq 'xml') { '&[^;&\s]+;|[\s\S]' } else { '[\s\S]' }
    foreach ($m in [regex]::Matches($raw, $pattern)) {
        $v = $m.Value
        if ($v.Length -gt 1) {
            if ($kind -eq 'json') {
                $v = switch -CaseSensitive ($v.Substring(1, 1)) {
                    'u' { [string][char][Convert]::ToInt32($v.Substring(2), 16) }
                    'n' { "`n" } 'r' { "`r" } 't' { "`t" } 'b' { "`b" } 'f' { "`f" }
                    default { $v.Substring(1) }
                }
            } else {
                $v = switch -CaseSensitive -Regex ($v) {
                    '^&amp;$' { '&'; break } '^&lt;$' { '<'; break } '^&gt;$' { '>'; break } '^&quot;$' { '"'; break } '^&apos;$' { "'"; break }
                    '^&#x[0-9a-fA-F]+;$' { [char]::ConvertFromUtf32([Convert]::ToInt32($v.Substring(3, $v.Length - 4), 16)); break }
                    '^&#[0-9]+;$' { [char]::ConvertFromUtf32([int]$v.Substring(2, $v.Length - 3)); break }
                    default { $v }
                }
            }
        }
        foreach ($c in $v.ToCharArray()) { [void]$sb.Append($c); $map.Add($m.Index) }
    }
    $map.Add($raw.Length)
    return @{ Text = $sb.ToString(); Map = $map }
}

# Only plain ASCII comes out, so it fits whatever encoding the file has.
function Protect-Text([string]$s, [string]$kind) {
    if ($kind -eq 'text') { return $s }
    $sb = New-Object Text.StringBuilder
    for ($i = 0; $i -lt $s.Length; $i++) {
        $c = [int]$s[$i]
        if ($kind -eq 'json') {
            if ($c -lt 32 -or $c -gt 126) { [void]$sb.AppendFormat('\u{0:x4}', $c) }
            elseif ($c -eq 34 -or $c -eq 92) { [void]$sb.Append('\').Append([char]$c) }
            else { [void]$sb.Append([char]$c) }
        } else {
            if ([char]::IsHighSurrogate($s[$i]) -and $i + 1 -lt $s.Length) { [void]$sb.AppendFormat('&#x{0:X};', [char]::ConvertToUtf32($s[$i], $s[$i + 1])); $i++ }
            elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.AppendFormat('&#x{0:X};', $c) }
            elseif ($c -eq 38) { [void]$sb.Append('&amp;') } elseif ($c -eq 60) { [void]$sb.Append('&lt;') } elseif ($c -eq 62) { [void]$sb.Append('&gt;') }
            elseif ($c -eq 34) { [void]$sb.Append('&quot;') } elseif ($c -eq 39) { [void]$sb.Append('&apos;') }
            else { [void]$sb.Append([char]$c) }
        }
    }
    return $sb.ToString()
}

# Where the setting's value is in the file: start and length of its text, without the quotes around it. Can be several.
function Find-Json([string]$text, [string]$location) {
    $stack = New-Object Collections.ArrayList
    foreach ($m in [regex]::Matches($text, '//[^\r\n]*|/\*[\s\S]*?\*/|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|[{}\[\],:]|[^\s{}\[\],:"/]+')) {
        $v = $m.Value
        if ($v.StartsWith('/')) { continue }
        $top = if ($stack.Count) { $stack[$stack.Count - 1] } else { $null }
        if ($v -eq '{') { [void]$stack.Add(@{ Array = $false; Key = ''; Colon = $false }) }
        elseif ($v -eq '[') { [void]$stack.Add(@{ Array = $true; Key = '0'; Colon = $true }) }
        elseif ($null -eq $top) { continue }
        elseif ($v -eq '}' -or $v -eq ']') { $stack.RemoveAt($stack.Count - 1) }
        elseif ($v -eq ',') { if ($top.Array) { $top.Key = [string]([int]$top.Key + 1) } else { $top.Colon = $false } }
        elseif ($v -eq ':') { $top.Colon = $true }
        elseif ($v[0] -eq '"') {
            $inner = $v.Substring(1, $v.Length - 2)
            if (-not $top.Colon) { $top.Key = (Expand-Text $inner 'json').Text; continue }
            $here = [string]::Join(':', @($stack | ForEach-Object { $_.Key }))
            if ([string]::Equals($here, $location, 'Ordinal')) { @{ Start = $m.Index + 1; Length = $inner.Length } }
        }
    }
}

# Comments and the like match as a whole, so a tag in one is never taken for a real one.
$TagPattern = '<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<!DOCTYPE[^>\[]*(?:\[[\s\S]*?\]\s*)?>|</[^>]*>|<(?<name>[^\s/>!?]+)(?<attributes>(?:\s+[^\s=/>]+\s*=\s*(?:"[^"]*"|''[^'']*''))*)\s*(?<empty>/?)>'

function Find-Xml([string]$text, [string]$location) {
    $stack = New-Object Collections.ArrayList
    foreach ($m in [regex]::Matches($text, $TagPattern)) {
        if ($m.Value.StartsWith('</')) { if ($stack.Count) { $stack.RemoveAt($stack.Count - 1) }; continue }
        if (-not $m.Groups['name'].Success) { continue }
        $name = $m.Groups['name'].Value.Split(':')[-1]
        $parent = [string]::Join('/', @($stack | ForEach-Object { $_.Name }))
        $path = if ($parent) { "$parent/$name" } else { $name }
        $attributes = @{}
        foreach ($a in [regex]::Matches($m.Groups['attributes'].Value, '([^\s=]+)\s*=\s*(?:"([^"]*)"|''([^'']*)'')')) {
            $g = if ($a.Groups[2].Success) { $a.Groups[2] } else { $a.Groups[3] }
            $span = @{ Start = $m.Groups['attributes'].Index + $g.Index; Length = $g.Length }
            $attributes[$a.Groups[1].Value] = $span
            if ([string]::Equals("$path/@$($a.Groups[1].Value.Split(':')[-1])", $location, 'Ordinal')) { $span }
        }
        $read = { param($n) if ($attributes.ContainsKey($n)) { (Expand-Text $text.Substring($attributes[$n].Start, $attributes[$n].Length) 'xml').Text } else { $null } }
        if ($name -ceq 'add') {
            $id = & $read 'name'; if ($null -eq $id) { $id = '(unnamed)' }
            if ($attributes.ContainsKey('connectionString') -and [string]::Equals("$parent/add[@name='$id']", $location, 'Ordinal')) { $attributes['connectionString'] }
            $id = & $read 'key'
            if ($null -ne $id -and $attributes.ContainsKey('value') -and [string]::Equals("$parent/add[@key='$id']", $location, 'Ordinal')) { $attributes['value'] }
        }
        $setting = if ($name -ceq 'setting') { "$parent/setting[@name='$(& $read 'name')']" } else { '' }
        if ($name -ceq 'value' -and $stack.Count -and [string]::Equals($stack[$stack.Count - 1].Setting, $location, 'Ordinal')) {
            $start = $m.Index + $m.Length
            $end = $text.IndexOf('<', $start)
            if ($end -gt $start -and $text.IndexOf('</', $start, [StringComparison]::Ordinal) -eq $end) { @{ Start = $start; Length = $end - $start } }
        }
        if (-not $m.Groups['empty'].Value) { [void]$stack.Add(@{ Name = $name; Setting = $setting }) }
    }
}

# The places inside a value where a secret can be: all of it, a URL's password, or a connection string's.
function Find-Secrets([string]$t, [string]$component) {
    $trim = $t.Trim()
    if ($trim) { @{ Start = $t.IndexOf($trim, [StringComparison]::Ordinal); Length = $trim.Length; Plain = $trim; As = 'all'; Outer = '' } }
    $m = [regex]::Match($t, '^\s*[^\s:/?#]+://[^/?#:\s]*:([^/?#\s]*)@[^/?#@\s]*')
    if ($m.Success) { @{ Start = $m.Groups[1].Index; Length = $m.Groups[1].Length; Plain = [Uri]::UnescapeDataString($m.Groups[1].Value); As = 'url'; Outer = '' } }
    $keys = if ($component) { [regex]::Escape($component) } else { 'password|pwd|pass|passwd' }
    $wrapper = [regex]::Match($t, '(?i)provider connection string\s*=\s*(["''])')
    foreach ($p in [regex]::Matches($t, "(?i)(?:^|[;""'])\s*(?:$keys)\s*=\s*")) {
        $at = $p.Index + $p.Length
        $outer = if ($wrapper.Success -and $wrapper.Index + $wrapper.Length -le $at) { $wrapper.Groups[1].Value } else { '' }
        $quote = ''
        if ($outer -and [string]::CompareOrdinal($t, $at, $outer + $outer, 0, 2) -eq 0) { $quote = $outer + $outer }
        elseif ($at -lt $t.Length -and $t[$at] -in '"', "'" -and [string]$t[$at] -ne $outer) { $quote = [string]$t[$at] }
        if ($quote) {
            $end = $at + $quote.Length
            while ($true) {
                $end = $t.IndexOf($quote, $end, [StringComparison]::Ordinal)
                if ($end -lt 0) { break }
                if ([string]::CompareOrdinal($t, $end + $quote.Length, $quote, 0, $quote.Length) -ne 0) { break }
                $end += 2 * $quote.Length
            }
            if ($end -lt 0) { continue }
            $plain = $t.Substring($at + $quote.Length, $end - $at - $quote.Length).Replace($quote + $quote, $quote)
            $length = $end + $quote.Length - $at
        } else {
            $stop = if ($outer) { $t.IndexOfAny([char[]](';' + $outer), $at) } else { $t.IndexOf(';', $at) }
            if ($stop -lt 0) { $stop = $t.Length }
            $plain = $t.Substring($at, $stop - $at).TrimEnd()
            $length = $plain.Length
        }
        if ($outer -and $quote.Length -ne 2) { $plain = $plain.Replace($outer + $outer, $outer) }
        @{ Start = $at; Length = $length; Plain = $plain; As = 'pair'; Outer = $outer }
    }
}

function Format-Secret([string]$s, $spot) {
    if ($spot.As -eq 'url') { return [Uri]::EscapeDataString($s) }
    if ($spot.As -eq 'pair' -and $s -match '[;"'']|^[=\s]|\s$') {
        $q = if ($s.Contains("'") -and -not $s.Contains('"')) { '"' } else { "'" }
        $s = $q + $s.Replace($q, $q + $q) + $q
    }
    if ($spot.Outer) { $s = $s.Replace($spot.Outer, $spot.Outer + $spot.Outer) }
    return $s
}

$known = @{}
function Test-Old([string]$s, $edit) {
    $id = "$($edit.salt)|$s"
    if (-not $known.ContainsKey($id)) {
        $k = New-Object Security.Cryptography.Rfc2898DeriveBytes([Text.Encoding]::UTF8.GetBytes($s), [Convert]::FromBase64String($edit.salt), [int]$edit.rounds)
        try { $known[$id] = [Convert]::ToBase64String($k.GetBytes(20)) } finally { $k.Dispose() }
    }
    return $known[$id] -ceq $edit.old
}

# ---- Files without a structure this script knows: the scan recorded the line and how long the secret is, and the hash tells which text on that line it is.
$spellings = @(
    @('', ''), @('xml', '&'), @('json', '\'), @('url', '%'), @("''", "''"), @('""', '""')
)
$urlPattern = '%[cCdD][0-9a-fA-F]%[0-9a-fA-F]{2}|%[eE][0-9a-fA-F](?:%[0-9a-fA-F]{2}){2}|%[fF][0-9a-fA-F](?:%[0-9a-fA-F]{2}){3}|%[0-9a-fA-F]{2}|[\s\S]'

# The line as programs may read it, with where each character starts.
function Read-Line([string]$line, [string]$how) {
    if ($how -eq '' -or $how -eq 'xml' -or $how -eq 'json') { return Expand-Text $line $how }
    $sb = New-Object Text.StringBuilder
    $map = New-Object 'Collections.Generic.List[int]'
    $pattern = if ($how -eq 'url') { $urlPattern } else { "$how|[\s\S]" }
    foreach ($m in [regex]::Matches($line, $pattern)) {
        $v = $m.Value
        if ($v.Length -gt 1) { $v = if ($how -eq 'url') { [Uri]::UnescapeDataString($v) } else { $v.Substring(0, 1) } }
        foreach ($c in $v.ToCharArray()) { [void]$sb.Append($c); $map.Add($m.Index) }
    }
    $map.Add($line.Length)
    return @{ Text = $sb.ToString(); Map = $map }
}

# Every text of that length on the line which starts and ends where a value can. Inside is what comes before it in base64.
function Find-Candidates([string]$line, [int]$length) {
    $seen = @{}
    foreach ($s in $spellings) {
        if ($s[1] -and $line.IndexOf($s[1], [StringComparison]::Ordinal) -lt 0) { continue }
        $r = Read-Line $line $s[0]
        for ($i = 0; $i + $length -le $r.Text.Length; $i++) {
            $a = $r.Map[$i]; $b = $r.Map[$i + $length]
            if ($seen.ContainsKey("$a $b") -or ($i -and $a -eq $r.Map[$i - 1])) { continue }
            $from = [Math]::Max(0, $a - 3)
            if ($line.Substring($from, $a - $from) -notmatch '(?:^|[\s"''`=:,;@>(/|%\[{]|(?:^|\s)-[A-Za-z])$') { continue }
            if ($b -lt $line.Length -and [string]$line[$b] -notmatch '[\s"''`<@;,)&|\]}\\]') { continue }
            $seen["$a $b"] = $true
            @{ Start = $a; End = $b; Plain = $r.Text.Substring($i, $length); How = $s[0]; Inside = ''; Tail = '' }
        }
    }
    foreach ($m in [regex]::Matches($line, '(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{2,}={0,2}(?![A-Za-z0-9+/=_-])')) {
        try { $text = (New-Object Text.UTF8Encoding($false, $true)).GetString([Convert]::FromBase64String($m.Value)) } catch { continue }
        $tail = if ($text.EndsWith("`n")) { "`n" } else { '' }
        $text = $text.Substring(0, $text.Length - $tail.Length)
        foreach ($start in @(0, ($text.IndexOf(':') + 1) | Select-Object -Unique)) { # "login:password", as Docker and npm keep it
            if ($text.Length - $start -eq $length) { @{ Start = $m.Index; End = $m.Index + $m.Length; Plain = $text.Substring($start); How = 'base64'; Inside = $text.Substring(0, $start); Tail = $tail } }
        }
    }
}

# The quote that this place on the line is inside of, or nothing.
function Get-OpenQuote([string]$before, [string]$after, [string]$syntax) {
    $q = ''
    for ($i = 0; $i -lt $before.Length; $i++) {
        $c = [string]$before[$i]
        if ($c -eq '\' -and $syntax -ne 'powershell' -and $syntax -ne 'batch') { $i++ }
        elseif ($q -and $c -eq $q) { $q = '' }
        elseif (-not $q -and ($c -eq '"' -or $c -eq "'")) { $q = $c }
    }
    if ($q -and $after.Contains($q)) { return $q }
    return ''
}

# The new value as this place needs it, or nothing when that isn't certain.
function Get-Spelling([string]$new, [string]$before, [string]$after, $spot, [string]$syntax) {
    if ($spot.How -eq 'base64') { return [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($spot.Inside + $new + $spot.Tail)) }
    $q = Get-OpenQuote $before $after $syntax
    if ($new -cmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$' -and ($syntax -ne 'yaml' -or $q -or ($new -match '[A-Za-z]' -and $new -notmatch '^(?:true|false|yes|no|on|off|null|y|n|[0-9.]+e[0-9]+|0x[0-9a-f]+)$'))) { return $new }
    if ($before -match '[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:"'']*:$' -and $after.StartsWith('@')) {
        if ($syntax -eq 'batch' -or $syntax -eq 'ini') { return $null }
        return [Uri]::EscapeDataString($new)
    }
    if (($before -match '[;"''][ \w]+=\s*$' -or $after -match '^\s*;\s*[ \w]+=') -and $new -match '[;"''=\\$`\s]') { return $null } # inside a connection string
    switch ($syntax) {
        'xml' { return Protect-Text $new 'xml' }
        'json' { if ($q -eq '"') { return Protect-Text $new 'json' }; return $null }
        'yaml' {
            if ($q -eq '"') { return Protect-Text $new 'json' }
            if ($q) { return $new.Replace("'", "''") }
            if ($before -match '(?:^|\s)(?:-|[^\s#"''=]+:)\s+$' -and $after -match '^\s*(?:#|$)') { return '"' + (Protect-Text $new 'json') + '"' }
            return $null
        }
        'shell' {
            if ($q -eq '"') { return $new -replace '([\\"$`])', '\$1' }
            if ($new.Contains("'")) { return $null }
            if ($q) { return $new }
            return "'$new'"
        }
        'env' {
            if ($q) { if ($new -match $(if ($q -eq '"') { '["\\$`]' } else { "'" })) { return $null }; return $new }
            if ($before.EndsWith('=') -and -not $new.Contains("'") -and $after -match '^\s*(?:#|$)') { return "'$new'" }
            return $null
        }
        'sql' { if ($q -eq "'" -and -not $new.Contains('\')) { return $new.Replace("'", "''") }; return $null }
        'php' { if (-not $q) { return $null }; return $new -replace $(if ($q -eq "'") { "([\\'])" } else { '([\\"$])' }), '\$1' }
        'powershell' { if ($q -eq "'") { return $new.Replace("'", "''") }; if (-not $q -or $new -match '["`$]') { return $null }; return $new }
        'ini' { if ($new -match '["''#;%\\$]') { return $null }; return $new }
        'words' { if ($new -match '[\s:\\"#]') { return $null }; return $new }
        'text' { if ($new -match '[\s"''\\]') { return $null }; return $new }
    }
    if (-not $q -or $new -match '["''\\$#`%&^!]') { return $null } # code and batch files
    return $new
}

# Looks on the recorded line, or when that isn't the setting's any more, on the lines with the setting's name, nearest first.
function Edit-Line([string]$text, $edit) {
    $lines = $text.Split("`n")
    $at = [int]$edit.line - 1
    $more = if ($edit.syntax -eq 'xml' -or $edit.syntax -eq 'json') { 5 } else { 0 } # a tag or an object can go on for some lines
    $first = @($at..($at + $more) | Where-Object { $_ -ge 0 -and $_ -lt $lines.Length })
    $has = { param($n) $lines[$n].IndexOf([string]$edit.name, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
    if ($edit.name -and -not @($first | Where-Object { & $has $_ }).Count) {
        $named = @(for ($i = 0; $i -lt $lines.Length; $i++) { if (& $has $i) { $i } }) | Sort-Object { [Math]::Abs($_ - $at) } | Select-Object -First 20
        $first += @($named | ForEach-Object { $_..($_ + $more) } | Where-Object { $_ -lt $lines.Length })
    }
    $done = $false; $tries = 120 # each takes about half a second, so that nobody can guess the secret from this script
    foreach ($n in @($first | Select-Object -Unique)) {
        $line = $lines[$n].TrimEnd("`r")
        if (@(Find-Candidates $line $new.Length | Where-Object { $_.Plain -ceq $new }).Count) { $done = $true; continue }
        $spot = $null
        $named = [Math]::Max(0, $line.IndexOf([string]$edit.name, [StringComparison]::OrdinalIgnoreCase))
        $found = @(Find-Candidates $line ([int]$edit.length) | Sort-Object { $_.Start -lt $named }, { [Math]::Abs($_.Start - $named) } | Select-Object -First $tries)
        $tries -= $found.Count
        foreach ($c in $found) { if (Test-Old $c.Plain $edit) { $spot = $c; break } }
        if (-not $spot) { continue }
        $before = $line.Substring(0, $spot.Start); $after = $line.Substring($spot.End)
        $written = Get-Spelling $new $before $after $spot ([string]$edit.syntax)
        if ($null -eq $written -or $written -eq '') { return @{ Text = $text; Result = 'quoting'; Diff = @(); Value = $null } }
        # Only the name before it is shown: there can be other secrets on the line.
        $shown = [regex]::Match($before, '[^\s"''=:]*["''\s=:]*$').Value
        $rest = if ($after.Trim()) { ' ...' } else { '' }
        $diff = @(@{ Line = $n + 1; Old = $shown + '<old secret>' + $rest; New = $shown + $(if ($written -ceq $new) { '<new secret>' } else { '<new secret, quoted or encoded for this file>' }) + $rest })
        $lines[$n] = $before + $written + $lines[$n].Substring($spot.End)
        return @{ Text = [string]::Join("`n", $lines); Result = 'change'; Diff = $diff; Value = $null }
    }
    return @{ Text = $text; Result = $(if ($done) { 'done' } else { 'other' }); Diff = @(); Value = $null }
}

$hand = New-Object Collections.ArrayList
function Add-ByHand([string]$path, [int]$line, [string]$step, $how) { [void]$hand.Add(@{ Path = $path; Line = $line; Step = $step; How = @($how | Where-Object { $_ }) }) }

# What is left for a person, with commands to copy. Nothing is opened: this may be a server without a screen.
function Show-ByHand {
    if (-not $hand.Count) { return }
    $editors = @()
    $places = @{ code = @("$env:LOCALAPPDATA\Programs\Microsoft VS Code\bin\code.cmd", "$env:ProgramFiles\Microsoft VS Code\bin\code.cmd"); 'notepad++' = @("$env:ProgramFiles\Notepad++\notepad++.exe", "${env:ProgramFiles(x86)}\Notepad++\notepad++.exe") }
    foreach ($e in @(@('code', "-g '{0}:{1}'"), @('notepad++', "-n{1} '{0}'"), @('subl', "'{0}:{1}'"), @('nano', "+{1} '{0}'"), @('vim', "+{1} '{0}'"), @('notepad', "'{0}'"))) {
        $found = if (Get-Command $e[0] -CommandType Application -ErrorAction SilentlyContinue) { $e[0] }
                 elseif ($places.ContainsKey($e[0])) { $places[$e[0]] | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1 | ForEach-Object { "& '$($_.Replace("'", "''"))'" } }
        if ($found) { $editors += , @($found, $e[1]) }
    }
    $groups = @($hand | Group-Object { "$($_.Path)|$($_.Line)" })
    Write-Host ''
    Write-Host "BY HAND: $($groups.Count) place(s) that no script can change" -ForegroundColor Yellow
    foreach ($g in $groups) {
        $h = $g.Group[0]
        Write-Host ''
        Write-Host "$($h.Path)$(if ($h.Line) { ", line $($h.Line)" })"
        foreach ($s in @($g.Group | ForEach-Object { $_.Step } | Select-Object -Unique)) { Write-Host "  $s" }
        $real = ($h.Path -split '!/', 2)[0]
        $cut = $real.LastIndexOfAny([char[]]'\/')
        # PowerShell also takes curly quotes for quotes.
        if ($cut -lt 0 -or $h.Path -match '[\x00-\x1f\u2018-\u201b]') { continue }
        Write-Host "    cd -LiteralPath '$($real.Substring(0, $cut + 1).Replace("'", "''"))'"
        if ($real -ne $h.Path) { continue }
        $leaf = $real.Substring($cut + 1).Replace("'", "''")
        if ($leaf.StartsWith('-')) { $leaf = '.\' + $leaf }
        if ($h.How.Count) { # nothing to edit in a key
            foreach ($line in $h.How) { Write-Host "  $([regex]::Replace($line, '\{key([.\w]*)\}', [Text.RegularExpressions.MatchEvaluator]{ param($m) "'$leaf$($m.Groups[1].Value)'" }))" }
            continue
        }
        foreach ($e in @($editors | Select-Object -First 4)) { Write-Host "    $($e[0]) $($e[1] -f $leaf, [Math]::Max(1, $h.Line))" }
    }
}

# Gives the element that has a value at this place these attributes too.
function Set-Attributes([string]$text, [int]$at, $wanted) {
    $tag = [regex]::Matches($text, $TagPattern) | Where-Object { $_.Groups['name'].Success -and $_.Index -lt $at -and $_.Index + $_.Length -gt $at } | Select-Object -First 1
    $have = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $end = $at
    foreach ($a in [regex]::Matches($tag.Groups['attributes'].Value, '([^\s=]+)\s*=\s*(?:"([^"]*)"|''([^'']*)'')')) {
        $g = if ($a.Groups[2].Success) { $a.Groups[2] } else { $a.Groups[3] }
        $start = $tag.Groups['attributes'].Index + $g.Index
        $have[$a.Groups[1].Value] = @{ Start = $start; Length = $g.Length }
        if ($start -eq $at) { $end = $start + $g.Length + 1 }
    }
    $edits = @(); $diff = @()
    foreach ($p in $wanted.PSObject.Properties) {
        $known = $have.ContainsKey($p.Name)
        $spot = if ($known) { $have[$p.Name] } else { @{ Start = $end; Length = 0 } }
        $now = (Expand-Text $text.Substring($spot.Start, $spot.Length) 'xml').Text
        if ($known -and $now -ceq $p.Value) { continue }
        $edits += @{ Start = $spot.Start; Length = $spot.Length; New = $(if ($known) { $p.Value } else { " $($p.Name)=`"$($p.Value)`"" }) }
        $diff += @{ Line = $text.Substring(0, $spot.Start).Split("`n").Length; Old = $(if ($known) { "$($p.Name)=`"$now`"" } else { "(no $($p.Name))" }); New = "$($p.Name)=`"$($p.Value)`"" }
    }
    foreach ($e in @($edits | Sort-Object { -$_.Start })) { $text = $text.Substring(0, $e.Start) + $e.New + $text.Substring($e.Start + $e.Length) }
    return @{ Text = $text; Diff = $diff }
}

# Returns the file's text with the new value in place, and what it found there.
function Edit-Text([string]$text, $edit) {
    if ($edit.kind -eq 'line') { return Edit-Line $text $edit }
    $spans = @(switch ($edit.kind) { 'json' { Find-Json $text $edit.location } 'xml' { Find-Xml $text $edit.location } default { @{ Start = 0; Length = $text.Length } } })
    if (-not $spans.Count) { return @{ Text = $text; Result = 'missing'; Diff = @() } }
    $changed = 0; $done = 0; $diff = @(); $final = $null
    foreach ($span in @($spans | Sort-Object { -$_.Start })) {
        $value = Expand-Text $text.Substring($span.Start, $span.Length) $edit.kind
        $holds = $false
        foreach ($spot in @(Find-Secrets $value.Text $edit.component | Sort-Object { -$_.Start })) {
            if ($spot.Plain -ceq $new) { $done++; $holds = $true; continue }
            if (-not (Test-Old $spot.Plain $edit)) { continue }
            $from = $span.Start + $value.Map[$spot.Start]
            $to = $span.Start + $value.Map[$spot.Start + $spot.Length]
            $written = Protect-Text (Format-Secret $new $spot) $edit.kind
            $line = $text.Substring(0, $from).Split("`n").Length
            $first = $span.Start; $last = $span.Start + $span.Length
            $head = $text.Substring($first, $from - $first); $tail = $text.Substring($to, $last - $to).TrimEnd("`r")
            $diff += @{
                Line = $line
                Old = $head + '<old secret>' + $tail
                New = $head + $(if ($written -ceq $new) { '<new secret>' } else { '<new secret, quoted or escaped for this file>' }) + $tail
            }
            $text = $text.Substring(0, $from) + $written + $text.Substring($to)
            if ($null -eq $final) { $final = $value.Text.Substring(0, $spot.Start) + (Format-Secret $new $spot) + $value.Text.Substring($spot.Start + $spot.Length) }
            $changed++; $holds = $true
            break
        }
        if ($holds -and $edit.set) {
            $more = Set-Attributes $text $span.Start $edit.set
            $text = $more.Text
            if ($more.Diff.Count) { $diff += $more.Diff; $changed++ }
        }
    }
    return @{ Text = $text; Result = $(if ($changed) { 'change' } elseif ($done) { 'done' } else { 'other' }); Diff = $diff; Value = $final }
}

# Makes every change to one file or secret in memory, and says what it did.
function Edit-All([string]$text, $edits) {
    $here = 0; $saved = @{}
    foreach ($edit in $edits) {
        $new = $values[$edit.item]
        if (-not $new) { continue }
        $r = Edit-Text $text $edit
        $what = $edit.label
        if ($r.Result -eq 'change') {
            if ((Edit-Text $r.Text $edit).Result -ne 'done') { $script:problems++; Write-Host "  PROBLEM  $what : the new value would not read back, so it is left alone" -ForegroundColor Red; continue }
            $text = $r.Text; $here++; $saved[$edit.location] = $r.Value
            Write-Host "  $(if ($Apply) { 'CHANGE' } else { 'would change' })  $what" -ForegroundColor Green
            foreach ($d in @($r.Diff | Sort-Object { $_.Line })) {
                Write-Host "    line $($d.Line)"
                Write-Host "    - $($d.Old)" -ForegroundColor Red
                Write-Host "    + $($d.New)" -ForegroundColor Green
            }
        }
        elseif ($r.Result -eq 'done') { Write-Host "  already new  $what" }
        elseif ($r.Result -eq 'quoting') {
            $script:problems++
            Write-Host "  BY HAND  $what : this value has characters that would need quoting here, and how isn't certain. One of only letters, digits, '.' '-' and '_' always works" -ForegroundColor Yellow
            Add-ByHand $edit.file $edit.line "Put the new value of $what there."
        }
        elseif ($r.Result -eq 'missing') { $script:problems++; Write-Host "  NOT FOUND  $what : the setting isn't in this file any more" -ForegroundColor Yellow }
        else { $script:problems++; Write-Host "  LEFT ALONE  $what : it holds another value than the old secret" -ForegroundColor Yellow }
    }
    return @{ Text = $text; Here = $here; Values = $saved }
}

# Runs az with everything that isn't a plain name in a file (@name), so no secret is on a command line.
function Invoke-Az([string[]]$arguments) {
    $ErrorActionPreference = 'Continue' # what az writes to its error output must not stop this script
    $out = & $az @arguments --only-show-errors 2>&1
    $script:azCode = $LASTEXITCODE
    return [string]::Join("`n", @($out | ForEach-Object { "$_" }))
}

function Read-Vault($edit) {
    [IO.File]::Delete("$temp/old")
    $out = Invoke-Az @('keyvault', 'secret', 'download', '--vault-name', $edit.vault, '--name', $edit.location, '--file', 'old', '--encoding', 'utf-8', '--output', 'none')
    if ($azCode) { throw $out }
    try { return [IO.File]::ReadAllText("$temp/old", (New-Object Text.UTF8Encoding($false, $true))) } finally { [IO.File]::Delete("$temp/old") }
}

function Update-Vault($edits) {
    $first = $edits[0]
    $r = Edit-All (Read-Vault $first) $edits
    if (-not $r.Here) { return }
    Write-Host "  $(if ($Apply) { 'running' } else { 'would run' }): az keyvault secret set --vault-name $($first.vault) --name $($first.location) (the value goes in by file)"
    if ($Apply) {
        # A new version starts without the old one's content type and tags, so they are given again.
        $json = Invoke-Az @('keyvault', 'secret', 'show', '--vault-name', $first.vault, '--name', $first.location, '--query', '{type:contentType,tags:tags,expires:attributes.expires}', '--output', 'json')
        if ($azCode) { throw $json }
        $was = ConvertFrom-Json $json
        $utf8 = New-Object Text.UTF8Encoding($false)
        $set = @('keyvault', 'secret', 'set', '--vault-name', $first.vault, '--name', $first.location, '--value', '@value', '--output', 'none')
        try {
            [IO.File]::WriteAllText("$temp/value", $r.Text, $utf8)
            if ($was.type) { [IO.File]::WriteAllText("$temp/type", $was.type, $utf8); $set += '--content-type', '@type' }
            $tags = @(if ($was.tags) { $was.tags.PSObject.Properties })
            if ($tags.Count) { $set += '--tags' }
            for ($i = 0; $i -lt $tags.Count; $i++) { [IO.File]::WriteAllText("$temp/tag$i", "$($tags[$i].Name)=$($tags[$i].Value)", $utf8); $set += "@tag$i" }
            $out = Invoke-Az $set
            if ($azCode) { throw $out }
        } finally { Get-ChildItem -LiteralPath $temp -File | Remove-Item -Force }
        if ((Read-Vault $first) -cne $r.Text) { throw 'The vault does not hold what was sent to it.' }
        Write-Host '  The old version is still in the vault. Disable it when everything works.'
        if ($was.expires) { Write-Host "  The old version had an expiry date ($($was.expires)); the new one has none. Set it if you need one." -ForegroundColor Yellow }
    }
    $script:changes += $r.Here
}

function Protect-Folder([string]$path) {
    [void][IO.Directory]::CreateDirectory($path)
    if ($env:OS -ne 'Windows_NT') { return }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & "$env:SystemRoot\System32\icacls.exe" $path /inheritance:r /grant:r "*${me}:(OI)(CI)F" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' /q | Out-Null
    if ($LASTEXITCODE) { throw "Can't protect the folder $path, so nothing was changed." }
}

# The .NET SDK, for 'dotnet user-secrets'. It runs from a system folder: a global.json where the script is could pick another one.
function Invoke-Dotnet([string]$json, [string[]]$arguments) {
    $ErrorActionPreference = 'Continue'
    # On a UTF-8 console Windows PowerShell starts a program's input with a byte order mark, which dotnet refuses. The JSON is plain ASCII.
    $console = $null
    try { $console = [Console]::InputEncoding; [Console]::InputEncoding = New-Object Text.UTF8Encoding($false) } catch { }
    Push-Location $env:SystemRoot
    try { $out = $(if ($json) { $json | & $dotnet @arguments 2>&1 } else { & $dotnet @arguments 2>&1 }); $script:dotnetCode = $LASTEXITCODE }
    finally { Pop-Location; try { if ($console) { [Console]::InputEncoding = $console } } catch { } }
    return [string]::Join("`n", @($out | ForEach-Object { "$_" }))
}

function Write-Whole([string]$path, [byte[]]$bytes) {
    # Into the existing file, which keeps its owner and permissions.
    $f = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $f.Write($bytes, 0, $bytes.Length); $f.SetLength($bytes.Length) } finally { $f.Dispose() }
}

$plan = ConvertFrom-Json (From-Base64 $planText)
if (-not $Apply) { Write-Host 'DRY RUN: this only shows what would change.' }
$name = [Environment]::MachineName
$wrong = ''
if ($plan.host -and $name -ne $plan.host -and [Net.Dns]::GetHostName() -ne $plan.host) { $wrong = "this computer is $name" }
elseif ($plan.machine) {
    # The name fits. The system's own id, hashed the way rekey-scan does it, tells apart two computers with one name.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try { $id = [string]$hklm.OpenSubKey('SOFTWARE\Microsoft\Cryptography').GetValue('MachineGuid') } finally { $hklm.Dispose() }
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('rekey-machine-1|os|' + $id.Trim().Trim('{', '}').ToLowerInvariant()))).Replace('-', '')
    if ($hash -ne $plan.machine) { $wrong = 'this is another computer with the same name, or its system was installed again since the scan' }
}
if ($wrong -and -not $AnyHost) {
    Write-Host "This script is for $($plan.host), but $wrong. Nothing was changed. If it is the right one, add -AnyHost." -ForegroundColor Red
    exit 2
}
$held = $newText.Split(',')
$values = @(for ($i = 0; $i -lt @($plan.items).Count; $i++) {
    if ($held[$i]) { From-Base64 $held[$i]; continue }
    $item = @($plan.items)[$i]
    Write-Host "New value for $item (empty leaves it as it is)"
    $typed = @(foreach ($ask in 'New value', 'Again') { (New-Object Management.Automation.PSCredential('x', (Read-Host $ask -AsSecureString))).GetNetworkCredential().Password })
    if ($typed[0] -cne $typed[1]) { Write-Host 'Not the same twice. Nothing was changed.' -ForegroundColor Red; exit 2 }
    $typed[0]
})

foreach ($m in @($plan.manual)) { Add-ByHand $m.file $m.line $m.step $m.how }
$problems = 0; $changes = 0; $backup = $null; $count = 0
$az = $null; $dotnet = $null; $temp = $null
$vault = @($plan.edits | Where-Object { $_.kind -eq 'text' })
if ($vault.Count) {
    $az = @(Get-Command $(if ($env:OS -eq 'Windows_NT') { 'az.cmd' } else { 'az' }) -CommandType Application -ErrorAction SilentlyContinue)[0].Path
    if (-not $az) { Write-Host 'This needs the Azure CLI (az). Nothing was changed.' -ForegroundColor Red; exit 2 }
    $temp = Join-Path ([IO.Path]::GetTempPath()) "rekey-$([Guid]::NewGuid().ToString('N'))"
    Protect-Folder $temp
    Push-Location -LiteralPath $temp
    $extensions = $env:AZURE_EXTENSION_DIR
    $env:AZURE_EXTENSION_DIR = Join-Path $temp 'no-extensions' # not needed, and a broken one stops az
    try {
        # One sign-in for every vault below, and none when az has a session that still works.
        [void](Invoke-Az @('account', 'get-access-token', '--output', 'none'))
        if ($azCode) {
            Write-Host 'Signing in to Azure (az login)...'
            & $az login --output none
            if ($LASTEXITCODE) { Write-Host 'Not signed in to Azure. Nothing was changed.' -ForegroundColor Red; exit 2 }
        }
        foreach ($group in @($vault | Group-Object file)) {
            Write-Host ''
            Write-Host $group.Name
            try { Update-Vault @($group.Group) } catch { $problems++; Write-Host "  FAILED: $($_.Exception.Message)" -ForegroundColor Red }
        }
    } finally { Pop-Location; $env:AZURE_EXTENSION_DIR = $extensions; Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}
$store = if ($env:APPDATA) { Join-Path $env:APPDATA 'Microsoft\UserSecrets' } else { '' }
foreach ($group in @($plan.edits | Where-Object { $_.kind -ne 'text' } | Group-Object file)) {
    $edits = @($group.Group)
    $path = $edits[0].file
    if ($edits[0].userSecrets) { $path = Join-Path $store "$($edits[0].userSecrets)\secrets.json" }
    # This user's own user secrets are changed by their own command. Another user's can only be changed in the file.
    $secretsId = ''
    if ($store -and [IO.Path]::GetFileName($path) -eq 'secrets.json' -and (Split-Path (Split-Path $path)) -eq $store) { $secretsId = Split-Path (Split-Path $path) -Leaf }
    if ($secretsId -notmatch '^[\w.-]+$') { $secretsId = '' }
    Write-Host ''
    Write-Host $path
    try {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $problems++
            Write-Host $(if ($edits[0].userSecrets) { "  NOT FOUND: run this as the user whose secrets they are: $($edits[0].file)" } else { '  NOT FOUND: the file is gone or was moved' }) -ForegroundColor Yellow
            continue
        }
        $before = [IO.File]::ReadAllBytes($path)
        $skip = 0
        if ($before.Length -ge 3 -and $before[0] -eq 0xEF -and $before[1] -eq 0xBB -and $before[2] -eq 0xBF) { $encoding = New-Object Text.UTF8Encoding($false, $true); $skip = 3 }
        elseif ($before.Length -ge 2 -and $before[0] -eq 0xFF -and $before[1] -eq 0xFE) { $encoding = New-Object Text.UnicodeEncoding($false, $false, $true); $skip = 2 }
        elseif ($before.Length -ge 2 -and $before[0] -eq 0xFE -and $before[1] -eq 0xFF) { $encoding = New-Object Text.UnicodeEncoding($true, $false, $true); $skip = 2 }
        else { $encoding = New-Object Text.UTF8Encoding($false, $true) }
        try { $text = $encoding.GetString($before, $skip, $before.Length - $skip) }
        catch { $encoding = [Text.Encoding]::GetEncoding(28591); $text = $encoding.GetString($before, $skip, $before.Length - $skip) } # an older encoding: every byte stays as it is

        $r = Edit-All $text $edits
        $text = $r.Text; $here = $r.Here
        if (-not $here) { continue }
        if ($secretsId) {
            if ($null -eq $dotnet) {
                $dotnet = [string]@(Get-Command dotnet.exe -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object { $_.Path })[0]
                if ($dotnet) { [void](Invoke-Dotnet '' @('--version')); if ($dotnetCode) { $dotnet = '' } }
            }
            if ($dotnet) { foreach ($key in $r.Values.Keys) { Write-Host "  $(if ($Apply) { 'running' } else { 'would run' }): dotnet user-secrets set --id $secretsId, for $key (the value goes in by its input)" } }
            else { Write-Host '  There is no .NET SDK here for "dotnet user-secrets", so the file itself is edited.'; $secretsId = '' }
        }
        if (-not $Apply) {
            # Opening it for writing changes nothing, but tells whether applying would work.
            try { (New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)).Dispose() }
            catch { $problems++; Write-Host "  CAN'T WRITE: $($_.Exception.InnerException.Message) Run it as an administrator, or see what holds the file." -ForegroundColor Yellow }
        }
        if ($Apply) {
            if (-not $backup) {
                $backup = Join-Path $PSScriptRoot ("rekey-backup-{0}-{1:yyyyMMdd-HHmmss}" -f $name, (Get-Date))
                $base = $backup; $n = 1
                while (Test-Path -LiteralPath $backup) { $n++; $backup = "$base-$n" } # from a run in the same second
                Protect-Folder $backup
            }
            $count++
            $copy = '{0:000}-{1}' -f $count, [IO.Path]::GetFileName($path)
            [IO.File]::WriteAllBytes((Join-Path $backup $copy), $before)
            [IO.File]::AppendAllText((Join-Path $backup 'files.txt'), "$copy = $path`r`n")
            if ($secretsId) {
                $pairs = @($r.Values.Keys | ForEach-Object { '"' + (Protect-Text $_ 'json') + '":"' + (Protect-Text $r.Values[$_] 'json') + '"' })
                $out = Invoke-Dotnet ('{' + [string]::Join(',', $pairs) + '}') @('user-secrets', 'set', '--id', $secretsId)
                $after = [IO.File]::ReadAllText($path)
                $kept = @($edits | Where-Object { $new = $values[$_.item]; $new -and $r.Values.ContainsKey($_.location) -and (Edit-Text $after $_).Result -ne 'done' })
                if ($dotnetCode -or $kept.Count) { throw "dotnet user-secrets did not save it. $out" }
                $changes += $here
                continue
            }
            $bytes = [byte[]](@($before | Select-Object -First $skip) + $encoding.GetBytes($text))
            try { Write-Whole $path $bytes }
            catch { $why = $_; try { Write-Whole $path $before } catch { }; throw $why }
            if ([Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) -cne [Convert]::ToBase64String($bytes)) { throw 'The file does not hold what was written to it. Something else changed it at the same time.' }
        }
        $changes += $here
    }
    catch { $problems++; Write-Host "  FAILED: $($_.Exception.Message)" -ForegroundColor Red }
}
Show-ByHand
Write-Host ''
if ($Apply) {
    Write-Host "$changes value(s) changed, $problems problem(s)."
    if ($backup) { Write-Host "The files as they were are in $backup. They hold the old secret: delete them when everything works. files.txt says where each belongs." }
    if ($changes) { Write-Host 'Programs that read their settings only at the start must be restarted.' }
    if ($newText.Trim(',')) { Write-Host 'This script holds new secrets. Delete it when you are done.' }
}
else { Write-Host "DRY RUN, nothing was changed: $changes value(s) would change, $problems problem(s). Run it again with -Apply to change them." }
exit $(if ($problems) { 1 } else { 0 })
