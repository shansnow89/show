param(
    [string]$OutputFolder = [Environment]::GetFolderPath('Desktop')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function ConvertTo-QuotedArgument {
    param([AllowEmptyString()][string]$Value)

    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')

    return '"' + $escaped + '"'
}

$isAdmin = ([Security.Principal.WindowsPrincipal](
    [Security.Principal.WindowsIdentity]::GetCurrent()
)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    if (-not $PSCommandPath) {
        Write-Host 'Save this script as a .ps1 file first.' -ForegroundColor Red
        exit 1
    }

    $exeName = if ($PSVersionTable.PSEdition -eq 'Core') {
        'pwsh.exe'
    } else {
        'powershell.exe'
    }

    $arguments = @(
        '-NoProfile'
        '-ExecutionPolicy'
        'Bypass'
        '-File'
        (ConvertTo-QuotedArgument $PSCommandPath)
        '-OutputFolder'
        (ConvertTo-QuotedArgument $OutputFolder)
    )

    try {
        Start-Process `
            -FilePath (Join-Path $PSHOME $exeName) `
            -ArgumentList ($arguments -join ' ') `
            -Verb RunAs

        exit 0
    }
    catch {
        Write-Host "Elevation failed: $($_.Exception.Message)" -ForegroundColor Red
        Start-Sleep -Seconds 3
        exit 1
    }
}


$script:Netsh = Join-Path $env:WINDIR 'System32\netsh.exe'
$script:Inventory = @()
$script:Status = ''

try {
    $script:PacificTimeZone = [TimeZoneInfo]::FindSystemTimeZoneById(
        'Pacific Standard Time'
    )
}
catch {
    throw 'Pacific timezone could not be loaded.'
}

if (-not (Test-Path -LiteralPath $script:Netsh -PathType Leaf)) {
    throw 'netsh.exe was not found.'
}


function Get-NodeText {
    param(
        [xml]$Xml,
        [string]$Path
    )

    $query = '/' + (($Path -split '/' | ForEach-Object {
        "*[local-name()='$_']"
    }) -join '/')

    $node = $Xml.SelectSingleNode($query)

    if ($node) {
        return [string]$node.InnerText
    }

    return ''
}

function ConvertTo-SafeText {
    param([AllowNull()][string]$Text)

    if ($null -eq $Text) {
        return ''
    }

    return ($Text -replace '\p{C}', '?')
}

function Write-Centered {
    param(
        [string]$Text = '',
        [ConsoleColor]$Color = 'Gray'
    )

    try {
        $width = [Console]::WindowWidth
    }
    catch {
        $width = 80
    }

    $left = [Math]::Max(0, [int](($width - $Text.Length) / 2))

    Write-Host ((' ' * $left) + $Text) -ForegroundColor $Color
}


function ConvertTo-PacificTime {
    param([datetime]$DateTime)

    try {
        if ($DateTime.Kind -eq [DateTimeKind]::Unspecified) {
            $DateTime = [DateTime]::SpecifyKind(
                $DateTime,
                [DateTimeKind]::Local
            )
        }

        $utc = $DateTime.ToUniversalTime()

        $pacific = [TimeZoneInfo]::ConvertTimeFromUtc(
            $utc,
            $script:PacificTimeZone
        )

        $zone = if (
            $script:PacificTimeZone.IsDaylightSavingTime($pacific)
        ) {
            'PDT'
        } else {
            'PST'
        }

        return $pacific.ToString(
            'yyyy-MM-dd hh:mm tt',
            [Globalization.CultureInfo]::InvariantCulture
        ) + " $zone"
    }
    catch {
        return 'Not available'
    }
}


function Get-SecurityType {
    param(
        [string]$Auth,
        [string]$Cipher,
        [string]$OneX,
        [string]$Transition
    )

    switch ($Auth) {
        'open' {
            if ($Cipher -eq 'WEP') { return 'WEP' }
            if ($OneX -eq 'true') { return '802.1X' }
            return 'Open'
        }
        'shared'     { return 'WEP' }
        'WPAPSK'     { return 'WPA-Personal' }
        'WPA'        { return 'WPA-Enterprise' }
        'WPA2PSK'    { return 'WPA2-Personal' }
        'WPA2'       { return 'WPA2-Enterprise' }
        'WPA3SAE' {
            if ($Transition -eq 'true') {
                return 'WPA2/WPA3-Personal'
            }
            return 'WPA3-Personal'
        }
        'WPA3'       { return 'WPA3-Enterprise' }
        'WPA3ENT'    { return 'WPA3-Enterprise' }
        'WPA3ENT192' { return 'WPA3-Enterprise 192' }
        'OWE'        { return 'Enhanced Open' }
        ''           { return 'Unknown' }
        default      { return $Auth }
    }
}


function Get-ConnectionHistory {
    $history = @{}

    try {
        $records = Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
            Id      = 8001
        } -MaxEvents 5000 -ErrorAction Stop

        foreach ($record in $records) {
            try {
                if (-not $record.TimeCreated) {
                    continue
                }

                [xml]$xml = $record.ToXml()

                foreach ($node in $xml.SelectNodes("//*[local-name()='Data']")) {
                    $field = $node.GetAttribute('Name')

                    if (@('ProfileName', 'SSID') -notcontains $field) {
                        continue
                    }

                    $key = [string]$node.InnerText

                    if ($key -and -not $history.ContainsKey($key)) {
                        $history[$key] = $record.TimeCreated
                    }
                }
            }
            catch {
                continue
            }
        }
    }
    catch {
        # History is optional.
    }

    return $history
}


function Get-Inventory {
    $temp = Join-Path ([IO.Path]::GetTempPath()) (
        'SHANSNOW-' + [guid]::NewGuid().ToString('N')
    )

    $created = $false

    try {
        New-Item -ItemType Directory -Path $temp -ErrorAction Stop |
            Out-Null

        $created = $true

        $previousPreference = $ErrorActionPreference

        try {
            $ErrorActionPreference = 'Continue'

            $output = & $script:Netsh wlan export profile key=clear "folder=$temp" 2>&1
            $code = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previousPreference
        }

        $files = @(
            Get-ChildItem -LiteralPath $temp -Filter '*.xml' -File
        )

        if ($code -ne 0 -and $files.Count -eq 0) {
            $message = ($output | Out-String).Trim()

            if (-not $message) {
                $message = "netsh returned exit code $code."
            }

            throw $message
        }

        $history = Get-ConnectionHistory

        $items = @(
            foreach ($file in $files) {
                try {
                    $content = [IO.File]::ReadAllText($file.FullName)
                    [xml]$xml = $content

                    $name = Get-NodeText $xml 'WLANProfile/name'
                    $ssid = Get-NodeText $xml 'WLANProfile/SSIDConfig/SSID/name'

                    if (-not $ssid) {
                        $ssid = $name
                    }

                    if ([string]::IsNullOrWhiteSpace($ssid)) {
                        continue
                    }

                    $security = 'WLANProfile/MSM/security'

                    $auth = Get-NodeText $xml "$security/authEncryption/authentication"
                    $cipher = Get-NodeText $xml "$security/authEncryption/encryption"
                    $oneX = Get-NodeText $xml "$security/authEncryption/useOneX"
                    $protected = Get-NodeText $xml "$security/sharedKey/protected"
                    $key = Get-NodeText $xml "$security/sharedKey/keyMaterial"
                    $mixed = Get-NodeText $xml "$security/authEncryption/transitionMode"

                    $note = ''

                    if ($oneX -eq 'true') {
                        $note = '(802.1X login)'
                    }
                    elseif (
                        $auth -eq 'OWE' -or
                        ($auth -eq 'open' -and $cipher -eq 'none')
                    ) {
                        $note = '(Open network)'
                    }
                    elseif ($protected -eq 'true') {
                        $note = '(Protected)'
                    }
                    elseif (-not $key) {
                        $note = '(Not stored)'
                    }

                    $last = 'Not available'

                    if ($name -and $history.ContainsKey($name)) {
                        $last = ConvertTo-PacificTime $history[$name]
                    }
                    elseif ($ssid -and $history.ContainsKey($ssid)) {
                        $last = ConvertTo-PacificTime $history[$ssid]
                    }

                    [PSCustomObject]@{
                        SSID          = $ssid
                        Password      = if ($note) { $note } else { $key }
                        IsSecret      = [bool](-not $note)
                        Security      = Get-SecurityType $auth $cipher $oneX $mixed
                        LastConnected = $last
                    }
                }
                catch {
                    continue
                }
            }
        )

        return @($items | Sort-Object SSID)
    }
    finally {
        if ($created) {
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                if (-not (Test-Path -LiteralPath $temp)) {
                    break
                }

                Remove-Item -LiteralPath $temp `
                    -Recurse -Force -ErrorAction SilentlyContinue

                if (-not (Test-Path -LiteralPath $temp)) {
                    break
                }

                Start-Sleep -Milliseconds 300
            }

            if (Test-Path -LiteralPath $temp) {
                Write-Warning "Temporary credential files remain: $temp"
            }
        }
    }
}


function Invoke-Scan {
    $script:Inventory = @()
    $script:Status = ''

    try {
        $script:Inventory = @(Get-Inventory)
    }
    catch {
        $script:Inventory = @()
        $script:Status = "Scan error: $($_.Exception.Message)"
    }
}

function Invoke-Wipe {
    $script:Inventory = @()
    $script:Status = ''

    Clear-Host
    Invoke-Scan
}


function Show-Inventory {
    1..4 | ForEach-Object {
        Write-Host ''
    }

    Write-Centered 'S   H   A   N   S   N   O   W' Cyan
    Write-Host ''

    if ($script:Inventory.Count -eq 0) {
        Write-Centered 'No Wi-Fi profiles loaded.' Yellow
        return
    }

    $columns = @(
        'SSID'
        'PASSWORD'
        'LAST CONNECTED'
        'SECURITY TYPE'
    )

    $rows = @(
        foreach ($item in $script:Inventory) {
            [PSCustomObject]@{
                SSID             = ConvertTo-SafeText $item.SSID
                PASSWORD         = ConvertTo-SafeText $item.Password
                'LAST CONNECTED' = $item.LastConnected
                'SECURITY TYPE'  = $item.Security
            }
        }
    )

    $widths = @(
        foreach ($column in $columns) {
            $longest = $column.Length

            foreach ($row in $rows) {
                $longest = [Math]::Max(
                    $longest,
                    ([string]$row.$column).Length
                )
            }

            $longest
        }
    )

    $format = (
        0..3 | ForEach-Object {
            '{' + $_ + ',-' + $widths[$_] + '}'
        }
    ) -join '  '

    $total = ($widths | Measure-Object -Sum).Sum + 6

    try {
        $width = [Console]::WindowWidth
    }
    catch {
        $width = 80
    }

    if ($width -gt 0 -and $total -ge $width) {
        $rows | Format-List | Out-Host
        return
    }

    $rule = '-' * $total

    Write-Centered $rule DarkGray
    Write-Centered ($format -f $columns) White
    Write-Centered $rule DarkGray

    foreach ($row in $rows) {
        Write-Centered (
            $format -f $row.SSID,
            $row.PASSWORD,
            $row.'LAST CONNECTED',
            $row.'SECURITY TYPE'
        ) Gray
    }

    Write-Centered $rule DarkGray
}


function Protect-CsvValue {
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) {
        return ''
    }

    if ($Value -match '^[\s]*[=+\-@]') {
        return "'$Value"
    }

    return $Value
}

function Save-Inventory {
    if ($script:Inventory.Count -eq 0) {
        $script:Status = 'Nothing to save.'
        return
    }

    $confirmation = Read-Host 'Save CSV with PLAINTEXT passwords? (Y/N)'

    if ($confirmation -notmatch '^\s*(y|yes)\s*$') {
        $script:Status = ''
        return
    }

    try {
        $folder = $OutputFolder

        if (
            [string]::IsNullOrWhiteSpace($folder) -or
            -not (Test-Path -LiteralPath $folder -PathType Container)
        ) {
            $folder = [Environment]::GetFolderPath('Desktop')
        }

        if (
            [string]::IsNullOrWhiteSpace($folder) -or
            -not (Test-Path -LiteralPath $folder -PathType Container)
        ) {
            throw 'No valid output folder is available.'
        }

        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
        $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)

        $path = Join-Path $folder "SHANSNOW-WiFi-$stamp-$suffix.csv"

        $export = @(
            foreach ($item in $script:Inventory) {
                [PSCustomObject]@{
                    SSID             = Protect-CsvValue $item.SSID
                    PASSWORD         = Protect-CsvValue $item.Password
                    'SECURITY TYPE'  = Protect-CsvValue $item.Security
                    'LAST CONNECTED' = Protect-CsvValue $item.LastConnected
                }
            }
        )

        $export | Export-Csv `
            -LiteralPath $path `
            -NoTypeInformation `
            -Encoding UTF8 `
            -NoClobber `
            -ErrorAction Stop

        if (
            -not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-Item -LiteralPath $path).Length -eq 0
        ) {
            throw 'CSV verification failed.'
        }

        $script:Status = "Saved: $path"
    }
    catch {
        $script:Status = "Save failed: $($_.Exception.Message)"
    }
}


Invoke-Scan

:menu while ($true) {
    try {
        Clear-Host
        Show-Inventory
    }
    catch {
        Write-Host "Display error: $($_.Exception.Message)" -ForegroundColor Red
    }

    if ($script:Status) {
        Write-Host ''
        Write-Centered $script:Status Yellow
    }

    Write-Host ''

    Write-Centered '[1] SAVE       •       [2] RESCAN       •       [3] WIPE       •       [4] EXIT' Cyan

    Write-Host ''

    try {
        $choice = [Console]::ReadKey($true).KeyChar
    }
    catch {
        break menu
    }

    $script:Status = ''

    switch ([string]$choice) {
        '1' { Save-Inventory }
        '2' { Invoke-Scan }
        '3' { Invoke-Wipe }
        '4' {
            Clear-Host
            exit 0
        }
    }
}
