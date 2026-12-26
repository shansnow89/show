[CmdletBinding()]
param(
    [string]$OutputFolder = [Environment]::GetFolderPath('Desktop')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:State = [ordered]@{
    Inventory       = @()
    Status          = ''
    Interfaces      = @()
    ScanErrors      = @()
    WlanApi         = $null
    PacificTimeZone = $null
    IsAsciiHost     = $false
    HostWidth       = 80
    OutputFolder    = $OutputFolder
    ApiReady        = $false
}

function ConvertTo-QuotedArgument {
    param([AllowEmptyString()][string]$Value)
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Test-Administrator {
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Invoke-SelfElevation {
    if (-not $PSCommandPath) {
        try { Write-Host 'Save this script as a .ps1 file first.' -ForegroundColor Red } catch { }
        exit 1
    }

    $exeName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }

    $arguments = @(
        '-NoProfile'
        '-ExecutionPolicy'; 'Bypass'
        '-File';            (ConvertTo-QuotedArgument $PSCommandPath)
        '-OutputFolder';    (ConvertTo-QuotedArgument $script:State.OutputFolder)
    )

    try {
        Start-Process -FilePath (Join-Path $PSHOME $exeName) `
                      -ArgumentList ($arguments -join ' ') `
                      -Verb RunAs -ErrorAction Stop
        exit 0
    }
    catch {
        try { Write-Host ("Elevation failed: " + $_.Exception.Message) -ForegroundColor Red } catch { }
        Start-Sleep -Seconds 3
        exit 1
    }
}

function Initialize-Environment {
    try {
        $script:State.PacificTimeZone = [TimeZoneInfo]::FindSystemTimeZoneById('Pacific Standard Time')
    }
    catch { $script:State.PacificTimeZone = $null }

    try {
        if ([Console]::IsOutputRedirected) { $script:State.IsAsciiHost = $true }
        elseif ([Console]::OutputEncoding.CodePage -lt 65001) { $script:State.IsAsciiHost = $true }
    }
    catch { $script:State.IsAsciiHost = $true }

    try {
        $w = [int]$Host.UI.RawUI.WindowSize.Width
        if ($w -ge 20) { $script:State.HostWidth = $w }
    }
    catch { $script:State.HostWidth = 80 }
}

$nativeSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

public class ShansnowWlanProfile
{
    public string InterfaceName { get; set; }
    public string InterfaceGuid { get; set; }
    public string ProfileName   { get; set; }
    public string Xml           { get; set; }
    public string Error         { get; set; }
}

public static class ShansnowWlanApi
{
    private const uint WLAN_CLIENT_VERSION            = 2;
    private const uint WLAN_PROFILE_GET_PLAINTEXT_KEY = 4;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_INTERFACE_INFO
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string InterfaceDescription;
        public int InterfaceState;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WLAN_PROFILE_INFO
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string ProfileName;
        public uint Flags;
    }

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanGetProfileList(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pReserved, out IntPtr ppProfileList);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanGetProfile(IntPtr hClientHandle, ref Guid pInterfaceGuid, string strProfileName, IntPtr pReserved, out IntPtr pstrProfileXml, ref uint pdwFlags, IntPtr pdwGrantedAccess);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    private static void Check(uint status, string operation)
    {
        if (status != 0)
            throw new Win32Exception((int)status, operation + " failed");
    }

    public static List<ShansnowWlanProfile> GetProfiles()
    {
        List<ShansnowWlanProfile> results = new List<ShansnowWlanProfile>();
        IntPtr client        = IntPtr.Zero;
        IntPtr interfaceList = IntPtr.Zero;
        uint negotiatedVersion;

        try
        {
            Check(WlanOpenHandle(WLAN_CLIENT_VERSION, IntPtr.Zero, out negotiatedVersion, out client), "Opening WLAN client");
            Check(WlanEnumInterfaces(client, IntPtr.Zero, out interfaceList), "Enumerating wireless interfaces");

            int count  = Marshal.ReadInt32(interfaceList, 0);
            int offset = 8;
            int size   = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));

            for (int i = 0; i < count; i++)
            {
                IntPtr itemPointer = IntPtr.Add(interfaceList, offset + (i * size));
                WLAN_INTERFACE_INFO info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPointer, typeof(WLAN_INTERFACE_INFO));
                IntPtr profileList = IntPtr.Zero;

                try
                {
                    Check(WlanGetProfileList(client, ref info.InterfaceGuid, IntPtr.Zero, out profileList), "Reading WLAN profile list");

                    int profileCount  = Marshal.ReadInt32(profileList, 0);
                    int profileOffset = 8;
                    int profileSize   = Marshal.SizeOf(typeof(WLAN_PROFILE_INFO));

                    for (int p = 0; p < profileCount; p++)
                    {
                        IntPtr profilePointer = IntPtr.Add(profileList, profileOffset + (p * profileSize));
                        WLAN_PROFILE_INFO profile = (WLAN_PROFILE_INFO)Marshal.PtrToStructure(profilePointer, typeof(WLAN_PROFILE_INFO));

                        ShansnowWlanProfile record = new ShansnowWlanProfile
                        {
                            InterfaceName = info.InterfaceDescription,
                            InterfaceGuid = info.InterfaceGuid.ToString(),
                            ProfileName   = profile.ProfileName,
                            Xml           = "",
                            Error         = ""
                        };

                        IntPtr xmlPointer = IntPtr.Zero;
                        try
                        {
                            uint flags  = WLAN_PROFILE_GET_PLAINTEXT_KEY;
                            uint status = WlanGetProfile(client, ref info.InterfaceGuid, profile.ProfileName, IntPtr.Zero, out xmlPointer, ref flags, IntPtr.Zero);

                            if (status != 0)
                            {
                                if (xmlPointer != IntPtr.Zero) { WlanFreeMemory(xmlPointer); xmlPointer = IntPtr.Zero; }
                                flags  = 0;
                                status = WlanGetProfile(client, ref info.InterfaceGuid, profile.ProfileName, IntPtr.Zero, out xmlPointer, ref flags, IntPtr.Zero);
                            }

                            Check(status, "Reading profile " + profile.ProfileName);

                            if (xmlPointer != IntPtr.Zero)
                                record.Xml = Marshal.PtrToStringUni(xmlPointer);
                        }
                        catch (Exception ex) { record.Error = ex.Message; }
                        finally { if (xmlPointer != IntPtr.Zero) WlanFreeMemory(xmlPointer); }

                        results.Add(record);
                    }
                }
                catch (Exception ex)
                {
                    results.Add(new ShansnowWlanProfile
                    {
                        InterfaceName = info.InterfaceDescription,
                        InterfaceGuid = info.InterfaceGuid.ToString(),
                        ProfileName   = "",
                        Xml           = "",
                        Error         = ex.Message
                    });
                }
                finally { if (profileList != IntPtr.Zero) WlanFreeMemory(profileList); }
            }
        }
        finally
        {
            if (interfaceList != IntPtr.Zero) WlanFreeMemory(interfaceList);
            if (client        != IntPtr.Zero) WlanCloseHandle(client, IntPtr.Zero);
        }

        return results;
    }
}
'@

function Initialize-WlanApi {
    try {
        if (-not ('ShansnowWlanApi' -as [type])) {
            Add-Type -TypeDefinition $nativeSource -ErrorAction Stop
        }
        $script:State.WlanApi  = [ShansnowWlanApi]
        $script:State.ApiReady = $true
    }
    catch {
        $script:State.WlanApi  = $null
        $script:State.ApiReady = $false
    }
}

function Get-NodeText {
    param([xml]$Xml, [string]$Path)
    if ($null -eq $Xml -or [string]::IsNullOrWhiteSpace($Path)) { return '' }

    $segments   = $Path -split '/'
    $queryParts = @()
    foreach ($seg in $segments) { $queryParts += "*[local-name()='$seg']" }
    $query = '/' + ($queryParts -join '/')

    $node = $Xml.SelectSingleNode($query)
    if ($null -ne $node) { return [string]$node.InnerText }
    return ''
}

function ConvertTo-SafeText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    return ($Text -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '?')
}

function ConvertTo-PacificTime {
    param([datetime]$DateTime)
    if ($null -eq $script:State.PacificTimeZone) {
        return $DateTime.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') + ' UTC'
    }
    try {
        $utc     = $DateTime.ToUniversalTime()
        $pacific = [TimeZoneInfo]::ConvertTimeFromUtc($utc, $script:State.PacificTimeZone)
        $zone    = if ($script:State.PacificTimeZone.IsDaylightSavingTime($pacific)) { 'PDT' } else { 'PST' }
        return $pacific.ToString('yyyy-MM-dd hh:mm tt', [Globalization.CultureInfo]::InvariantCulture) + ' ' + $zone
    }
    catch { return 'Not available' }
}

function Get-SecurityType {
    param([string]$Auth, [string]$Cipher, [string]$OneX, [string]$Transition)

    $auth   = $Auth.Trim()
    $cipher = $Cipher.Trim()
    $oneX   = $OneX.Trim()

    switch -Regex ($auth) {
        '^open$' {
            if ($oneX -eq 'true')  { return '802.1X' }
            if ($cipher -eq 'WEP') { return 'WEP' }
            return 'Open'
        }
        '^shared$'     { return 'WEP' }
        '^WPAPSK$'     { return 'WPA-Personal' }
        '^WPA$'        { return 'WPA-Enterprise' }
        '^WPA2PSK$'    { return 'WPA2-Personal' }
        '^WPA2$'       { return 'WPA2-Enterprise' }
        '^WPA3SAE$'    {
            if ($Transition -eq 'true') { return 'WPA2/WPA3-Personal' }
            return 'WPA3-Personal'
        }
        '^WPA3ENT192$' { return 'WPA3-Enterprise 192' }
        '^WPA3ENT$'    { return 'WPA3-Enterprise' }
        '^WPA3$'       { return 'WPA3-Enterprise' }
        '^OWE$'        { return 'Enhanced Open' }
        '^$'           { return 'Unknown' }
        default        { return $auth }
    }
}

function Get-ConnectionHistory {
    $history = @{}

    try {
        $records = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
            Id      = 8001
        } -MaxEvents 5000 -ErrorAction Stop)

        foreach ($record in $records) {
            if (-not $record.TimeCreated) { continue }

            try {
                [xml]$eventXml = $record.ToXml()
                $profileName = ''
                $ssid        = ''

                foreach ($node in $eventXml.SelectNodes("//*[local-name()='Data']")) {
                    $field = $node.GetAttribute('Name')
                    if     ($field -eq 'ProfileName') { $profileName = [string]$node.InnerText }
                    elseif ($field -eq 'SSID')        { $ssid        = [string]$node.InnerText }
                }

                foreach ($key in @($profileName, $ssid)) {
                    if (-not [string]::IsNullOrWhiteSpace($key) -and -not $history.ContainsKey($key)) {
                        $history[$key] = $record.TimeCreated
                    }
                }
            }
            catch { continue }
        }
    }
    catch { }

    return $history
}

function Get-Inventory {
    $items   = New-Object 'System.Collections.Generic.List[object]'
    $errors  = New-Object 'System.Collections.Generic.List[string]'
    $history = Get-ConnectionHistory

    $nativeProfiles = @()
    if ($script:State.ApiReady -and $null -ne $script:State.WlanApi) {
        try {
            $nativeList = $script:State.WlanApi::GetProfiles()
            if ($null -ne $nativeList) {
                foreach ($np in $nativeList) { $nativeProfiles += $np }
            }
        }
        catch { $errors.Add("WLAN API call failed: $($_.Exception.Message)") }
    }
    else {
        $errors.Add("WLAN API is not available.")
    }

    $ifaceNames = @()
    foreach ($np in $nativeProfiles) {
        if (-not [string]::IsNullOrWhiteSpace($np.InterfaceGuid)) {
            if ($ifaceNames -notcontains $np.InterfaceName) { $ifaceNames += $np.InterfaceName }
        }
    }
    $script:State.Interfaces = $ifaceNames

    $seen = @{}

    foreach ($profile in $nativeProfiles) {
        if ($profile.Error) {
            $errors.Add("$($profile.InterfaceName): $($profile.Error)")
            continue
        }
        if ([string]::IsNullOrWhiteSpace($profile.Xml)) { continue }

        try {
            [xml]$xml = $profile.Xml

            $name = Get-NodeText $xml 'WLANProfile/name'
            $ssid = Get-NodeText $xml 'WLANProfile/SSIDConfig/SSID/name'
            if ([string]::IsNullOrWhiteSpace($ssid)) { $ssid = $name }

            if ([string]::IsNullOrWhiteSpace($ssid)) {
                $errors.Add("Skipped unnamed profile on $($profile.InterfaceName).")
                continue
            }

            $security   = 'WLANProfile/MSM/security'
            $auth       = Get-NodeText $xml "$security/authEncryption/authentication"
            $cipher     = Get-NodeText $xml "$security/authEncryption/encryption"
            $oneX       = Get-NodeText $xml "$security/authEncryption/useOneX"
            $protected  = Get-NodeText $xml "$security/sharedKey/protected"
            $key        = Get-NodeText $xml "$security/sharedKey/keyMaterial"
            $transition = Get-NodeText $xml "$security/authEncryption/transitionMode"

            $password = ''
            $isSecret = $false

            if ($oneX -eq 'true') { $password = '(802.1X login)' }
            elseif ($auth -eq 'OWE' -or ($auth -eq 'open' -and $cipher -eq 'none')) { $password = '(Open network)' }
            elseif ($protected -eq 'true') { $password = '(Protected)' }
            elseif ([string]::IsNullOrEmpty($key)) { $password = '(Not stored)' }
            else { $password = $key; $isSecret = $true }

            $last = 'Not available'
            if ($name -and $history.ContainsKey($name))   { $last = ConvertTo-PacificTime $history[$name] }
            elseif ($ssid -and $history.ContainsKey($ssid)) { $last = ConvertTo-PacificTime $history[$ssid] }

            $identity = '{0}|{1}' -f $name, $ssid
            if ($seen.ContainsKey($identity)) {
                $existing = $seen[$identity]
                if (-not $existing.IsSecret -and $isSecret) {
                    $existing.Password = $password
                    $existing.IsSecret = $true
                }
                continue
            }

            $item = [PSCustomObject]@{
                SSID          = $ssid
                Password      = $password
                IsSecret      = $isSecret
                Security      = Get-SecurityType $auth $cipher $oneX $transition
                LastConnected = $last
                ProfileName   = $name
                Interface     = $profile.InterfaceName
            }
            $seen[$identity] = $item
            $items.Add($item)
        }
        catch {
            $errors.Add("Profile '$($profile.ProfileName)': $($_.Exception.Message)")
            continue
        }
    }

    $script:State.ScanErrors = @($errors)
    return @($items | Sort-Object SSID, ProfileName)
}

function Invoke-Scan {
    $script:State.Inventory  = @()
    $script:State.Status     = ''
    $script:State.ScanErrors = @()
    $script:State.Interfaces = @()

    try {
        $script:State.Inventory = @(Get-Inventory)

        if ($script:State.Inventory.Count -eq 0) {
            if ($script:State.ScanErrors.Count -gt 0) {
                $script:State.Status = 'No profiles loaded. Some profiles could not be read.'
            }
            elseif ($script:State.Interfaces.Count -eq 0) {
                $script:State.Status = 'No wireless interfaces detected.'
            }
            else {
                $script:State.Status = 'No saved Wi-Fi profiles found.'
            }
        }
        elseif ($script:State.ScanErrors.Count -gt 0) {
            $script:State.Status = "$($script:State.Inventory.Count) profile(s) loaded. $($script:State.ScanErrors.Count) warning(s)."
        }
    }
    catch {
        $script:State.Inventory = @()
        $script:State.Status    = "Scan error: $($_.Exception.Message)"
    }
}

function Invoke-Wipe {
    $script:State.Inventory  = @()
    $script:State.Status     = 'Inventory cleared from memory. Rescan to reload.'
    $script:State.ScanErrors = @()
}

function Get-LiveWidth {
    try {
        $w = [int]$Host.UI.RawUI.WindowSize.Width
        if ($w -ge 20) { return $w }
    }
    catch { }
    return $script:State.HostWidth
}

function Write-Centered {
    param(
        [AllowNull()][AllowEmptyString()][string]$Text = '',
        [ConsoleColor]$Color = 'Gray'
    )

    if ($null -eq $Text) { $Text = '' }

    $width = Get-LiveWidth
    if ($Text.Length -gt $width) { $Text = $Text.Substring(0, $width) }

    $padLeft = [Math]::Max(0, [int](($width - $Text.Length) / 2))
    $line    = (' ' * $padLeft) + $Text

    try { Write-Host $line -ForegroundColor $Color }
    catch { }
}

function Show-Inventory {
    1..4 | ForEach-Object { Write-Host '' }

    Write-Centered 'S   H   A   N   S   N   O   W' Cyan
    Write-Host ''

    if ($script:State.Inventory.Count -eq 0) {
        Write-Centered 'No Wi-Fi profiles loaded.' Yellow
        return
    }

    $columns = @('SSID', 'PASSWORD', 'LAST CONNECTED', 'SECURITY TYPE')

    $rows = @(
        foreach ($item in $script:State.Inventory) {
            [PSCustomObject]@{
                'SSID'           = ConvertTo-SafeText $item.SSID
                'PASSWORD'       = ConvertTo-SafeText $item.Password
                'LAST CONNECTED' = $item.LastConnected
                'SECURITY TYPE'  = $item.Security
            }
        }
    )

    $widths = @()
    foreach ($column in $columns) {
        $longest = $column.Length
        foreach ($row in $rows) {
            $cellText = [string]$row.$column
            if ($cellText.Length -gt $longest) { $longest = $cellText.Length }
        }
        $widths += $longest
    }

    $consoleWidth = Get-LiveWidth
    $total        = 6
    foreach ($w in $widths) { $total += $w }

    if ($total -ge $consoleWidth) {
        $widths = @(24, 24, 21, 24)
        $total  = 6
        foreach ($w in $widths) { $total += $w }

        if ($total -ge $consoleWidth) {
            foreach ($row in $rows) {
                Write-Centered "SSID: $($row.SSID)" Gray
                Write-Centered "PASSWORD: $($row.PASSWORD)" Gray
                Write-Centered "LAST CONNECTED: $($row.'LAST CONNECTED')" Gray
                Write-Centered "SECURITY: $($row.'SECURITY TYPE')" Gray
                Write-Host ''
            }
            return
        }
    }

    $formatParts = @()
    for ($i = 0; $i -lt 4; $i++) { $formatParts += ('{' + $i + ',-' + $widths[$i] + '}') }
    $format = $formatParts -join '  '

    $rule = '-' * $total

    Write-Centered $rule DarkGray
    Write-Centered ($format -f $columns[0], $columns[1], $columns[2], $columns[3]) White
    Write-Centered $rule DarkGray

    foreach ($row in $rows) {
        $values = @(
            [string]$row.SSID,
            [string]$row.PASSWORD,
            [string]$row.'LAST CONNECTED',
            [string]$row.'SECURITY TYPE'
        )

        for ($i = 0; $i -lt 4; $i++) {
            if ($values[$i].Length -gt $widths[$i]) {
                if ($widths[$i] -gt 3) {
                    $values[$i] = $values[$i].Substring(0, $widths[$i] - 3) + '...'
                }
                else {
                    $values[$i] = $values[$i].Substring(0, $widths[$i])
                }
            }
        }

        Write-Centered ($format -f $values[0], $values[1], $values[2], $values[3]) Gray
    }

    Write-Centered $rule DarkGray
}

function Show-MainMenu {
    $width  = Get-LiveWidth
    $full   = '[1] SAVE  |  [2] RESCAN  |  [3] WIPE  |  [4] EXIT'
    $split1 = '[1] SAVE  |  [2] RESCAN'
    $split2 = '[3] WIPE  |  [4] EXIT'

    if ($full.Length + 2 -le $width) {
        Write-Centered $full Cyan
    }
    else {
        Write-Centered $split1 Cyan
        Write-Centered $split2 Cyan
    }
}

function Protect-CsvValue {
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -match '^\s*[=+\-@]') { return "'$Value" }
    return $Value
}

function Save-Inventory {
    if ($script:State.Inventory.Count -eq 0) {
        $script:State.Status = 'Nothing to save.'
        return
    }

    $confirmation = ''
    try { $confirmation = Read-Host 'Save CSV with PLAINTEXT passwords? (Y/N)' }
    catch { $script:State.Status = 'Input unavailable.'; return }

    if ($confirmation -notmatch '^\s*(y|yes)\s*$') {
        $script:State.Status = ''
        return
    }

    try {
        $folder = $script:State.OutputFolder

        if ([string]::IsNullOrWhiteSpace($folder) -or
            -not (Test-Path -LiteralPath $folder -PathType Container)) {
            $folder = [Environment]::GetFolderPath('Desktop')
        }

        if ([string]::IsNullOrWhiteSpace($folder) -or
            -not (Test-Path -LiteralPath $folder -PathType Container)) {
            throw 'No valid output folder is available.'
        }

        $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
        $suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $path   = Join-Path $folder ("SHANSNOW-WiFi-$stamp-$suffix.csv")

        $export = @(
            foreach ($item in $script:State.Inventory) {
                [PSCustomObject]@{
                    'SSID'           = Protect-CsvValue $item.SSID
                    'PASSWORD'       = Protect-CsvValue $item.Password
                    'SECURITY TYPE'  = Protect-CsvValue $item.Security
                    'LAST CONNECTED' = Protect-CsvValue $item.LastConnected
                }
            }
        )

        $export | Export-Csv -LiteralPath $path `
                             -NoTypeInformation `
                             -Encoding UTF8 `
                             -ErrorAction Stop

        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-Item -LiteralPath $path).Length -eq 0) {
            throw 'CSV verification failed.'
        }

        $verification = @(Import-Csv -LiteralPath $path -ErrorAction Stop)
        if ($verification.Count -ne $export.Count) {
            throw 'CSV row-count verification failed.'
        }

        $script:State.Status = "Saved: $path"
    }
    catch {
        $script:State.Status = "Save failed: $($_.Exception.Message)"
    }
}

function Read-MenuChoice {
    try {
        $ki = [Console]::ReadKey($true)
        if ($ki.KeyChar -match '^[1-4]$') { return [string]$ki.KeyChar }
        return ''
    }
    catch {
        try {
            $line = Read-Host 'Select an option (1-4)'
            if ($line -match '^\s*[1-4]\s*$') { return $line.Trim() }
            return ''
        }
        catch { return '' }
    }
}

function Start-Main {
    Invoke-Scan

    while ($true) {
        try { Clear-Host } catch { }

        try { Show-Inventory }
        catch { Write-Host ("Display error: " + $_.Exception.Message) -ForegroundColor Red }

        if ($script:State.Status) {
            Write-Host ''
            Write-Centered $script:State.Status Yellow
        }

        Write-Host ''
        Show-MainMenu
        Write-Host ''

        $choice = Read-MenuChoice
        $script:State.Status = ''

        switch ($choice) {
            '1' { Save-Inventory }
            '2' { Invoke-Scan }
            '3' { Invoke-Wipe }
            '4' {
                try { Clear-Host } catch { }
                exit 0
            }
            default {
                $script:State.Status = 'Invalid selection.'
            }
        }
    }
}

Initialize-Environment
Initialize-WlanApi

if (-not (Test-Administrator)) {
    Invoke-SelfElevation
}

try {
    Start-Main
}
catch {
    $fatal = 'FATAL: ' + $_.Exception.Message
    try { Write-Host $fatal -ForegroundColor Red } catch { }
    exit 1
}
