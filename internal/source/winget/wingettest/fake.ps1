# A stand-in for Microsoft.WinGet.Client, put before a script under test: functions win over cmdlets, so the script
# asks these and no module is loaded. What winget lists with two copies of a program: each copy on its own in the whole
# list, both as one package when asked for the id.
class FakePackage {
    [string]$Id; [string]$Name; [string]$InstalledVersion; [string[]]$AvailableVersions; [bool]$IsUpdateAvailable
    [string]$Source; [object]$CatalogPackageCOM
    [string] CompareToVersion([string]$than) {
        if ($this.InstalledVersion -eq 'Unknown') { return 'Unknown' }
        return @('Lesser', 'Equal', 'Greater')[1 + ([version]$this.InstalledVersion).CompareTo([version]$than)]
    }
}
# Its entry in the uninstall list is "<id> <installed>" in lower case, except for a package of the store, which has none.
function New-Package($id, $installed, $available, $update) {
    $codes = @("$id $installed".ToLowerInvariant())
    if ($id -eq 'Example.Current') { $codes = @() }
    [FakePackage]@{ Id = $id; Name = "$id name"; InstalledVersion = $installed; AvailableVersions = @($available, '0.1')
        IsUpdateAvailable = $update; Source = 'winget'
        CatalogPackageCOM = [pscustomobject]@{ InstalledVersion = [pscustomobject]@{ ProductCodes = $codes } } }
}
function Get-Module { [pscustomobject]@{ Version = [version]'1.29.380'; Path = 'fake' } }
function Import-Module { }
function Get-WinGetVersion { 'v1.29.380' }
function Get-WinGetPackage($Id, $MatchOption) {
    if (-not $Id) {
        New-Package 'Example.Single' '1.0' '2.0' $true       # one copy, an update
        New-Package 'Example.Current' '3.0' '3.0' $false     # one copy, up to date
        New-Package 'Example.Copies' '4.1.0' '4.1.1' $true   # an older copy ...
        New-Package 'Example.Copies' '4.1.1' '4.1.1' $false  # ... and the newest beside it
        New-Package 'Example.Ahead' '5.0' '5.1' $true        # an older copy, and one newer than winget offers
        New-Package 'Example.Behind' '6.0' '6.2' $true       # two older copies
        New-Package 'Example.Two' '7.0' '7.1' $true          # asked for the id, winget names two packages
        New-Package 'Example.Error' '8.0' '8.1' $true        # asked for the id, winget fails
        New-Package 'Example.Unknown' 'Unknown' '9.0' $true  # winget does not know the installed version
        return
    }
    if ($MatchOption -ne 'Equals') { throw "asked with $MatchOption, an upgrade asks with Equals" }
    switch ($Id) {
        'Example.Single' { New-Package $Id '1.0' '2.0' $true }
        'Example.Copies' { New-Package $Id '4.1.1' '4.1.1' $false }
        'Example.Ahead' { New-Package $Id '5.2' '5.1' $false }
        'Example.Behind' { New-Package $Id '6.1' '6.2' $true }
        'Example.Two' { New-Package $Id '7.1' '7.1' $false; New-Package $Id '7.0' '7.1' $true }
        'Example.Unknown' { New-Package $Id 'Unknown' '9.0' $true }
        default { throw 'winget gave no answer' }
    }
}
