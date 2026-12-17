# winget lists two installed copies of one program apart when they match different packages of its sources. The older
# copy then counts as upgradable although the newest version is installed beside it. An upgrade by id takes the copies as
# one package, finds the newest version and has nothing to do (ADR-0235). Get-VordrBeside asks as an upgrade does: the
# version installed beside $p where that is the newest one, "" where an upgrade has something to bring, and also where
# winget gives no single answer: then the package counts as upgradable, as winget's list says.
function Get-VordrBeside($p) {
    try {
        $one = @(Get-WinGetPackage -Id $p.Id -MatchOption Equals)
        if ($one.Count -eq 1) {
            $than = "$($one[0].CompareToVersion("$($p.AvailableVersions[0])"))"
            if ($than -eq 'Equal' -or $than -eq 'Greater') { return "$($one[0].InstalledVersion)" }
        }
    } catch { }
    return ''
}
