# winget lists two installed copies of one program apart when they match different packages of its sources. The older
# copy then counts as upgradable although the newest version is installed beside it. An upgrade by id takes the copies as
# one package, finds the newest version and has nothing to do (ADR-0235). Get-VordrNewest asks as an upgrade does: the
# package installed beside $p where that is the newest version, nothing where an upgrade has something to bring, and also
# where winget gives no single answer: then the package counts as upgradable, as winget's list says. Get-VordrBeside is
# the version of it, or ''.
function Get-VordrNewest($p) {
    try {
        $one = @(Get-WinGetPackage -Id $p.Id -MatchOption Equals)
        if ($one.Count -eq 1) {
            $than = "$($one[0].CompareToVersion("$($p.AvailableVersions[0])"))"
            if ($than -eq 'Equal' -or $than -eq 'Greater') { return $one[0] }
        }
    } catch { }
}
function Get-VordrBeside($p) {
    $newest = Get-VordrNewest $p
    if ($newest) { return "$($newest.InstalledVersion)" }
    return ''
}
