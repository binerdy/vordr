---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# Maven artifacts are read from the pom.properties in Java archives

## Context and Problem Statement

Java services and web applications ship as jar and war files: a Spring Boot jar with its libraries in `BOOT-INF/lib`,
a war with `WEB-INF/lib`, or a folder of jars. The package inventory did not see them. OSV publishes the advisories for
Maven artifacts (`Maven/all.zip`, named `<groupId>:<artifactId>`).

Maven writes `META-INF/maven/<groupId>/<artifactId>/pom.properties` (group, artifact, version) into every archive it
builds, and a shaded jar keeps those of what was shaded into it.

## Decision Drivers

* As [ADR-0243](0243-nuget-packages-of-dotnet-applications-are-read-from-their-deps-json.md): read, never run, gated
  per ecosystem, nothing changes until the hub takes it.
* Archives can be large and nest: reading must stay bounded and never unpack to disk.
* Maven's version order has its own rules (qualifiers, `-` against `.`), and OSV's ranges are written for it.
* `/usr/share/java` is the distribution's ([ADR-0065](0065-scope-of-package-locations.md)).

## Considered Options

1. Leave Java archives out.
2. Read the `pom.properties` of the archives in a folder and of the jars in their library folders, as a location of
   kind `java-archives`, gated like NuGet.
3. Also guess artifacts from file names and manifest entries (`Implementation-Version`).

## Decision Outcome

Chosen option: **2**, as follows.

* **Location.** A new kind `java-archives`, ecosystem `Maven`: a folder with a `*.jar` or `*.war` that holds Maven's
  properties or library jars. Of each archive among the first 2000 files: every `pom.properties` in it, and those of
  the jars in its `BOOT-INF/lib`, `WEB-INF/lib` or `lib` (one level, at most 2000 per archive, each at most 64 MiB, read
  in memory). The archive's own artifact, the one its file name starts with, is direct; the others carry it in `via`,
  or the file name when it has none. A version Maven did not fill in (`${revision}`) counts as `skipped`.
* **Versions.** Maven's ComparableVersion: items split at `.`, `-` and the change between digits and letters, the
  qualifiers alpha < beta < milestone < rc = cr < snapshot < release (`ga`, `final`) < sp < any other, null items
  trimmed per list. Names are exact.
* **Where.** `packages.detect` adds `/opt/*`, `/opt/*/lib`, `/srv/*`, `webapps` and `webapps/*/WEB-INF/lib` of
  `/opt/*` and `/var/lib/tomcat*`; on Windows `%ProgramFiles%\*`, `%ProgramFiles%\*\lib` and the `webapps` folders of
  `%ProgramFiles%\*`. Ids are `java-<what the stars matched>` and `java-webapps-<…>`. `/usr/share/java` is left out
  deliberately: apt keeps it. Beside another kind in a configured folder it is `-java`.
* **Gate.** `ecosystem:Maven` with `Maven` in `osv.ecosystems`.
* **No updates, no registry.** A fix is `by_hand`.

### Consequences

* Good, because the libraries of Java services and web applications get findings, with the archive they are in.
* Bad, because archives built without Maven's properties (many Gradle builds) are not seen, and jars nested deeper than
  one level are not read.
* Bad, because a Spring Boot jar's libraries are read into memory one at a time, up to 64 MiB each.

### Confirmation

* `internal/versions/maven_test.go::TestMavenOrder`: the examples of Maven's version order specification and the
  qualifier order of ComparableVersion's tests, equal versions, refused ones, pre-releases.
* `internal/inventory/java_test.go`: own artifact direct, shaded and nested ones via it, a war without its own
  artifact via its file name, an unfilled version skipped, a broken nested jar passed over (`TestJavaArchives`); no
  location for a hub without Maven or for jars without Maven's properties (`TestJavaOnlyForAHubThatTakesMaven`).
* `internal/hub/maven_test.go::TestMavenArtifactsAreMatched`: the feature, a release candidate of the fixed version
  affected, `2.15.0.1` past it, the fix `by_hand`.

## Pros and Cons of the Options

### 1. Leave them out

* Good, because nothing changes.
* Bad, because Java applications, a frequent home of exploited libraries, stay unseen.

### 2. pom.properties

* Good, because it names group, artifact and version exactly as OSV does.
* Bad, because it depends on how the archive was built.

### 3. File names and manifests

* Good, because it would see more archives.
* Bad, because a file name or `Implementation-Version` names no group: findings would be guesses.

## More Information

`internal/versions/maven.go`, `internal/inventory/java.go`, `internal/inventory/detect.go`,
`internal/inventory/inventory.go` (`KindJavaArchives`, `classify`, `validEntry`); `design/architecture.md` 11.2.
