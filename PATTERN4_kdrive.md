# PATTERN 4 on kDrive — validator x destructive-consumer matrix

**Refutation check (written first): does it hold?** It fires. kDrive's name/path validators run over the
*lexical* name only, and every destructive consumer rebuilds the path from the *same* name with no containment
predicate. `PlatformInconsistencyCheckerWorker::checkIfPathAndNameAreValid` (platforminconsistencycheckerworker.cpp:182-237)
checks forbidden chars, trailing space, reserved names and length — it never checks `.`/`..`, and
`checkRemoteTree` has no `.`/`..` branch where `checkLocalTree` has one (lines 87-151).

## 1. Counts

| validator | definition | call sites | note |
|---|---|---|---|
| `IoHelper::checkIfPathExists` (+ `WithSameNodeId`) | iohelper.cpp:663 / :692 | **111** in 36 files | existence only — never a containment predicate |
| `PlatformInconsistencyCheckerUtility` units | platforminconsistencycheckerutility.cpp:103-234 | 11 (5 consumer files) | name-level; no `.`/`..` rule |
| `ConflictingFilesCorrector::errorPathIsValid` | conflictingfilescorrector.cpp:141 | 3 (both its consumers) | **the only** destructive consumer that is guarded |
| `Vfs::checkIfPathIsValid` (-> checkIfPathExists) | vfs.cpp:151 | 17 | existence only |
| `ExecutorWorker::isValidDestination` | executorworker.cpp:1269 | 1 | **returns true for every local-side op** (line 1270: `targetSide() != Remote || type() != Create -> true`) |
| `ServerRequests::isPathValidForNewSync` -> `SyncFolderAllowedChecker::check` | serverrequests.cpp:296 / syncfolderallowedchecker.cpp:29 | 2 (addSync :766, isPathValidForNewSync :303) | rule-match only, no exact-`/` rejection |
| `CommonUtility::isDescendantOrEqual` (**the containment predicate**) | utility.cpp:541 | 1 on any destructive path: searchjob.cpp:113 (read-only) | - |
| `isValidFileName` / `isValidSyncDir` / `checkIfPathIsInsideDir` | **absent at 57c3060** | 0 | grep 0 hits, .h and .cpp |

**7 validators / 1 containment predicate. Destructive consumers audited: 19. Guarded by a containment predicate: 1 (ConflictingFilesCorrector).**

## 2. Matrix restricted to destructive consumers

| # | destructive consumer | path source | needs | actually calls | verdict |
|---|---|---|---|---|---|
| 1 | executorworker.cpp:1244 `SyncLocalDeleteJob` (real delete) | update-tree name | containment | `canRun` only (exists + remote presence) | **not called** |
| 2 | executorworker.cpp:1560 delete-on-Move + `setBypassCheck(true)` | same | containment | none (bypassed) | **not called** |
| 3 | downloadjob.cpp:354 `deleteItem` / :564 `moveItem` (symlink & CREATE) | DB path + remote name | containment | `checkIfPathExists` (exists) | **not called** |
| 4 | downloadjob.cpp:369 `createSymlink` | remote `data` as target | containment of target | self-equality only (:359) | **not called** |
| 5 | genericlocaldeletejob.cpp:53 `deleteItemAtomically` | absolute passed in | containment | none ("without any checks", .h:26) | **not called** |
| 6 | blacklistpropagator.cpp:247 `SyncLocalDeleteJob` + bypass | `SyncDb::path` (:191) | containment | `checkIfPathExists` | **not called** |
| 7 | syncpal.cpp:1568 `GenericLocalDeleteJob` hard delete | `SyncDb::path` (:1549) | containment | none | **not called** |
| 8 | syncdfix `tryToFixDbNodeIdsAfterSyncDirChange` syncdb.cpp:2871 | `dbCache.path` (:2861) | containment | none | **not called** |
| 9 | computefsoperationworker.cpp:242/:856 delete-op inference | `SyncDb::path` | containment | `checkIfPathExistsWithSameNodeId` | not called (identity guard partial) |
| 10 | localfilesystemobserverworker.cpp:447 Move op | `SyncDb::path` (:436) | containment | none | not called (not itself destructive) |
| 11 | executorworker.cpp:1053/:1058 `getPathFromDb` -> move | `SyncDb::path` | containment | renameItem's `checkIfPathTraversesLink` only | not called (containment still absent) |
| 12 | localfolderdialog.cpp:244 / adddrivelocalfolderwidget.cpp:312 `QDir(dirPath).canonicalPath()` | **typed** path (DontResolveSymlinks) | canonicalize | `isPathValidForNewSync` -> rules; `addSync` -> rules only | **not called** (path stored uncanonicalized; `isDiskRootFolder` skipped for Advanced) |
| 13 | addSync `createDirectory` serverrequests.cpp:778 | typed path | rules + root rejection | rules only | partial (no symlink/root check) |
| 14 | localmovejob.cpp:85 / localcreatedirjob.cpp:60 | caller path | containment | `checkIfPathExists` | not called |
| 15 | virtualfilescleaner.cpp:113/:276 | `DirectoryIterator` (no symlink follow) | containment | none | not called (bounded by iterator) |
| 16 | ConflictingFilesCorrector (delete+move) | ParmsDb `Error` paths | containment | `errorPathIsValid` + `getPathWithCanonicalParent` | **called — guarded** |

## 3. Verdict

kDrive defines seven validators but only one containment predicate, and the destructive consumers that need it —
the executor's delete (1244), the download-to-DB-path pair (354/564), the symlink target (369) and both whole-drive
hard-delete migrations (syncpal.cpp:1568, syncdb.cpp:2871) — never call it, because the name validators
(`checkIfPathAndNameAreValid`) reject characters, reserved names and length while never rejecting `.` or `..`,
and `checkRemoteTree` has no `.`/`..` branch where `checkLocalTree` does.

*States: STABLE (matrix complete). Inert — no build, no vendor traffic, no lab used. Predicate behaviour verified by
porting utility.cpp:541, not by executing kDrive.*
