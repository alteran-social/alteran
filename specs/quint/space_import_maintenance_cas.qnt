// @quint-max-steps 7
// @quint-mutation mutatedStep_swapDropsStagingCountGuard inv_swap_sethash_and_records_consistent 7
// @quint-mutation mutatedStep_pruneDropsDeletedNullGuard inv_authority_tombstone_never_pruned 7
// @quint-mutation mutatedStep_swapDropsMemberDigestGuard inv_published_records_consistent 7
//
// Domain 2b: Staged repo import FSM, CAS swap (Bugs 8 & 9), non-publishing
// meta archive (Proposal 0016), clearSpaceRecords (PUBLISHED_COLLECTIONS +
// emptiedAt), and periodic maintenance pruning (staging, empty repos, writers).
// Uses pure map-free abelian LtHash scalars (sum*/cnt* per fixed key) for fast QF_LIA verification.

module space_import_maintenance_cas {
  type StepLog = {
    operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str,
  }
  type SpaceRow = {
    exists: bool, deletedAt: int, policy: str, memberM1: bool, metaPendingImport: bool, removedWriterAt: int,
  }
  type RepoRow = {
    exists: bool, rev: int, emptiedAt: int, oplogCount: int,
    r1Ver: int, r2Ver: int, polVer: int, m1Ver: int, recPolCode: int,
    sumR1: int, sumR2: int, sumPol: int, sumM1: int,
    cntR1: int, cntR2: int, cntPol: int, cntM1: int,
  }
  type ImportRow = {
    stage: str, space: str, createdAt: int, expUserCnt: int, expBlobCnt: int, expPubCnt: int,
    stR1: int, stR2: int, stBlobR1: bool, stBlobR2: bool, stPol: int, stPolCode: int, stM1: int,
    snapRepoExists: bool, snapRepoRev: int, snapPolicy: str, snapMemberM1: bool, snapClock: int,
    snapSumR1: int, snapSumR2: int, snapSumPol: int, snapSumM1: int, wasVerified: bool,
  }
  type ClearSnap = { armed: bool, space: str, expRev: int, snapClock: int, keptPolVer: int, keptPolCode: int, keptM1Ver: int }

  pure val SPACES: Set[str] = Set("authSpace", "remoteSpace")
  pure val IMPORTS: Set[str] = Set("imp1", "imp2")
  pure val USER_RECS: Set[str] = Set("r1", "r2")
  pure val POLICIES: Set[str] = Set("personal", "member_tf", "member_tt")
  pure val CLOCK_MAX: int = 3
  pure val STAGING_TTL: int = 1
  pure val RETENTION: int = 2

  pure def isAuthority(sp: str): bool = sp == "authSpace"
  pure def isPolicyPublished(p: str): bool = p == "member_tf" or p == "member_tt"
  pure def areMembersPublished(p: str): bool = p == "member_tt"
  pure def policyCode(p: str): int = if (p == "personal") 1 else if (p == "member_tf") 2 else if (p == "member_tt") 3 else 0
  pure def cntDelta(prevV: int, nextV: int): int = (if (nextV > 0) 1 else 0) - (if (prevV > 0) 1 else 0)
  pure def userStageCount(ir: ImportRow): int = (if (ir.stR1 > 0) 1 else 0) + (if (ir.stR2 > 0) 1 else 0)
  pure def recStageCount(ir: ImportRow): int = userStageCount(ir) + (if (ir.stPol > 0) 1 else 0) + (if (ir.stM1 > 0) 1 else 0)
  pure def blobStageCount(ir: ImportRow): int = (if (ir.stBlobR1) 1 else 0) + (if (ir.stBlobR2) 1 else 0)
  pure def repoIsEmpty(r: RepoRow): bool = r.r1Ver == 0 and r.r2Ver == 0 and r.polVer == 0 and r.m1Ver == 0
  pure def repoSetHashOk(r: RepoRow): bool =
    if (r.exists)
      r.sumR1 == r.r1Ver and r.cntR1 == (if (r.r1Ver > 0) 1 else 0) and
      r.sumR2 == r.r2Ver and r.cntR2 == (if (r.r2Ver > 0) 1 else 0) and
      r.sumPol == r.polVer and r.cntPol == (if (r.polVer > 0) 1 else 0) and
      r.sumM1 == r.m1Ver and r.cntM1 == (if (r.m1Ver > 0) 1 else 0) and
      (r.emptiedAt != -1 implies repoIsEmpty(r))
    else
      repoIsEmpty(r) and r.oplogCount == 0 and
      r.sumR1 == 0 and r.sumR2 == 0 and r.sumPol == 0 and r.sumM1 == 0 and
      r.cntR1 == 0 and r.cntR2 == 0 and r.cntPol == 0 and r.cntM1 == 0
  pure def clearStagedRows(ir: ImportRow, nextStage: str): ImportRow = {
    ...ir, stage: nextStage, stR1: 0, stR2: 0, stBlobR1: false, stBlobR2: false, stPol: 0, stPolCode: 0, stM1: 0,
  }

  pure val EMPTY_SPACE: SpaceRow = {
    exists: false, deletedAt: -1, policy: "none", memberM1: false, metaPendingImport: false, removedWriterAt: -1,
  }
  pure val EMPTY_REPO: RepoRow = {
    exists: false, rev: 0, emptiedAt: -1, oplogCount: 0, r1Ver: 0, r2Ver: 0, polVer: 0, m1Ver: 0, recPolCode: 0,
    sumR1: 0, sumR2: 0, sumPol: 0, sumM1: 0, cntR1: 0, cntR2: 0, cntPol: 0, cntM1: 0,
  }
  pure val IDLE_IMPORT: ImportRow = {
    stage: "idle", space: "", createdAt: -1, expUserCnt: 0, expBlobCnt: 0, expPubCnt: 0,
    stR1: 0, stR2: 0, stBlobR1: false, stBlobR2: false, stPol: 0, stPolCode: 0, stM1: 0,
    snapRepoExists: false, snapRepoRev: 0, snapPolicy: "none", snapMemberM1: false, snapClock: -1,
    snapSumR1: 0, snapSumR2: 0, snapSumPol: 0, snapSumM1: 0, wasVerified: false,
  }
  pure val IDLE_CLEAR: ClearSnap = { armed: false, space: "", expRev: 0, snapClock: -1, keptPolVer: 0, keptPolCode: 0, keptM1Ver: 0 }
  pure def mkStep(op: str, a: str, t: str, a1: str, a2: str, n1: int, f1: bool, out: str): StepLog =
    { operation: op, actor: a, target: t, arg1: a1, arg2: a2, num1: n1, flag1: f1, outcome: out }

  var clock: int
  var nextVersion: int
  var authSpace: SpaceRow
  var remoteSpace: SpaceRow
  var authRepo: RepoRow
  var remoteRepo: RepoRow
  var imp1: ImportRow
  var imp2: ImportRow
  var clearSnap: ClearSnap
  var authEverCreated: bool
  var authTombstoned: bool
  var lastStep: StepLog

  val authActive: bool = authSpace.exists and authSpace.deletedAt == -1 and authSpace.policy != "none"
  def getSpace(sp: str): SpaceRow = if (sp == "authSpace") authSpace else remoteSpace
  def getRepo(sp: str): RepoRow = if (sp == "authSpace") authRepo else remoteRepo
  def getImport(i: str): ImportRow = if (i == "imp1") imp1 else imp2

  action setImport(i: str, nextIr: ImportRow): bool = all {
    imp1' = if (i == "imp1") nextIr else imp1,
    imp2' = if (i == "imp2") nextIr else imp2,
  }
  action keepSpacesAndRepos = all {
    authSpace' = authSpace, remoteSpace' = remoteSpace, authRepo' = authRepo, remoteRepo' = remoteRepo,
  }

  action init = all {
    clock' = 0, nextVersion' = 1, authSpace' = EMPTY_SPACE, remoteSpace' = EMPTY_SPACE,
    authRepo' = EMPTY_REPO, remoteRepo' = EMPTY_REPO, imp1' = IDLE_IMPORT, imp2' = IDLE_IMPORT,
    clearSnap' = IDLE_CLEAR, authEverCreated' = false, authTombstoned' = false,
    lastStep' = mkStep("init", "", "", "", "", 0, false, "ok"),
  }

  // Proposal 0016 importSpaceMetaArchive: atomic metadata restore (non-publishing until importRepo)
  action importSpaceMeta(pol: str, hasMember: bool): bool = {
    val effMember = if (pol == "personal") false else hasMember
    all {
      authSpace' = { exists: true, deletedAt: -1, policy: pol, memberM1: effMember, metaPendingImport: true, removedWriterAt: -1 },
      remoteSpace' = remoteSpace,
      authRepo' = if (authRepo.exists) authRepo else { ...EMPTY_REPO, exists: true },
      remoteRepo' = remoteRepo, clock' = clock, nextVersion' = nextVersion, imp1' = imp1, imp2' = imp2,
      clearSnap' = clearSnap, authEverCreated' = true, authTombstoned' = false,
      lastStep' = mkStep("importSpaceMeta", "auth", "authSpace", pol, "", 0, effMember, "ok"),
    }
  }

  action importBegin(imp: str, sp: str): bool = all {
    getImport(imp).stage == "idle", imp == "imp1" or imp1.stage != "idle", isAuthority(sp) implies authActive,
    setImport(imp, { ...IDLE_IMPORT, stage: "streaming", space: sp, createdAt: clock }),
    keepSpacesAndRepos, clock' = clock, nextVersion' = nextVersion, clearSnap' = clearSnap,
    authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
    lastStep' = mkStep("importBegin", imp, sp, "", "", clock, false, "ok"),
  }

  action importStageRecord(imp: str, rec: str, withBlob: bool): bool = {
    val ir = getImport(imp)
    val ver = nextVersion
    all {
      ir.stage == "streaming", rec == "r1" or ir.stR1 > 0, not(if (rec == "r1") ir.stR1 > 0 else ir.stR2 > 0),
      setImport(imp, {
        ...ir, expUserCnt: ir.expUserCnt + 1, expBlobCnt: ir.expBlobCnt + (if (withBlob) 1 else 0),
        stR1: if (rec == "r1") ver else ir.stR1, stR2: if (rec == "r2") ver else ir.stR2,
        stBlobR1: if (rec == "r1") withBlob else ir.stBlobR1, stBlobR2: if (rec == "r2") withBlob else ir.stBlobR2,
      }),
      keepSpacesAndRepos, clock' = clock, nextVersion' = ver + 1, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("importStageRecord", imp, ir.space, rec, "", ver, withBlob, "ok"),
    }
  }

  action importVerifyStream(imp: str): bool = {
    val ir = getImport(imp)
    all {
      ir.stage == "streaming", setImport(imp, { ...ir, stage: "verified", wasVerified: true }),
      keepSpacesAndRepos, clock' = clock, nextVersion' = nextVersion, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("importVerifyStream", imp, ir.space, "", "", ir.expUserCnt, false, "ok"),
    }
  }

  action importReadSwapSnapshot(imp: str): bool = {
    val ir = getImport(imp)
    val sp = ir.space
    val sRow = getSpace(sp)
    val rRow = getRepo(sp)
    val pubPol = isAuthority(sp) and isPolicyPublished(sRow.policy)
    val pubMem = isAuthority(sp) and areMembersPublished(sRow.policy) and sRow.memberM1
    val polV = if (pubPol) nextVersion else 0
    val m1V = if (pubMem) nextVersion + 1 else 0
    val pubCnt = (if (pubPol) 1 else 0) + (if (pubMem) 1 else 0)
    all {
      ir.stage == "verified", isAuthority(sp) implies authActive,
      userStageCount(ir) == ir.expUserCnt, blobStageCount(ir) == ir.expBlobCnt,
      setImport(imp, {
        ...ir, stage: "snapshotted", expPubCnt: pubCnt,
        stPol: polV, stPolCode: if (pubPol) policyCode(sRow.policy) else 0, stM1: m1V,
        snapRepoExists: rRow.exists, snapRepoRev: rRow.rev, snapPolicy: sRow.policy, snapMemberM1: sRow.memberM1, snapClock: clock,
        snapSumR1: ir.stR1, snapSumR2: ir.stR2, snapSumPol: polV, snapSumM1: m1V,
      }),
      keepSpacesAndRepos, clock' = clock, nextVersion' = nextVersion + 2, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("importReadSwapSnapshot", imp, sp, sRow.policy, "", pubCnt, sRow.memberM1, "armed"),
    }
  }

  action importCommitSwapImpl(imp: str, checkStagingCnt: bool, checkMemberDigest: bool): bool = {
    val ir = getImport(imp)
    val sp = ir.space
    val isAuth = isAuthority(sp)
    val sRow = getSpace(sp)
    val rRow = getRepo(sp)
    val totalExpRec = ir.expUserCnt + ir.expPubCnt
    val stageGuard = not(checkStagingCnt) or (recStageCount(ir) == totalExpRec and blobStageCount(ir) == ir.expBlobCnt)
    val spEx1 = if (not(ir.snapRepoExists) and not(isAuth) and stageGuard) true else sRow.exists
    val rEx1 = if (not(ir.snapRepoExists) and spEx1 and sRow.deletedAt == -1 and stageGuard) true else rRow.exists
    val authGuard = not(isAuth) or (
      authActive and sRow.policy == ir.snapPolicy and
      (not(checkMemberDigest) or not(areMembersPublished(ir.snapPolicy)) or sRow.memberM1 == ir.snapMemberM1)
    )
    val won = rEx1 and rRow.rev == ir.snapRepoRev and authGuard and stageGuard
    val isEmptyAfter = ir.snapSumR1 == 0 and ir.snapSumR2 == 0 and ir.snapSumPol == 0 and ir.snapSumM1 == 0
    val prunedMiss = not(won) and (recStageCount(ir) != totalExpRec or blobStageCount(ir) != ir.expBlobCnt)
    val nextImportRow =
      if (won) clearStagedRows(ir, "committed")
      else if (prunedMiss) clearStagedRows(ir, "aborted")
      else { ...ir, stage: "verified", expPubCnt: 0, stPol: 0, stPolCode: 0, stM1: 0 }
    val nextRepoWon: RepoRow = {
      exists: true, rev: nextVersion, emptiedAt: if (isEmptyAfter) ir.snapClock else -1, oplogCount: 0,
      r1Ver: ir.stR1, r2Ver: ir.stR2, polVer: ir.stPol, m1Ver: ir.stM1, recPolCode: if (ir.stPol > 0) ir.stPolCode else 0,
      sumR1: ir.snapSumR1, sumR2: ir.snapSumR2, sumPol: ir.snapSumPol, sumM1: ir.snapSumM1,
      cntR1: if (ir.snapSumR1 > 0) 1 else 0, cntR2: if (ir.snapSumR2 > 0) 1 else 0,
      cntPol: if (ir.snapSumPol > 0) 1 else 0, cntM1: if (ir.snapSumM1 > 0) 1 else 0,
    }
    all {
      ir.stage == "snapshotted",
      authSpace' = if (won and isAuth) { ...authSpace, metaPendingImport: false } else authSpace,
      remoteSpace' = if (not(isAuth) and spEx1 and not(remoteSpace.exists)) { ...EMPTY_SPACE, exists: true } else remoteSpace,
      authRepo' = if (isAuth and won) nextRepoWon else if (isAuth and rEx1 and not(authRepo.exists)) { ...EMPTY_REPO, exists: true } else authRepo,
      remoteRepo' = if (not(isAuth) and won) nextRepoWon else if (not(isAuth) and rEx1 and not(remoteRepo.exists)) { ...EMPTY_REPO, exists: true } else remoteRepo,
      setImport(imp, nextImportRow), clock' = clock, nextVersion' = if (won) nextVersion + 1 else nextVersion,
      clearSnap' = clearSnap, authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("importCommitSwap", imp, sp, "", "", totalExpRec, false, if (won) "ok" else if (prunedMiss) "conflict_pruned" else "conflict"),
    }
  }

  action importAbortCleanup(imp: str): bool = {
    val ir = getImport(imp)
    all {
      ir.stage == "streaming" or ir.stage == "verified" or ir.stage == "snapshotted",
      setImport(imp, clearStagedRows(ir, "aborted")), keepSpacesAndRepos,
      clock' = clock, nextVersion' = nextVersion, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("importAbortCleanup", imp, ir.space, "", "", 0, false, "ok"),
    }
  }

  action applySpaceWrite(sp: str, rec: str): bool = {
    val isAuth = isAuthority(sp)
    val rRow = getRepo(sp)
    val prevV = if (rec == "r1") rRow.r1Ver else rRow.r2Ver
    val newV = nextVersion
    val nextR: RepoRow = {
      ...rRow, exists: true, rev: newV, emptiedAt: -1, oplogCount: rRow.oplogCount + 1,
      r1Ver: if (rec == "r1") newV else rRow.r1Ver, r2Ver: if (rec == "r2") newV else rRow.r2Ver,
      sumR1: if (rec == "r1") rRow.sumR1 - prevV + newV else rRow.sumR1,
      sumR2: if (rec == "r2") rRow.sumR2 - prevV + newV else rRow.sumR2,
      cntR1: if (rec == "r1") rRow.cntR1 + cntDelta(prevV, newV) else rRow.cntR1,
      cntR2: if (rec == "r2") rRow.cntR2 + cntDelta(prevV, newV) else rRow.cntR2,
    }
    all {
      isAuth implies authActive, rec == "r1" or rRow.r1Ver > 0, authSpace' = authSpace,
      remoteSpace' = if (not(isAuth) and not(remoteSpace.exists)) { ...EMPTY_SPACE, exists: true } else remoteSpace,
      authRepo' = if (isAuth) nextR else authRepo, remoteRepo' = if (not(isAuth)) nextR else remoteRepo,
      clock' = clock, nextVersion' = newV + 1, imp1' = imp1, imp2' = imp2, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("applySpaceWrite", "writer", sp, rec, "", newV, prevV > 0, "ok"),
    }
  }

  action clearRead(sp: str): bool = {
    val rRow = getRepo(sp)
    val isAuth = isAuthority(sp)
    all {
      not(clearSnap.armed), rRow.exists, rRow.r1Ver > 0 or rRow.r2Ver > 0,
      clearSnap' = {
        armed: true, space: sp, expRev: rRow.rev, snapClock: clock,
        keptPolVer: if (isAuth) rRow.polVer else 0, keptPolCode: if (isAuth) rRow.recPolCode else 0,
        keptM1Ver: if (isAuth) rRow.m1Ver else 0,
      },
      keepSpacesAndRepos, clock' = clock, nextVersion' = nextVersion, imp1' = imp1, imp2' = imp2,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("clearRead", "cleaner", sp, "", "", rRow.rev, false, "armed"),
    }
  }

  action clearCommit: bool = {
    val sp = clearSnap.space
    val isAuth = isAuthority(sp)
    val rRow = getRepo(sp)
    val won = rRow.exists and rRow.rev == clearSnap.expRev and (isAuth implies authActive)
    val emptyAfter = clearSnap.keptPolVer == 0 and clearSnap.keptM1Ver == 0
    val nextR: RepoRow = {
      exists: true, rev: nextVersion, emptiedAt: if (emptyAfter) clearSnap.snapClock else -1, oplogCount: 0,
      r1Ver: 0, r2Ver: 0, polVer: clearSnap.keptPolVer, m1Ver: clearSnap.keptM1Ver, recPolCode: clearSnap.keptPolCode,
      sumR1: 0, sumR2: 0, sumPol: clearSnap.keptPolVer, sumM1: clearSnap.keptM1Ver,
      cntR1: 0, cntR2: 0, cntPol: if (clearSnap.keptPolVer > 0) 1 else 0, cntM1: if (clearSnap.keptM1Ver > 0) 1 else 0,
    }
    all {
      clearSnap.armed, authSpace' = authSpace, remoteSpace' = remoteSpace,
      authRepo' = if (won and isAuth) nextR else authRepo, remoteRepo' = if (won and not(isAuth)) nextR else remoteRepo,
      clearSnap' = IDLE_CLEAR, clock' = clock, nextVersion' = if (won) nextVersion + 1 else nextVersion,
      imp1' = imp1, imp2' = imp2, authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("clearCommit", "cleaner", sp, "", "", clock, emptyAfter, if (won) "ok" else "conflict"),
    }
  }

  action markRemovedWriter: bool = all {
    authActive, authSpace.removedWriterAt == -1,
    authSpace' = { ...authSpace, removedWriterAt: clock }, remoteSpace' = remoteSpace,
    authRepo' = authRepo, remoteRepo' = remoteRepo, clock' = clock, nextVersion' = nextVersion,
    imp1' = imp1, imp2' = imp2, clearSnap' = clearSnap, authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
    lastStep' = mkStep("markRemovedWriter", "auth", "authSpace", "", "", clock, false, "ok"),
  }

  action deleteAuthoritySpace: bool = all {
    authActive,
    authSpace' = { ...EMPTY_SPACE, exists: true, deletedAt: clock }, remoteSpace' = remoteSpace,
    authRepo' = EMPTY_REPO, remoteRepo' = remoteRepo, clock' = clock, nextVersion' = nextVersion,
    imp1' = imp1, imp2' = imp2, clearSnap' = clearSnap, authEverCreated' = authEverCreated, authTombstoned' = true,
    lastStep' = mkStep("deleteAuthoritySpace", "auth", "authSpace", "", "", clock, false, "ok"),
  }

  // Unified runPeriodicSpaceMaintenance (staging TTL 1h -> empty repos 72h -> removed writers 72h)
  action runPeriodicMaintenanceImpl(keepDeletedGuard: bool): bool = {
    val pruneAuthR = authRepo.exists and authRepo.emptiedAt != -1 and authRepo.emptiedAt <= clock - RETENTION and repoIsEmpty(authRepo)
    val pruneRemR = remoteRepo.exists and remoteRepo.emptiedAt != -1 and remoteRepo.emptiedAt <= clock - RETENTION and repoIsEmpty(remoteRepo)
    val authRAfter = if (pruneAuthR) EMPTY_REPO else authRepo
    val remRAfter = if (pruneRemR) EMPTY_REPO else remoteRepo
    val pruneAuthWriter = authSpace.removedWriterAt != -1 and authSpace.removedWriterAt <= clock - RETENTION
    val authNoRefs = authSpace.policy == "none" and not(authRAfter.exists) and authSpace.removedWriterAt == -1
    val buggyDeleteAuth = not(keepDeletedGuard) and authSpace.exists and authNoRefs
    val deleteRemSpace = remoteSpace.exists and remoteSpace.deletedAt == -1 and remoteSpace.policy == "none" and not(remRAfter.exists) and remoteSpace.removedWriterAt == -1
    all {
      imp1' = if (imp1.createdAt != -1 and imp1.createdAt <= clock - STAGING_TTL) clearStagedRows(imp1, imp1.stage) else imp1,
      imp2' = if (imp2.createdAt != -1 and imp2.createdAt <= clock - STAGING_TTL) clearStagedRows(imp2, imp2.stage) else imp2,
      authRepo' = authRAfter, remoteRepo' = remRAfter,
      authSpace' = if (buggyDeleteAuth) EMPTY_SPACE else if (pruneAuthWriter) { ...authSpace, removedWriterAt: -1 } else authSpace,
      remoteSpace' = if (deleteRemSpace) EMPTY_SPACE else remoteSpace,
      clock' = clock, nextVersion' = nextVersion, clearSnap' = clearSnap,
      authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
      lastStep' = mkStep("runMaintenance", "maint", "", "", "", clock, false, "ok"),
    }
  }

  action advanceClockTo(nextC: int): bool = all {
    nextC > clock, nextC <= CLOCK_MAX, keepSpacesAndRepos, clock' = nextC, nextVersion' = nextVersion,
    imp1' = imp1, imp2' = imp2, clearSnap' = clearSnap, authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
    lastStep' = mkStep("advanceClock", "clock", "", "", "", nextC, false, "ok"),
  }

  action advanceClock: bool = all {
    clock < CLOCK_MAX, nondet nextC = (clock + 1).to(CLOCK_MAX).oneOf(); advanceClockTo(nextC),
  }

  action idleAtHorizon: bool = all {
    clock == CLOCK_MAX, keepSpacesAndRepos, clock' = clock, nextVersion' = nextVersion,
    imp1' = imp1, imp2' = imp2, clearSnap' = clearSnap, authEverCreated' = authEverCreated, authTombstoned' = authTombstoned,
    lastStep' = mkStep("idleAtHorizon", "", "", "", "", clock, false, "ok"),
  }

  action stepWith(checkStagingCnt: bool, keepDelGuard: bool, checkMemDigest: bool): bool = any {
    { nondet p = POLICIES.oneOf(); nondet hm = Set(true, false).oneOf(); importSpaceMeta(p, hm) },
    { nondet i = IMPORTS.oneOf(); nondet sp = SPACES.oneOf(); importBegin(i, sp) },
    { nondet i = IMPORTS.oneOf(); nondet rec = USER_RECS.oneOf(); nondet wb = Set(true, false).oneOf(); importStageRecord(i, rec, wb) },
    { nondet i = IMPORTS.oneOf(); importVerifyStream(i) },
    { nondet i = IMPORTS.oneOf(); importReadSwapSnapshot(i) },
    { nondet i = IMPORTS.oneOf(); importCommitSwapImpl(i, checkStagingCnt, checkMemDigest) },
    { nondet i = IMPORTS.oneOf(); importAbortCleanup(i) },
    { nondet sp = SPACES.oneOf(); nondet rec = USER_RECS.oneOf(); applySpaceWrite(sp, rec) },
    { nondet sp = SPACES.oneOf(); clearRead(sp) },
    clearCommit, markRemovedWriter, deleteAuthoritySpace,
    runPeriodicMaintenanceImpl(keepDelGuard), advanceClock, idleAtHorizon,
  }

  action step = stepWith(true, true, true)
  action mutatedStep_swapDropsStagingCountGuard = stepWith(false, true, true)
  action mutatedStep_pruneDropsDeletedNullGuard = stepWith(true, false, true)
  action mutatedStep_swapDropsMemberDigestGuard = stepWith(true, true, false)

  invariant inv_import_fsm_never_commits_without_verify =
    (imp1.stage == "committed" implies imp1.wasVerified) and (imp2.stage == "committed" implies imp2.wasVerified)

  invariant inv_no_orphan_staging_after_terminal =
    ((imp1.stage == "committed" or imp1.stage == "aborted") implies (recStageCount(imp1) == 0 and blobStageCount(imp1) == 0)) and
    ((imp2.stage == "committed" or imp2.stage == "aborted") implies (recStageCount(imp2) == 0 and blobStageCount(imp2) == 0))

  invariant inv_authority_tombstone_never_pruned =
    (authEverCreated implies authSpace.exists) and
    (authTombstoned implies (authSpace.exists and authSpace.deletedAt != -1))

  invariant inv_nonempty_repo_never_pruned =
    (not(repoIsEmpty(authRepo)) implies authRepo.exists) and (authRepo.exists implies authSpace.exists) and
    (not(repoIsEmpty(remoteRepo)) implies remoteRepo.exists) and (remoteRepo.exists implies remoteSpace.exists)

  invariant inv_published_records_consistent =
    (authActive and not(authSpace.metaPendingImport)) implies (
      (if (isPolicyPublished(authSpace.policy)) authRepo.exists and authRepo.polVer > 0 and authRepo.recPolCode == policyCode(authSpace.policy) else authRepo.polVer == 0) and
      (if (areMembersPublished(authSpace.policy) and authSpace.memberM1) authRepo.exists and authRepo.m1Ver > 0 else authRepo.m1Ver == 0)
    )

  invariant inv_swap_sethash_and_records_consistent = repoSetHashOk(authRepo) and repoSetHashOk(remoteRepo)

  invariant inv_deleted_auth_space_has_no_live_children =
    (authSpace.exists and authSpace.deletedAt != -1) implies (
      authSpace.policy == "none" and not(authSpace.memberM1) and authSpace.removedWriterAt == -1 and
      not(authRepo.exists) and repoIsEmpty(authRepo) and authRepo.oplogCount == 0
    )

  run witness_bug8PrunedStagingBlocksSwapPreservesLiveTest =
    init.then(applySpaceWrite("remoteSpace", "r1")).then(importBegin("imp1", "remoteSpace"))
      .then(importStageRecord("imp1", "r1", true)).then(importVerifyStream("imp1")).then(importReadSwapSnapshot("imp1"))
      .then(advanceClockTo(1)).then(runPeriodicMaintenanceImpl(true)).then(importCommitSwapImpl("imp1", true, true))
      .expect(lastStep.outcome == "conflict_pruned" and remoteRepo.r1Ver > 0 and inv_swap_sethash_and_records_consistent)

  run witness_bug9ConcurrentMetaMemberRetryTest =
    init.then(importSpaceMeta("member_tt", false)).then(importBegin("imp1", "authSpace"))
      .then(importStageRecord("imp1", "r1", false)).then(importVerifyStream("imp1")).then(importReadSwapSnapshot("imp1"))
      .then(importSpaceMeta("member_tt", true)).then(importCommitSwapImpl("imp1", true, true))
      .expect(lastStep.outcome == "conflict").then(importReadSwapSnapshot("imp1")).then(importCommitSwapImpl("imp1", true, true))
      .expect(lastStep.outcome == "ok" and authRepo.m1Ver > 0 and inv_published_records_consistent)

  run witness_clearPreservesPublishedAndRemotePruned72hTest =
    init.then(importSpaceMeta("member_tf", false)).then(importBegin("imp1", "authSpace"))
      .then(importStageRecord("imp1", "r1", false)).then(importVerifyStream("imp1")).then(importReadSwapSnapshot("imp1"))
      .then(importCommitSwapImpl("imp1", true, true)).then(clearRead("authSpace")).then(clearCommit)
      .expect(authRepo.polVer > 0 and authRepo.emptiedAt == -1)
      .then(applySpaceWrite("remoteSpace", "r1")).then(clearRead("remoteSpace")).then(clearCommit)
      .expect(remoteRepo.emptiedAt != -1).then(markRemovedWriter).then(advanceClockTo(2))
      .then(runPeriodicMaintenanceImpl(true))
      .expect(not(remoteSpace.exists) and authSpace.exists and authSpace.removedWriterAt == -1)

  run witness_authorityDeleteTombstoneSurvivesPruneTest =
    init.then(importSpaceMeta("personal", false)).then(applySpaceWrite("authSpace", "r1")).then(deleteAuthoritySpace)
      .then(advanceClockTo(2)).then(runPeriodicMaintenanceImpl(true))
      .expect(inv_authority_tombstone_never_pruned and inv_deleted_auth_space_has_no_live_children)

  run mutation_bug8SwapDropsStagingCountGuardTest =
    init.then(applySpaceWrite("remoteSpace", "r1")).then(importBegin("imp1", "remoteSpace"))
      .then(importStageRecord("imp1", "r1", true)).then(importVerifyStream("imp1")).then(importReadSwapSnapshot("imp1"))
      .then(advanceClockTo(1)).then(runPeriodicMaintenanceImpl(true)).then(importCommitSwapImpl("imp1", false, true))
      .expect(not(inv_swap_sethash_and_records_consistent))

  run mutation_pruneDeletesAuthorityTombstoneTest =
    init.then(importSpaceMeta("personal", false)).then(deleteAuthoritySpace)
      .then(runPeriodicMaintenanceImpl(false)).expect(not(inv_authority_tombstone_never_pruned))

  run mutation_bug9SwapDropsMemberDigestGuardTest =
    init.then(importSpaceMeta("member_tt", false)).then(importBegin("imp1", "authSpace")).then(importVerifyStream("imp1"))
      .then(importReadSwapSnapshot("imp1")).then(importSpaceMeta("member_tt", true))
      .then(importCommitSwapImpl("imp1", true, false)).expect(not(inv_published_records_consistent))
}
