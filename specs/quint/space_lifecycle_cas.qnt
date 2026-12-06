// @quint-max-steps 7
// @quint-mutation mutatedStep_noMemberDigestGuard inv_published_members_match_members_table 7
// @quint-mutation mutatedStep_recordWriterDropsDeletedNullGuard inv_deleted_space_has_no_live_children 7
// @quint-mutation mutatedStep_bug11DiscardOnEnter inv_no_stale_cas_partial_write 7
// @quint-mutation mutatedStep_deleteDropsChildGuard inv_no_stale_cas_partial_write 7
//
// Domain 2a: Two-phase D1 CAS concurrency for space lifecycle, policies,
// memberspace members (all 4 CAS branches), writers, repo writes, and deletes.
// Uses pure map-free abelian LtHash scalars (sum*/cnt* per fixed key) for fast QF_LIA verification.

module space_lifecycle_cas {
  type StepLog = {
    operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str,
  }
  type SpaceTable = {
    exists: bool, deletedAt: int, spaceRev: int, policy: str,
    m1Exists: bool, m1Read: bool, m1Write: bool, m2Exists: bool, m2Read: bool, m2Write: bool,
  }
  type WriterTable = {
    w1Exists: bool, w1SpaceRev: int, w1RepoRev: int, w1Removed: bool,
    w2Exists: bool, w2SpaceRev: int, w2RepoRev: int, w2Removed: bool,
    authExists: bool, authSpaceRev: int, authRepoRev: int,
  }
  type RepoState = {
    exists: bool, rev: int, emptied: bool, oplogCount: int,
    polVer: int, polPay: int, m1Ver: int, m1Pay: int, m2Ver: int, m2Pay: int, userVer: int,
    sumPol: int, sumM1: int, sumM2: int, sumUser: int,
    cntPol: int, cntM1: int, cntM2: int, cntUser: int,
  }
  type ActorSnap = {
    stage: str, targetPolicy: str, expPolicy: str, expSpaceRev: int, expRepoExists: bool, expRepoRev: int,
    targetMember: str, targetRead: bool, targetWrite: bool, removeWriter: bool,
    expM1Code: int, expM2Code: int, expPolVer: int, expM1Ver: int, expM2Ver: int, expUserVer: int,
    writeOp: str, incomingRepoRev: int, deleteStamp: int,
  }

  pure val MEMBERS: Set[str] = Set("m1", "m2")
  pure val ACTORS: Set[str] = Set("a1", "a2")
  pure val POLICIES: Set[str] = Set("personal", "member_ff", "member_tf", "member_ft", "member_tt", "managed_t")
  pure val INCOMING_REVS: Set[int] = Set(1, 2)
  pure val MAX_HORIZON: int = 16

  pure def isMemberspace(p: str): bool = p == "member_ff" or p == "member_tf" or p == "member_ft" or p == "member_tt"
  pure def isPolicyPublished(p: str): bool = p == "member_tf" or p == "member_tt" or p == "managed_t"
  pure def areMembersPublished(p: str): bool = p == "member_ft" or p == "member_tt"
  pure def policyType(p: str): str =
    if (p == "personal") "personal" else if (isMemberspace(p)) "member" else if (p == "managed_t") "managed" else "none"
  pure def policyCode(p: str): int =
    if (p == "personal") 1 else if (p == "member_ff") 2 else if (p == "member_tf") 3
    else if (p == "member_ft") 4 else if (p == "member_tt") 5 else if (p == "managed_t") 7 else 0
  pure def memberPayload(r: bool, w: bool): int = (if (r) 2 else 0) + (if (w) 1 else 0) + 1
  pure def cntDelta(prevV: int, nextV: int): int = (if (nextV > 0) 1 else 0) - (if (prevV > 0) 1 else 0)
  pure def planMemberWrite(pubMem: bool, pubChg: bool, discardMem: bool, expCode: int, expVer: int): str =
    if (pubMem)
      (if (pubChg or discardMem) (if (not(discardMem) and expCode > 0) "put" else if (expVer > 0) "del" else "none") else "none")
    else (if (expVer > 0) "del" else "none")

  pure val EMPTY_SPACE: SpaceTable = {
    exists: false, deletedAt: -1, spaceRev: 0, policy: "none",
    m1Exists: false, m1Read: false, m1Write: false, m2Exists: false, m2Read: false, m2Write: false,
  }
  pure val EMPTY_WRITERS: WriterTable = {
    w1Exists: false, w1SpaceRev: 0, w1RepoRev: 0, w1Removed: false,
    w2Exists: false, w2SpaceRev: 0, w2RepoRev: 0, w2Removed: false,
    authExists: false, authSpaceRev: 0, authRepoRev: 0,
  }
  pure val EMPTY_REPO: RepoState = {
    exists: false, rev: 0, emptied: false, oplogCount: 0,
    polVer: 0, polPay: 0, m1Ver: 0, m1Pay: 0, m2Ver: 0, m2Pay: 0, userVer: 0,
    sumPol: 0, sumM1: 0, sumM2: 0, sumUser: 0, cntPol: 0, cntM1: 0, cntM2: 0, cntUser: 0,
  }
  pure val IDLE_SNAP: ActorSnap = {
    stage: "idle", targetPolicy: "none", expPolicy: "none", expSpaceRev: 0, expRepoExists: false, expRepoRev: 0,
    targetMember: "", targetRead: false, targetWrite: false, removeWriter: false, expM1Code: 0, expM2Code: 0,
    expPolVer: 0, expM1Ver: 0, expM2Ver: 0, expUserVer: 0, writeOp: "", incomingRepoRev: 0, deleteStamp: 0,
  }
  pure def mkStep(op: str, a: str, t: str, a1: str, a2: str, n1: int, f1: bool, out: str): StepLog =
    { operation: op, actor: a, target: t, arg1: a1, arg2: a2, num1: n1, flag1: f1, outcome: out }

  var space: SpaceTable
  var writers: WriterTable
  var repo: RepoState
  var stepCount: int
  var maxActiveSpaceRev: int
  var staleCasPartialWrite: bool
  var snapA1: ActorSnap
  var snapA2: ActorSnap
  var lastStep: StepLog

  val isActive: bool = space.exists and space.deletedAt == -1 and space.policy != "none"
  def getSnap(a: str): ActorSnap = if (a == "a1") snapA1 else snapA2
  def actorCanStart(a: str): bool = getSnap(a).stage == "idle" and (a == "a1" or snapA1.stage != "idle")
  def memExists(m: str): bool = if (m == "m1") space.m1Exists else space.m2Exists
  def curMemberCode(m: str): int =
    if (m == "m1") (if (space.m1Exists) memberPayload(space.m1Read, space.m1Write) else 0)
    else (if (space.m2Exists) memberPayload(space.m2Read, space.m2Write) else 0)
  def wriExists(m: str): bool = if (m == "m1") writers.w1Exists else writers.w2Exists
  def wriRepoRev(m: str): int = if (m == "m1") writers.w1RepoRev else writers.w2RepoRev
  def wriRemoved(m: str): bool = if (m == "m1") writers.w1Removed else writers.w2Removed

  action setSnap(a: str, nextS: ActorSnap): bool = all { snapA1' = if (a == "a1") nextS else snapA1, snapA2' = if (a == "a2") nextS else snapA2 }
  action keepCoreUnchanged = all { space' = space, writers' = writers, repo' = repo, maxActiveSpaceRev' = maxActiveSpaceRev, staleCasPartialWrite' = staleCasPartialWrite }

  action init = all {
    space' = EMPTY_SPACE, writers' = EMPTY_WRITERS, repo' = EMPTY_REPO,
    stepCount' = 0, maxActiveSpaceRev' = 0, staleCasPartialWrite' = false,
    snapA1' = IDLE_SNAP, snapA2' = IDLE_SNAP, lastStep' = mkStep("init", "", "", "", "", 0, false, "ok"),
  }

  // Single-batch atomic createHostedSpace / recreate (Bug 1 fix: policy/self published inside Batch 1)
  action createSpace(pol: str): bool = {
    val recreating = space.exists and space.deletedAt != -1
    val pubPol = isPolicyPublished(pol)
    val ver = stepCount + 1
    val nextRev = if (pubPol) ver else 0
    all {
      not(isActive),
      space' = { ...EMPTY_SPACE, exists: true, deletedAt: -1, spaceRev: nextRev, policy: pol },
      writers' = { ...EMPTY_WRITERS, authExists: pubPol, authSpaceRev: nextRev, authRepoRev: nextRev },
      repo' = {
        ...EMPTY_REPO, exists: true, rev: nextRev, oplogCount: if (pubPol) 1 else 0,
        polVer: if (pubPol) ver else 0, polPay: if (pubPol) policyCode(pol) else 0,
        sumPol: if (pubPol) ver else 0, cntPol: if (pubPol) 1 else 0,
      },
      stepCount' = stepCount + 1, maxActiveSpaceRev' = nextRev,
      staleCasPartialWrite' = staleCasPartialWrite, snapA1' = snapA1, snapA2' = snapA2,
      lastStep' = mkStep("createSpace", "a1", "", pol, "", 0, recreating, if (recreating) "recreated" else "ok"),
    }
  }

  action updateRead(a: str, nextPol: str): bool = all {
    actorCanStart(a), isActive, keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, {
      ...IDLE_SNAP, stage: "update", targetPolicy: nextPol, expPolicy: space.policy,
      expRepoExists: repo.exists, expRepoRev: repo.rev, expM1Code: curMemberCode("m1"), expM2Code: curMemberCode("m2"),
      expPolVer: repo.polVer, expM1Ver: repo.m1Ver, expM2Ver: repo.m2Ver,
    }),
    lastStep' = mkStep("updateRead", a, "", nextPol, "", 0, false, "armed"),
  }

  action updateCommitImpl(a: str, useMemberDigestGuard: bool, bug11DiscardOnEnter: bool): bool = {
    val s = getSnap(a)
    val discardMem = if (bug11DiscardOnEnter) policyType(s.expPolicy) != policyType(s.targetPolicy)
                     else isMemberspace(s.expPolicy) and not(isMemberspace(s.targetPolicy))
    val memPubChg = areMembersPublished(s.expPolicy) != areMembersPublished(s.targetPolicy)
    val guardDigest = useMemberDigestGuard and areMembersPublished(s.targetPolicy) and memPubChg and not(discardMem)
    val polW = if (isPolicyPublished(s.targetPolicy)) "put" else if (s.expPolVer > 0) "del" else "none"
    val m1W = planMemberWrite(areMembersPublished(s.targetPolicy), memPubChg, discardMem, s.expM1Code, s.expM1Ver)
    val m2W = planMemberWrite(areMembersPublished(s.targetPolicy), memPubChg, discardMem, s.expM2Code, s.expM2Ver)
    val hasWrites = polW != "none" or m1W != "none" or m2W != "none"
    val digestOk = not(guardDigest) or (curMemberCode("m1") == s.expM1Code and curMemberCode("m2") == s.expM2Code)
    val repoGuardA = if (s.expRepoExists) (repo.exists and repo.rev == s.expRepoRev) else not(repo.exists)
    val stmt0A = not(hasWrites) and isActive and space.policy == s.expPolicy and repoGuardA and digestOk
    val stmt1A = not(hasWrites) and discardMem and isActive and (if (stmt0A) s.targetPolicy else space.policy) == s.targetPolicy and repoGuardA
    val partialA = not(hasWrites) and not(stmt0A) and stmt1A and (space.m1Exists or space.m2Exists)
    val repoExAfterPre = if (hasWrites and not(s.expRepoExists) and isActive and space.policy == s.expPolicy and digestOk) true else repo.exists
    val stmt1B = hasWrites and repoExAfterPre and repo.rev == s.expRepoRev and isActive and space.policy == s.expPolicy and digestOk
    val won = if (hasWrites) stmt1B else stmt0A
    val ver = stepCount + 1
    val vPol = if (polW == "put") ver else if (polW == "del") 0 else repo.polVer
    val vM1 = if (m1W == "put") ver else if (m1W == "del") 0 else repo.m1Ver
    val vM2 = if (m2W == "put") ver else if (m2W == "del") 0 else repo.m2Ver
    val pPol = if (polW == "put") policyCode(s.targetPolicy) else if (polW == "del") 0 else repo.polPay
    val pM1 = if (m1W == "put") s.expM1Code else if (m1W == "del") 0 else repo.m1Pay
    val pM2 = if (m2W == "put") s.expM2Code else if (m2W == "del") 0 else repo.m2Pay
    val opsCnt = (if (polW != "none") 1 else 0) + (if (m1W != "none") 1 else 0) + (if (m2W != "none") 1 else 0)
    val wipeMem = stmt1A or (stmt1B and discardMem)
    val nextRRev = if (stmt1B) ver else repo.rev
    val nextSRev = if (stmt1B) ver else space.spaceRev
    all {
      s.stage == "update",
      space' = {
        exists: space.exists, deletedAt: space.deletedAt, spaceRev: nextSRev,
        policy: if (won) s.targetPolicy else space.policy,
        m1Exists: if (wipeMem) false else space.m1Exists, m1Read: if (wipeMem) false else space.m1Read, m1Write: if (wipeMem) false else space.m1Write,
        m2Exists: if (wipeMem) false else space.m2Exists, m2Read: if (wipeMem) false else space.m2Read, m2Write: if (wipeMem) false else space.m2Write,
      },
      writers' = if (stmt1B) { ...writers, authExists: true, authSpaceRev: nextSRev, authRepoRev: nextRRev } else writers,
      repo' = if (stmt1B) {
        exists: repoExAfterPre, rev: nextRRev, emptied: (vPol == 0 and vM1 == 0 and vM2 == 0 and repo.userVer == 0),
        oplogCount: repo.oplogCount + opsCnt, polVer: vPol, polPay: pPol, m1Ver: vM1, m1Pay: pM1, m2Ver: vM2, m2Pay: pM2, userVer: repo.userVer,
        sumPol: if (polW != "none") repo.sumPol - s.expPolVer + vPol else repo.sumPol,
        sumM1: if (m1W != "none") repo.sumM1 - s.expM1Ver + vM1 else repo.sumM1,
        sumM2: if (m2W != "none") repo.sumM2 - s.expM2Ver + vM2 else repo.sumM2,
        sumUser: repo.sumUser,
        cntPol: if (polW != "none") repo.cntPol + cntDelta(s.expPolVer, vPol) else repo.cntPol,
        cntM1: if (m1W != "none") repo.cntM1 + cntDelta(s.expM1Ver, vM1) else repo.cntM1,
        cntM2: if (m2W != "none") repo.cntM2 + cntDelta(s.expM2Ver, vM2) else repo.cntM2,
        cntUser: repo.cntUser,
      } else { ...repo, exists: if (hasWrites) repoExAfterPre else repo.exists },
      stepCount' = stepCount + 1, maxActiveSpaceRev' = if (stmt1B) nextSRev else maxActiveSpaceRev,
      staleCasPartialWrite' = (staleCasPartialWrite or partialA), setSnap(a, IDLE_SNAP),
      lastStep' = mkStep("updateCommit", a, "", s.targetPolicy, "", 0, hasWrites, if (won) "ok" else "conflict"),
    }
  }

  action putMembersRead(a: str, m: str, w: bool): bool = all {
    actorCanStart(a), isActive, isMemberspace(space.policy), m == "m1" or space.m1Exists or writers.w1Exists,
    keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, {
      ...IDLE_SNAP, stage: "putMem", expPolicy: space.policy, expSpaceRev: space.spaceRev,
      expRepoExists: repo.exists, expRepoRev: repo.rev, targetMember: m, targetRead: true, targetWrite: w,
      removeWriter: not(w) and wriExists(m) and not(wriRemoved(m)), expM1Ver: repo.m1Ver, expM2Ver: repo.m2Ver,
    }),
    lastStep' = mkStep("putMembersRead", a, m, "r1", "", 0, w, "armed"),
  }

  action removeMembersRead(a: str, m: str): bool = all {
    actorCanStart(a), isActive, isMemberspace(space.policy), memExists(m), keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, {
      ...IDLE_SNAP, stage: "remMem", expPolicy: space.policy, expSpaceRev: space.spaceRev,
      expRepoExists: repo.exists, expRepoRev: repo.rev, targetMember: m,
      removeWriter: wriExists(m) and not(wriRemoved(m)), expM1Ver: repo.m1Ver, expM2Ver: repo.m2Ver,
    }),
    lastStep' = mkStep("removeMembersRead", a, m, "", "", 0, false, "armed"),
  }

  action membersCommit(a: str): bool = {
    val s = getSnap(a)
    val isPut = s.stage == "putMem"
    val m = s.targetMember
    val expRecV = if (m == "m1") s.expM1Ver else s.expM2Ver
    val hasPubW = if (isPut) (areMembersPublished(s.expPolicy) or expRecV > 0) else (expRecV > 0)
    val repoEx1 = if (hasPubW and not(s.expRepoExists) and isActive) true else repo.exists
    val commonOk = isActive and space.policy == s.expPolicy and space.spaceRev == s.expSpaceRev
    val won = if (hasPubW) (commonOk and repoEx1 and repo.rev == s.expRepoRev) else commonOk
    val newVer = if (isPut and areMembersPublished(s.expPolicy)) stepCount + 1 else 0
    val newPay = if (isPut and areMembersPublished(s.expPolicy)) memberPayload(s.targetRead, s.targetWrite) else 0
    val nextM1V = if (m == "m1") newVer else repo.m1Ver
    val nextM2V = if (m == "m2") newVer else repo.m2Ver
    val remSRev = if (won and s.removeWriter) stepCount + 1 else space.spaceRev
    val finalSRev = if (won and hasPubW) (if (s.removeWriter) stepCount + 2 else stepCount + 1) else remSRev
    val nextRRev = if (won and hasPubW) stepCount + 1 else repo.rev
    val markRem1 = won and s.removeWriter and m == "m1" and writers.w1Exists and not(writers.w1Removed)
    val markRem2 = won and s.removeWriter and m == "m2" and writers.w2Exists and not(writers.w2Removed)
    all {
      s.stage == "putMem" or s.stage == "remMem",
      space' = if (won) {
        ...space, spaceRev: finalSRev,
        m1Exists: if (m == "m1") isPut else space.m1Exists, m1Read: if (m == "m1") (isPut and s.targetRead) else space.m1Read, m1Write: if (m == "m1") (isPut and s.targetWrite) else space.m1Write,
        m2Exists: if (m == "m2") isPut else space.m2Exists, m2Read: if (m == "m2") (isPut and s.targetRead) else space.m2Read, m2Write: if (m == "m2") (isPut and s.targetWrite) else space.m2Write,
      } else space,
      writers' = {
        ...writers,
        w1SpaceRev: if (markRem1) remSRev else writers.w1SpaceRev, w1Removed: if (markRem1) true else writers.w1Removed,
        w2SpaceRev: if (markRem2) remSRev else writers.w2SpaceRev, w2Removed: if (markRem2) true else writers.w2Removed,
        authExists: if (won and hasPubW) true else writers.authExists,
        authSpaceRev: if (won and hasPubW) finalSRev else writers.authSpaceRev,
        authRepoRev: if (won and hasPubW) nextRRev else writers.authRepoRev,
      },
      repo' = if (won and hasPubW) {
        ...repo, exists: repoEx1, rev: nextRRev, emptied: (repo.polVer == 0 and nextM1V == 0 and nextM2V == 0 and repo.userVer == 0),
        oplogCount: repo.oplogCount + 1, m1Ver: nextM1V, m1Pay: if (m == "m1") newPay else repo.m1Pay,
        m2Ver: nextM2V, m2Pay: if (m == "m2") newPay else repo.m2Pay,
        sumM1: if (m == "m1") repo.sumM1 - expRecV + newVer else repo.sumM1,
        sumM2: if (m == "m2") repo.sumM2 - expRecV + newVer else repo.sumM2,
        cntM1: if (m == "m1") repo.cntM1 + cntDelta(expRecV, newVer) else repo.cntM1,
        cntM2: if (m == "m2") repo.cntM2 + cntDelta(expRecV, newVer) else repo.cntM2,
      } else { ...repo, exists: repoEx1 },
      stepCount' = if (won and s.removeWriter and hasPubW) stepCount + 2 else stepCount + 1,
      maxActiveSpaceRev' = if (won) finalSRev else maxActiveSpaceRev,
      staleCasPartialWrite' = staleCasPartialWrite, setSnap(a, IDLE_SNAP),
      lastStep' = mkStep(if (isPut) "putMembersCommit" else "removeMembersCommit", a, m, "", "", 0, s.removeWriter, if (won) "ok" else "conflict"),
    }
  }

  action deleteRead(a: str): bool = all {
    actorCanStart(a), isActive, keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, { ...IDLE_SNAP, stage: "delete", deleteStamp: stepCount + 1 }),
    lastStep' = mkStep("deleteRead", a, "", "", "", stepCount + 1, false, "armed"),
  }

  action deleteCommit(a: str): bool = {
    val s = getSnap(a)
    val won = space.exists and space.deletedAt == -1
    val delAtAfter = if (won) s.deleteStamp else space.deletedAt
    val childGuard = space.exists and delAtAfter == s.deleteStamp
    all {
      s.stage == "delete",
      space' = if (childGuard) { ...EMPTY_SPACE, exists: true, deletedAt: delAtAfter, spaceRev: 0 }
               else { ...space, deletedAt: delAtAfter, spaceRev: if (won) 0 else space.spaceRev },
      writers' = if (childGuard) EMPTY_WRITERS else writers, repo' = if (childGuard) EMPTY_REPO else repo,
      stepCount' = stepCount + 1, maxActiveSpaceRev' = if (won) 0 else maxActiveSpaceRev,
      staleCasPartialWrite' = staleCasPartialWrite, setSnap(a, IDLE_SNAP),
      lastStep' = mkStep("deleteCommit", a, "", "", "", s.deleteStamp, false, if (won) "ok" else "conflict"),
    }
  }

  // Mutation-only split delete proving manager.ts:339 deleted_at child guard protects recreated spaces.
  action deleteTombstoneOnly(a: str): bool = {
    val s = getSnap(a)
    all {
      s.stage == "delete", space.exists, space.deletedAt == -1,
      space' = { ...space, deletedAt: s.deleteStamp, spaceRev: 0 }, writers' = writers, repo' = repo,
      stepCount' = stepCount + 1, maxActiveSpaceRev' = 0, staleCasPartialWrite' = staleCasPartialWrite,
      setSnap(a, { ...s, stage: "deleteSweep" }), lastStep' = mkStep("deleteTombstoneOnly", a, "", "", "", s.deleteStamp, false, "ok"),
    }
  }
  action deleteSweepChildrenImpl(a: str, checkChildGuard: bool): bool = {
    val s = getSnap(a)
    val childGuard = if (checkChildGuard) (space.exists and space.deletedAt == s.deleteStamp) else space.exists
    all {
      s.stage == "deleteSweep",
      space' = if (childGuard) { ...EMPTY_SPACE, exists: true, deletedAt: space.deletedAt, spaceRev: 0 } else space,
      writers' = if (childGuard) EMPTY_WRITERS else writers, repo' = if (childGuard) EMPTY_REPO else repo,
      stepCount' = stepCount + 1, maxActiveSpaceRev' = maxActiveSpaceRev,
      staleCasPartialWrite' = (staleCasPartialWrite or (childGuard and isActive)), setSnap(a, IDLE_SNAP),
      lastStep' = mkStep("deleteSweepChildren", a, "", "", "", s.deleteStamp, childGuard, if (childGuard) "ok" else "conflict"),
    }
  }

  action applyWriteRead(a: str, op: str): bool = all {
    actorCanStart(a), isActive, if (repo.userVer == 0) op == "create" else (op == "update" or op == "delete"),
    keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, { ...IDLE_SNAP, stage: "write", writeOp: op, expRepoExists: repo.exists, expRepoRev: repo.rev, expUserVer: repo.userVer }),
    lastStep' = mkStep("applyWriteRead", a, "user/u1", op, "", 0, false, "armed"),
  }

  action applyWriteCommit(a: str): bool = {
    val s = getSnap(a)
    val repoEx1 = if (not(s.expRepoExists) and isActive) true else repo.exists
    val won = repoEx1 and repo.rev == s.expRepoRev and isActive
    val newVer = if (s.writeOp == "delete") 0 else stepCount + 1
    all {
      s.stage == "write", space' = space, writers' = writers,
      repo' = if (won) {
        ...repo, exists: repoEx1, rev: stepCount + 1,
        emptied: (repo.polVer == 0 and repo.m1Ver == 0 and repo.m2Ver == 0 and newVer == 0),
        oplogCount: repo.oplogCount + 1, userVer: newVer,
        sumUser: repo.sumUser - s.expUserVer + newVer, cntUser: repo.cntUser + cntDelta(s.expUserVer, newVer),
      } else { ...repo, exists: repoEx1 },
      stepCount' = stepCount + 1, maxActiveSpaceRev' = maxActiveSpaceRev,
      staleCasPartialWrite' = staleCasPartialWrite, setSnap(a, IDLE_SNAP),
      lastStep' = mkStep("applyWriteCommit", a, "user/u1", s.writeOp, "", newVer, false, if (won) "ok" else "conflict"),
    }
  }

  action recordWriterRead(a: str, m: str, inRev: int): bool = all {
    actorCanStart(a), isActive, m == "m1" or space.m1Exists or writers.w1Exists,
    not(wriExists(m)) or wriRepoRev(m) < inRev,
    keepCoreUnchanged, stepCount' = stepCount + 1,
    setSnap(a, { ...IDLE_SNAP, stage: "writer", targetMember: m, expSpaceRev: space.spaceRev, incomingRepoRev: inRev }),
    lastStep' = mkStep("recordWriterRead", a, m, "", "", inRev, false, "armed"),
  }

  action recordWriterCommitImpl(a: str, checkDeletedNull: bool): bool = {
    val s = getSnap(a)
    val m = s.targetMember
    val won = (if (checkDeletedNull) isActive else space.exists) and space.spaceRev == s.expSpaceRev and
              not(wriExists(m) and wriRepoRev(m) >= s.incomingRepoRev)
    val nextSRev = if (won) stepCount + 1 else space.spaceRev
    all {
      s.stage == "writer", space' = { ...space, spaceRev: nextSRev },
      writers' = if (won) {
        ...writers,
        w1Exists: if (m == "m1") true else writers.w1Exists, w1SpaceRev: if (m == "m1") nextSRev else writers.w1SpaceRev,
        w1RepoRev: if (m == "m1") s.incomingRepoRev else writers.w1RepoRev, w1Removed: if (m == "m1") false else writers.w1Removed,
        w2Exists: if (m == "m2") true else writers.w2Exists, w2SpaceRev: if (m == "m2") nextSRev else writers.w2SpaceRev,
        w2RepoRev: if (m == "m2") s.incomingRepoRev else writers.w2RepoRev, w2Removed: if (m == "m2") false else writers.w2Removed,
      } else writers,
      repo' = repo, stepCount' = stepCount + 1, maxActiveSpaceRev' = if (won and isActive) nextSRev else maxActiveSpaceRev,
      staleCasPartialWrite' = staleCasPartialWrite, setSnap(a, IDLE_SNAP),
      lastStep' = mkStep("recordWriterCommit", a, m, "", "", s.incomingRepoRev, false, if (won) "ok" else "conflict"),
    }
  }

  action pruneEmptyActiveRepo: bool = all {
    isActive, repo.exists, repo.emptied, repo.polVer == 0, repo.m1Ver == 0, repo.m2Ver == 0, repo.userVer == 0,
    space' = space,
    writers' = {
      ...writers,
      w1Exists: writers.w1Exists and not(writers.w1Removed), w1SpaceRev: if (writers.w1Removed) 0 else writers.w1SpaceRev,
      w1RepoRev: if (writers.w1Removed) 0 else writers.w1RepoRev, w1Removed: false,
      w2Exists: writers.w2Exists and not(writers.w2Removed), w2SpaceRev: if (writers.w2Removed) 0 else writers.w2SpaceRev,
      w2RepoRev: if (writers.w2Removed) 0 else writers.w2RepoRev, w2Removed: false,
    },
    repo' = EMPTY_REPO, stepCount' = stepCount + 1, maxActiveSpaceRev' = maxActiveSpaceRev,
    staleCasPartialWrite' = staleCasPartialWrite, snapA1' = snapA1, snapA2' = snapA2,
    lastStep' = mkStep("pruneEmptyRepo", "maint", "", "", "", 0, false, "ok"),
  }

  action idleAtHorizon: bool = all {
    stepCount >= MAX_HORIZON, keepCoreUnchanged, stepCount' = stepCount,
    snapA1' = snapA1, snapA2' = snapA2, lastStep' = mkStep("idleAtHorizon", "", "", "", "", 0, false, "ok"),
  }

  action stepWith(useDigestGuard: bool, checkDelNull: bool, bug11: bool): bool = any {
    { nondet p = POLICIES.oneOf(); createSpace(p) },
    { nondet a = ACTORS.oneOf(); nondet p = POLICIES.oneOf(); updateRead(a, p) },
    { nondet a = ACTORS.oneOf(); updateCommitImpl(a, useDigestGuard, bug11) },
    { nondet a = ACTORS.oneOf(); nondet m = MEMBERS.oneOf(); nondet w = Set(true, false).oneOf(); putMembersRead(a, m, w) },
    { nondet a = ACTORS.oneOf(); nondet m = MEMBERS.oneOf(); removeMembersRead(a, m) },
    { nondet a = ACTORS.oneOf(); membersCommit(a) },
    { nondet a = ACTORS.oneOf(); deleteRead(a) },
    { nondet a = ACTORS.oneOf(); deleteCommit(a) },
    { nondet a = ACTORS.oneOf(); nondet op = Set("create", "update", "delete").oneOf(); applyWriteRead(a, op) },
    { nondet a = ACTORS.oneOf(); applyWriteCommit(a) },
    { nondet a = ACTORS.oneOf(); nondet m = MEMBERS.oneOf(); nondet ir = INCOMING_REVS.oneOf(); recordWriterRead(a, m, ir) },
    { nondet a = ACTORS.oneOf(); recordWriterCommitImpl(a, checkDelNull) },
    pruneEmptyActiveRepo,
    idleAtHorizon,
  }

  action step = stepWith(true, true, false)
  action mutatedStep_noMemberDigestGuard = stepWith(false, true, false)
  action mutatedStep_recordWriterDropsDeletedNullGuard = stepWith(true, false, false)
  action mutatedStep_bug11DiscardOnEnter = stepWith(true, true, true)
  action mutatedStep_deleteDropsChildGuard = any {
    stepWith(true, true, false),
    { nondet a = ACTORS.oneOf(); deleteTombstoneOnly(a) },
    { nondet a = ACTORS.oneOf(); deleteSweepChildrenImpl(a, false) },
  }

  invariant inv_deleted_space_has_no_live_children =
    (space.exists and space.deletedAt != -1) implies (
      space.policy == "none" and not(repo.exists) and not(writers.authExists) and
      not(space.m1Exists) and not(space.m2Exists) and not(writers.w1Exists) and not(writers.w2Exists) and
      repo.polVer == 0 and repo.m1Ver == 0 and repo.m2Ver == 0 and repo.userVer == 0 and repo.oplogCount == 0 and space.spaceRev == 0
    )
  invariant inv_non_memberspace_has_no_members =
    not(isMemberspace(space.policy)) implies (not(space.m1Exists) and not(space.m2Exists))
  invariant inv_sethash_matches_records =
    if (repo.exists)
      repo.sumPol == repo.polVer and repo.cntPol == (if (repo.polVer > 0) 1 else 0) and
      repo.sumM1 == repo.m1Ver and repo.cntM1 == (if (repo.m1Ver > 0) 1 else 0) and
      repo.sumM2 == repo.m2Ver and repo.cntM2 == (if (repo.m2Ver > 0) 1 else 0) and
      repo.sumUser == repo.userVer and repo.cntUser == (if (repo.userVer > 0) 1 else 0)
    else
      repo.polVer == 0 and repo.m1Ver == 0 and repo.m2Ver == 0 and repo.userVer == 0 and repo.oplogCount == 0 and
      repo.sumPol == 0 and repo.sumM1 == 0 and repo.sumM2 == 0 and repo.sumUser == 0 and
      repo.cntPol == 0 and repo.cntM1 == 0 and repo.cntM2 == 0 and repo.cntUser == 0
  invariant inv_published_policy_matches_space_policy =
    isActive implies (if (isPolicyPublished(space.policy)) repo.exists and repo.polVer > 0 and repo.polPay == policyCode(space.policy) else repo.polVer == 0)
  invariant inv_published_members_match_members_table =
    isActive implies (
      (if (areMembersPublished(space.policy) and space.m1Exists) repo.exists and repo.m1Ver > 0 and repo.m1Pay == memberPayload(space.m1Read, space.m1Write) else repo.m1Ver == 0) and
      (if (areMembersPublished(space.policy) and space.m2Exists) repo.exists and repo.m2Ver > 0 and repo.m2Pay == memberPayload(space.m2Read, space.m2Write) else repo.m2Ver == 0)
    )
  invariant inv_space_rev_monotonic_and_dominates_writers =
    isActive implies (
      space.spaceRev >= maxActiveSpaceRev and
      (writers.w1Exists implies (writers.w1SpaceRev > 0 and writers.w1SpaceRev <= space.spaceRev)) and
      (writers.w2Exists implies (writers.w2SpaceRev > 0 and writers.w2SpaceRev <= space.spaceRev)) and
      (writers.authExists implies (writers.authSpaceRev > 0 and writers.authSpaceRev <= space.spaceRev))
    )
  invariant inv_no_stale_cas_partial_write = not(staleCasPartialWrite)

  run witness_memberDigestConflictRetryTest =
    init.then(createSpace("member_ff")).then(updateRead("a1", "member_ft"))
      .then(putMembersRead("a2", "m1", true)).then(membersCommit("a2"))
      .then(updateCommitImpl("a1", true, false)).expect(lastStep.outcome == "conflict" and space.policy == "member_ff")
      .then(updateRead("a1", "member_ft")).then(updateCommitImpl("a1", true, false))
      .expect(lastStep.outcome == "ok" and repo.m1Ver > 0 and inv_published_members_match_members_table)
  run witness_bug11PersonalToMemberCasRaceTest =
    init.then(createSpace("personal")).then(updateRead("a1", "member_ff"))
      .then(updateRead("a2", "member_ff")).then(updateCommitImpl("a2", true, false))
      .then(putMembersRead("a2", "m1", true)).then(membersCommit("a2"))
      .then(updateCommitImpl("a1", true, false))
      .expect(lastStep.outcome == "conflict" and space.m1Exists and inv_no_stale_cas_partial_write)
  run witness_deleteRecreateAndPrunedRepoUpdateTest =
    init.then(createSpace("member_tf")).then(putMembersRead("a1", "m1", true)).then(membersCommit("a1"))
      .then(recordWriterRead("a1", "m1", 1)).then(recordWriterCommitImpl("a1", true))
      .then(putMembersRead("a1", "m1", false)).then(membersCommit("a1")).expect(writers.w1Removed)
      .then(deleteRead("a1")).then(deleteCommit("a1")).expect(inv_deleted_space_has_no_live_children)
      .then(createSpace("member_tf")).then(updateRead("a1", "member_ff")).then(updateCommitImpl("a1", true, false))
      .then(pruneEmptyActiveRepo).expect(not(repo.exists))
      .then(updateRead("a1", "member_tf")).then(updateCommitImpl("a1", true, false))
      .expect(repo.exists and inv_published_policy_matches_space_policy and inv_sethash_matches_records)
  run witness_dualCasRemoveWriterAndApplyWriteTest =
    init.then(createSpace("member_tt")).then(putMembersRead("a1", "m1", true)).then(membersCommit("a1"))
      .then(recordWriterRead("a1", "m1", 1)).then(recordWriterCommitImpl("a1", true))
      .then(removeMembersRead("a1", "m1")).then(applyWriteRead("a2", "create")).then(applyWriteCommit("a2"))
      .then(membersCommit("a1")).expect(lastStep.outcome == "conflict" and space.m1Exists)
      .then(removeMembersRead("a1", "m1")).then(membersCommit("a1"))
      .expect(lastStep.outcome == "ok" and repo.m1Ver == 0 and writers.w1Removed and inv_sethash_matches_records)

  run mutation_noMemberDigestGuardTest =
    init.then(createSpace("member_ff")).then(updateRead("a1", "member_ft"))
      .then(putMembersRead("a2", "m1", true)).then(membersCommit("a2"))
      .then(updateCommitImpl("a1", false, false)).expect(not(inv_published_members_match_members_table))
  run mutation_recordWriterDropsDeletedNullGuardTest =
    init.then(createSpace("member_ff")).then(recordWriterRead("a1", "m1", 1))
      .then(deleteRead("a2")).then(deleteCommit("a2"))
      .then(recordWriterCommitImpl("a1", false)).expect(not(inv_deleted_space_has_no_live_children))
  run mutation_bug11DiscardOnEnterTest =
    init.then(createSpace("personal")).then(updateRead("a1", "member_ff"))
      .then(updateRead("a2", "member_ff")).then(updateCommitImpl("a2", true, false))
      .then(putMembersRead("a2", "m1", true)).then(membersCommit("a2"))
      .then(updateCommitImpl("a1", true, true)).expect(not(inv_no_stale_cas_partial_write))
  run mutation_deleteDropsChildGuardTest =
    init.then(createSpace("member_tf")).then(deleteRead("a1")).then(deleteTombstoneOnly("a1"))
      .then(createSpace("member_tf")).then(deleteSweepChildrenImpl("a1", false))
      .expect(not(inv_no_stale_cas_partial_write))
}
