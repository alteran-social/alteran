// @quint-max-steps 9
// @quint-mutation mutatedStep_upsertOnImmediateFail inv_no_zombie_repo_retry_resurrection 8
// @quint-mutation mutatedStep_unboundedClear inv_repo_retry_never_regresses_rev 8
// @quint-mutation mutatedStep_cronDropsNoticeKindGuard inv_space_deleted_never_overwritten_by_expired_notice 8
// @quint-mutation mutatedStep_unguardedLeaseRelease inv_lease_release_never_steals_other_owner 8
// @quint-mutation mutatedStep_unguardedExpiredRemove inv_no_stale_expired_waitUntil_deletes_unnotified_reg 8
// @quint-mutation mutatedStep_deleteWaitUntilDropsRetryAtGuard inv_no_stale_delete_waitUntil_clears_newer_delete 8

// Formal model of Alteran's transactional notification outbox, retry FSMs,
// syncer registration quotas, notification leases, and waitUntil vs. cron races.
// Separate top-level flat vars maximize Apalache cone-of-influence pruning.
module space_notifications_outbox {
  pure val ENDPOINTS: Set[str] = Set("ep1", "ep2")
  pure val CRONS: Set[str] = Set("cron1", "cron2")
  pure val OUTCOMES: Set[str] = Set("ok", "permanent", "retryable")
  pure val WU_OUTCOMES: Set[str] = Set("ok", "permanent", "retryable", "crashed")
  pure val ACCOUNT_STATUSES: Set[str] = Set("active", "deactivated", "takendown", "deleted")
  pure val REVS: Set[int] = Set(1, 2, 3, 4)
  pure val CLOCK_STEPS: Set[int] = Set(1, 2, 3, 4, 5, 6)
  pure val MAX_ORIGIN: int = 2
  pure val MAX_REV: int = 4
  pure val CLOCK_MAX: int = 6
  pure val INITIAL_DELAY: int = 1
  pure val BACKOFF: int = 1
  pure val LEASE_TTL: int = 1
  // 18h/tick maps Alteran's real 24h repo window (18h < 24h <= 36h) and 72h
  // syncer window (54h < 72h <= 72h) while keeping max jittered backoff (12h) < 18h.
  pure val REPO_WINDOW: int = 2
  pure val SYNCER_WINDOW: int = 4

  type RepoRetryRow = { exists: bool, repoRev: int, attempts: int, retryAt: int, expiresAt: int }
  type SyncerRegRow = { exists: bool, expiresAt: int, expiryNotified: bool }
  type SyncerRetryRow = { exists: bool, kind: str, spaceRev: int, attempts: int, retryAt: int, expiresAt: int }
  type LeaseRow = { exists: bool, owner: str, expiresAt: int }
  type WuRepoFlags = { r1: bool, r2: bool, r3: bool, r4: bool }
  type WuExpiredTask = { active: bool, spaceRev: int, expectedRetryAt: int, expiresAt: int }
  type CronState = { stage: str, readClock: int, ep: str, kind: str, rev: int, attempts: int, retryAt: int, expiresAt: int }
  type StepLog = { operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str }

  pure val EMPTY_REPO: RepoRetryRow = { exists: false, repoRev: 0, attempts: 0, retryAt: -1, expiresAt: -1 }
  pure val EMPTY_REG: SyncerRegRow = { exists: false, expiresAt: -1, expiryNotified: false }
  pure val EMPTY_SRETRY: SyncerRetryRow = { exists: false, kind: "", spaceRev: 0, attempts: 0, retryAt: -1, expiresAt: -1 }
  pure val EMPTY_LEASE: LeaseRow = { exists: false, owner: "", expiresAt: -1 }
  pure val EMPTY_WU_REPO: WuRepoFlags = { r1: false, r2: false, r3: false, r4: false }
  pure val EMPTY_WU_EXP: WuExpiredTask = { active: false, spaceRev: 0, expectedRetryAt: -1, expiresAt: -1 }
  pure val IDLE_CRON: CronState = { stage: "idle", readClock: -1, ep: "", kind: "", rev: -1, attempts: 0, retryAt: -1, expiresAt: -1 }

  pure def maxInt(a: int, b: int): int = if (a >= b) a else b
  pure def mkStep(op: str, act: str, tgt: str, a1: str, a2: str, n1: int, f1: bool, out: str): StepLog =
    { operation: op, actor: act, target: tgt, arg1: a1, arg2: a2, num1: n1, flag1: f1, outcome: out }
  pure def getWuRepo(f: WuRepoFlags, rev: int): bool =
    if (rev == 1) f.r1 else (if (rev == 2) f.r2 else (if (rev == 3) f.r3 else f.r4))
  pure def setWuRepo(f: WuRepoFlags, rev: int, v: bool): WuRepoFlags =
    if (rev == 1) { ...f, r1: v } else (if (rev == 2) { ...f, r2: v } else (if (rev == 3) { ...f, r3: v } else { ...f, r4: v }))

  var clock: int
  var accountStatus: str
  var spaceState: str
  var lastDeleteClock: int
  var committedRepoRev: int
  var nextSpaceRev: int
  var repoRetry: RepoRetryRow
  var lease: LeaseRow
  var reg1: SyncerRegRow
  var reg2: SyncerRegRow
  var sRetry1: SyncerRetryRow
  var sRetry2: SyncerRetryRow
  var wuRepo: WuRepoFlags
  var wuExp1: WuExpiredTask
  var wuExp2: WuExpiredTask
  var wuDelRetry1: int
  var wuDelRetry2: int
  var wuDelStaleRetry1: int
  var wuDelStaleRetry2: int
  var cron1: CronState
  var cron2: CronState
  var clearedMaxRepoRev: int
  var delExp1: bool
  var delExp2: bool
  var term1: bool
  var term2: bool
  var inactiveHttp: bool
  var staleExpiredRemoved: bool
  var staleDeleteCleared: bool
  var overflowChecked: bool
  var lastStep: StepLog

  def getReg(ep: str): SyncerRegRow = if (ep == "ep1") reg1 else reg2
  def getSRetry(ep: str): SyncerRetryRow = if (ep == "ep1") sRetry1 else sRetry2
  def getWuExp(ep: str): WuExpiredTask = if (ep == "ep1") wuExp1 else wuExp2
  def getCron(c: str): CronState = if (c == "cron1") cron1 else cron2
  def isRepoDueAt(at: int): bool = repoRetry.exists and repoRetry.retryAt <= at
  def isSRetryDueAt(row: SyncerRetryRow, at: int): bool = row.exists and row.retryAt <= at
  def anySyncerDueAt(at: int): bool = isSRetryDueAt(sRetry1, at) or isSRetryDueAt(sRetry2, at)
  def isEarliestDue(ep: str, at: int): bool =
    if (ep == "ep1") isSRetryDueAt(sRetry1, at) and (not(isSRetryDueAt(sRetry2, at)) or sRetry1.retryAt <= sRetry2.retryAt)
    else isSRetryDueAt(sRetry2, at) and (not(isSRetryDueAt(sRetry1, at)) or sRetry2.retryAt < sRetry1.retryAt)
  def isSyncerOwedAt(reg: SyncerRegRow, kind: str, at: int): bool =
    if (kind == "expired") reg.exists and reg.expiresAt <= at else spaceState == "deleted"
  def isClaimable(reg: SyncerRegRow): bool = reg.exists and reg.expiresAt <= clock and not(reg.expiryNotified)
  def activeRegCount: int =
    (if (reg1.exists and reg1.expiresAt > clock) 1 else 0) + (if (reg2.exists and reg2.expiresAt > clock) 1 else 0)

  action keepEnv: bool = all { clock' = clock, accountStatus' = accountStatus, spaceState' = spaceState, lastDeleteClock' = lastDeleteClock, overflowChecked' = overflowChecked }
  action keepRepo: bool = all { committedRepoRev' = committedRepoRev, repoRetry' = repoRetry, wuRepo' = wuRepo, clearedMaxRepoRev' = clearedMaxRepoRev }
  action keepSyncerData: bool = all { reg1' = reg1, reg2' = reg2, sRetry1' = sRetry1, sRetry2' = sRetry2, nextSpaceRev' = nextSpaceRev }
  action keepSyncerTasks: bool = all { wuExp1' = wuExp1, wuExp2' = wuExp2, wuDelRetry1' = wuDelRetry1, wuDelRetry2' = wuDelRetry2, wuDelStaleRetry1' = wuDelStaleRetry1, wuDelStaleRetry2' = wuDelStaleRetry2 }
  action keepSyncerGhost: bool = all { delExp1' = delExp1, delExp2' = delExp2, term1' = term1, term2' = term2 }
  action keepProbes: bool = all { inactiveHttp' = inactiveHttp, staleExpiredRemoved' = staleExpiredRemoved, staleDeleteCleared' = staleDeleteCleared }
  action keepCron: bool = all { lease' = lease, cron1' = cron1, cron2' = cron2 }

  action init: bool = all {
    clock' = 0, accountStatus' = "active", spaceState' = "active", lastDeleteClock' = -1, committedRepoRev' = 0, nextSpaceRev' = 0,
    repoRetry' = EMPTY_REPO, lease' = EMPTY_LEASE, reg1' = EMPTY_REG, reg2' = EMPTY_REG, sRetry1' = EMPTY_SRETRY, sRetry2' = EMPTY_SRETRY,
    wuRepo' = EMPTY_WU_REPO, wuExp1' = EMPTY_WU_EXP, wuExp2' = EMPTY_WU_EXP,
    wuDelRetry1' = -1, wuDelRetry2' = -1, wuDelStaleRetry1' = -1, wuDelStaleRetry2' = -1, cron1' = IDLE_CRON, cron2' = IDLE_CRON,
    clearedMaxRepoRev' = 0, delExp1' = false, delExp2' = false, term1' = false, term2' = false,
    inactiveHttp' = false, staleExpiredRemoved' = false, staleDeleteCleared' = false, overflowChecked' = false,
    lastStep' = mkStep("init", "system", "", "", "", 0, false, "ok"),
  }

  action commitRemoteWriteWithOutbox: bool = all {
    accountStatus == "active", committedRepoRev < MAX_REV,
    val nextRev = committedRepoRev + 1
    all {
      committedRepoRev' = nextRev, clearedMaxRepoRev' = clearedMaxRepoRev, wuRepo' = setWuRepo(wuRepo, nextRev, true),
      repoRetry' = { exists: true, repoRev: nextRev, attempts: 0, retryAt: clock + INITIAL_DELAY, expiresAt: clock + REPO_WINDOW },
      keepEnv, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
      lastStep' = mkStep("commitRemoteWrite", "local", "remote", "", "", nextRev, false, "ok"),
    },
  }

  action waitUntilRepoFinish(rev: int, outcome: str, upsertBug: bool, unboundedClearBug: bool): bool = all {
    getWuRepo(wuRepo, rev),
    val nextRetry = if (outcome == "crashed") repoRetry else (if (outcome == "retryable") (
      if (repoRetry.exists and repoRetry.repoRev == rev and repoRetry.attempts == 0) { ...repoRetry, attempts: 1, retryAt: clock + BACKOFF }
      else (if (upsertBug and (not(repoRetry.exists) or repoRetry.repoRev < rev))
        { exists: true, repoRev: rev, attempts: 1, retryAt: clock + BACKOFF, expiresAt: clock + REPO_WINDOW } else repoRetry)
    ) else (if (repoRetry.exists and (unboundedClearBug or repoRetry.repoRev <= rev)) EMPTY_REPO else repoRetry))
    all {
      committedRepoRev' = committedRepoRev, repoRetry' = nextRetry, wuRepo' = setWuRepo(wuRepo, rev, false),
      clearedMaxRepoRev' = if (outcome == "ok" or outcome == "permanent") maxInt(clearedMaxRepoRev, rev) else clearedMaxRepoRev,
      keepEnv, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
      lastStep' = mkStep(if (outcome == "crashed") "waitUntilCrashRepo" else "waitUntilRepoFinish", "wuRepo", "remote", outcome, "", rev, false, outcome),
    },
  }

  action registerOrRenewSyncer(ep: str, ttl: int): bool = all {
    spaceState == "active", ep == "ep1" or reg1.exists or sRetry1.exists or wuExp1.active or wuDelRetry1 != -1,
    val curReg = getReg(ep)
    val nextReg = { exists: true, expiresAt: clock + ttl, expiryNotified: false }
    all {
      not(curReg.exists and curReg.expiresAt == clock + ttl and not(curReg.expiryNotified) and not(getSRetry(ep).exists)),
      keepEnv, keepRepo, keepSyncerTasks, keepProbes, keepCron, nextSpaceRev' = nextSpaceRev, delExp1' = delExp1, delExp2' = delExp2,
      // Bug 2 fix: renewal atomically removes stale syncer retry rows for (space, ep, token).
      reg1' = if (ep == "ep1") nextReg else reg1, reg2' = if (ep == "ep2") nextReg else reg2,
      sRetry1' = if (ep == "ep1") EMPTY_SRETRY else sRetry1, sRetry2' = if (ep == "ep2") EMPTY_SRETRY else sRetry2,
      term1' = if (ep == "ep1") false else term1, term2' = if (ep == "ep2") false else term2,
      lastStep' = mkStep("registerOrRenewSyncer", "syncer", ep, "", "", ttl, false, "ok"),
    },
  }

  action attemptOriginQuotaOverflow: bool = all {
    not(overflowChecked), spaceState == "deleted" or activeRegCount >= MAX_ORIGIN,
    clock' = clock, accountStatus' = accountStatus, spaceState' = spaceState, lastDeleteClock' = lastDeleteClock, overflowChecked' = true,
    keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
    lastStep' = mkStep("attemptOriginQuotaOverflow", "syncer", "epOverflow", "", "", 1, false, if (spaceState == "deleted") "spaceDeleted" else "quotaExceeded"),
  }

  action claimLapsedAndStartWaitUntil: bool = all {
    accountStatus == "active", spaceState == "active", nextSpaceRev < MAX_REV,
    isClaimable(reg1) or isClaimable(reg2), not(isClaimable(reg1) and wuExp1.active), not(isClaimable(reg2) and wuExp2.active),
    val rev = nextSpaceRev + 1
    // Bug 2 fix: ON CONFLICT DO NOTHING in stmt 0 + EXISTS(notice_json = ?) guard in stmt 1.
    val ins1 = isClaimable(reg1) and not(sRetry1.exists)
    val ins2 = isClaimable(reg2) and not(sRetry2.exists)
    val rowNew = { exists: true, kind: "expired", spaceRev: rev, attempts: 0, retryAt: clock + INITIAL_DELAY, expiresAt: clock + SYNCER_WINDOW }
    val wuNew = { active: true, spaceRev: rev, expectedRetryAt: clock + INITIAL_DELAY, expiresAt: clock + SYNCER_WINDOW }
    all {
      keepEnv, keepRepo, keepSyncerGhost, keepProbes, keepCron, nextSpaceRev' = rev,
      wuDelRetry1' = wuDelRetry1, wuDelRetry2' = wuDelRetry2, wuDelStaleRetry1' = wuDelStaleRetry1, wuDelStaleRetry2' = wuDelStaleRetry2,
      sRetry1' = if (ins1) rowNew else sRetry1, sRetry2' = if (ins2) rowNew else sRetry2,
      reg1' = if (ins1) { ...reg1, expiryNotified: true } else reg1, reg2' = if (ins2) { ...reg2, expiryNotified: true } else reg2,
      wuExp1' = if (ins1) wuNew else wuExp1, wuExp2' = if (ins2) wuNew else wuExp2,
      lastStep' = mkStep("claimLapsedAndStartWaitUntil", "authority", "local", "", "", rev, false, "ok"),
    },
  }

  action deleteSpaceWithOutbox: bool = all {
    accountStatus == "active", spaceState == "active",
    val r1 = reg1.exists
    val r2 = reg2.exists
    val retryAtVal = clock + INITIAL_DELAY
    val delRow = { exists: true, kind: "deleted", spaceRev: 0, attempts: 0, retryAt: retryAtVal, expiresAt: clock + SYNCER_WINDOW }
    all {
      clock' = clock, accountStatus' = accountStatus, spaceState' = "deleted", lastDeleteClock' = clock, overflowChecked' = false,
      keepRepo, keepProbes, keepCron, nextSpaceRev' = nextSpaceRev, wuExp1' = wuExp1, wuExp2' = wuExp2,
      sRetry1' = if (r1) delRow else sRetry1, sRetry2' = if (r2) delRow else sRetry2, reg1' = EMPTY_REG, reg2' = EMPTY_REG,
      wuDelRetry1' = if (r1) retryAtVal else wuDelRetry1, wuDelRetry2' = if (r2) retryAtVal else wuDelRetry2,
      wuDelStaleRetry1' = if (r1 and wuDelRetry1 != -1) wuDelRetry1 else wuDelStaleRetry1,
      wuDelStaleRetry2' = if (r2 and wuDelRetry2 != -1) wuDelRetry2 else wuDelStaleRetry2,
      delExp1' = r1, delExp2' = r2, term1' = false, term2' = false,
      lastStep' = mkStep("deleteSpaceWithOutbox", "authority", "local", "", "", 0, false, "ok"),
    },
  }

  action recreateSpace: bool = all {
    // Wall-clock recreate + confirmRegistration strictly advances past prior delete timestamp.
    accountStatus == "active", spaceState == "deleted", clock > lastDeleteClock,
    clock' = clock, accountStatus' = accountStatus, spaceState' = "active", lastDeleteClock' = lastDeleteClock, overflowChecked' = false,
    keepRepo, keepProbes, keepCron, nextSpaceRev' = nextSpaceRev, reg1' = reg1, reg2' = reg2, wuExp1' = wuExp1, wuExp2' = wuExp2,
    // Bug 2 recreate fix: atomically clears stale syncer retries on space recreation.
    sRetry1' = EMPTY_SRETRY, sRetry2' = EMPTY_SRETRY, wuDelRetry1' = -1, wuDelRetry2' = -1,
    wuDelStaleRetry1' = if (wuDelRetry1 != -1) wuDelRetry1 else wuDelStaleRetry1,
    wuDelStaleRetry2' = if (wuDelRetry2 != -1) wuDelRetry2 else wuDelStaleRetry2,
    delExp1' = false, delExp2' = false, term1' = false, term2' = false,
    lastStep' = mkStep("recreateSpace", "authority", "local", "", "", 0, false, "ok"),
  }

  action waitUntilExpiredFinish(ep: str, outcome: str, unguardedRemoveBug: bool): bool = all {
    getWuExp(ep).active,
    val task = getWuExp(ep)
    val row = getSRetry(ep)
    val reg = getReg(ep)
    val matches = row.exists and row.kind == "expired" and row.spaceRev == task.spaceRev and row.retryAt == task.expectedRetryAt and row.attempts == 0
    val nextRow = if (outcome == "crashed") row else (if (outcome == "retryable") (if (clock < task.expiresAt and matches) { ...row, attempts: 1, retryAt: clock + BACKOFF } else row) else (if (matches) EMPTY_SRETRY else row))
    // Bug 12 fix: gate removeLapsedSyncerNotifyRegistration on cleared === true (matches).
    val removeReg = outcome == "permanent" and (unguardedRemoveBug or matches) and reg.exists and reg.expiresAt <= clock
    val done = (outcome == "ok" or outcome == "permanent") and matches
    all {
      keepEnv, keepRepo, keepCron, nextSpaceRev' = nextSpaceRev,
      wuDelRetry1' = wuDelRetry1, wuDelRetry2' = wuDelRetry2, wuDelStaleRetry1' = wuDelStaleRetry1, wuDelStaleRetry2' = wuDelStaleRetry2,
      delExp1' = delExp1, delExp2' = delExp2, inactiveHttp' = inactiveHttp, staleDeleteCleared' = staleDeleteCleared,
      sRetry1' = if (ep == "ep1") nextRow else sRetry1, sRetry2' = if (ep == "ep2") nextRow else sRetry2,
      reg1' = if (ep == "ep1" and removeReg) EMPTY_REG else reg1, reg2' = if (ep == "ep2" and removeReg) EMPTY_REG else reg2,
      wuExp1' = if (ep == "ep1") EMPTY_WU_EXP else wuExp1, wuExp2' = if (ep == "ep2") EMPTY_WU_EXP else wuExp2,
      term1' = if (ep == "ep1" and done) true else term1, term2' = if (ep == "ep2" and done) true else term2,
      staleExpiredRemoved' = (staleExpiredRemoved or (removeReg and not(matches) and not(reg.expiryNotified))),
      lastStep' = mkStep(if (outcome == "crashed") "waitUntilCrashSyncer" else "waitUntilExpiredFinish", "wuSyncer", ep, if (outcome == "crashed") "expired" else outcome, "", task.spaceRev, false, outcome),
    },
  }

  action waitUntilDeletedFinish(ep: str, outcome: str, isStale: bool, dropDeleteRetryAtBug: bool): bool = all {
    val taskRetryAt = if (isStale) (if (ep == "ep1") wuDelStaleRetry1 else wuDelStaleRetry2) else (if (ep == "ep1") wuDelRetry1 else wuDelRetry2)
    val row = getSRetry(ep)
    // Bug 13 fix: include retryAtMs CAS guard on #spaceDeleted clear/reschedule.
    val matches = row.exists and row.kind == "deleted" and row.attempts == 0 and (dropDeleteRetryAtBug or row.retryAt == taskRetryAt)
    val cleared = (outcome == "ok" or outcome == "permanent") and matches
    val nextRow = if (outcome == "crashed" or not(matches)) row else (if (outcome == "retryable") { ...row, attempts: 1, retryAt: clock + BACKOFF } else EMPTY_SRETRY)
    all {
      taskRetryAt != -1, keepEnv, keepRepo, keepCron, nextSpaceRev' = nextSpaceRev, reg1' = reg1, reg2' = reg2, wuExp1' = wuExp1, wuExp2' = wuExp2,
      term1' = term1, term2' = term2, inactiveHttp' = inactiveHttp, staleExpiredRemoved' = staleExpiredRemoved,
      sRetry1' = if (ep == "ep1") nextRow else sRetry1, sRetry2' = if (ep == "ep2") nextRow else sRetry2,
      wuDelRetry1' = if (not(isStale) and ep == "ep1") -1 else wuDelRetry1, wuDelRetry2' = if (not(isStale) and ep == "ep2") -1 else wuDelRetry2,
      wuDelStaleRetry1' = if (isStale and ep == "ep1") -1 else wuDelStaleRetry1, wuDelStaleRetry2' = if (isStale and ep == "ep2") -1 else wuDelStaleRetry2,
      delExp1' = if (ep == "ep1" and cleared) false else delExp1, delExp2' = if (ep == "ep2" and cleared) false else delExp2,
      staleDeleteCleared' = (staleDeleteCleared or (isStale and cleared)),
      lastStep' = mkStep(if (outcome == "crashed") "waitUntilCrashSyncer" else "waitUntilDeletedFinish", "wuSyncer", ep, if (outcome == "crashed") "deleted" else outcome, "", 0, isStale, outcome),
    },
  }

  action cronAcquireLease(cron: str, targetKind: str): bool = all {
    getCron(cron).stage == "idle", cron == "cron1" or cron1.stage != "idle" or (lease.exists and lease.owner == "cron1"),
    (targetKind == "repo" and isRepoDueAt(clock)) or (targetKind == "syncer" and anySyncerDueAt(clock)),
    not(lease.exists) or lease.owner == cron or lease.expiresAt <= clock,
    val nextC = { ...IDLE_CRON, stage: if (targetKind == "repo") "leasedRepo" else "leasedSyncer", readClock: clock }
    all {
      keepEnv, keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes,
      lease' = { exists: true, owner: cron, expiresAt: clock + LEASE_TTL },
      cron1' = if (cron == "cron1") nextC else cron1, cron2' = if (cron == "cron2") nextC else cron2,
      lastStep' = mkStep("cronAcquireLease", cron, targetKind, "", "", clock, false, "ok"),
    },
  }

  action cronReadDueRepo(cron: str): bool = all {
    getCron(cron).stage == "leasedRepo",
    val st = getCron(cron)
    val at = st.readClock
    val due = isRepoDueAt(at)
    val dropNow = due and (repoRetry.expiresAt <= at or accountStatus == "deleted")
    val deferNow = due and not(dropNow) and accountStatus != "active"
    val startHttp = due and not(dropNow) and not(deferNow)
    val nextC = if (startHttp) { ...st, stage: "deliveringRepo", rev: repoRetry.repoRev, attempts: repoRetry.attempts, expiresAt: repoRetry.expiresAt } else { ...st, stage: "releasing" }
    all {
      keepEnv, keepSyncerData, keepSyncerTasks, keepSyncerGhost, lease' = lease, committedRepoRev' = committedRepoRev, wuRepo' = wuRepo,
      staleExpiredRemoved' = staleExpiredRemoved, staleDeleteCleared' = staleDeleteCleared,
      repoRetry' = if (dropNow) EMPTY_REPO else (if (deferNow) { ...repoRetry, attempts: repoRetry.attempts + 1, retryAt: at + BACKOFF } else repoRetry),
      cron1' = if (cron == "cron1") nextC else cron1, cron2' = if (cron == "cron2") nextC else cron2,
      clearedMaxRepoRev' = if (dropNow) maxInt(clearedMaxRepoRev, repoRetry.repoRev) else clearedMaxRepoRev,
      inactiveHttp' = (inactiveHttp or (startHttp and accountStatus != "active")),
      lastStep' = mkStep("cronReadDueRow", cron, "repo", "", "", if (due) repoRetry.repoRev else 0, false, if (not(due)) "empty" else (if (startHttp) "httpStarted" else "noHttp")),
    },
  }

  action cronReadDueSyncer(cron: str, ep: str): bool = all {
    getCron(cron).stage == "leasedSyncer",
    val st = getCron(cron)
    val at = st.readClock
    val anyDue = anySyncerDueAt(at)
    all {
      if (anyDue) isEarliestDue(ep, at) else ep == "ep1",
      val row = getSRetry(ep)
      val reg = getReg(ep)
      val owed = isSyncerOwedAt(reg, row.kind, at)
      val clearNow = anyDue and (accountStatus == "deleted" or (accountStatus != "active" and row.expiresAt <= at) or (accountStatus == "active" and not(owed)))
      val abandonNow = anyDue and accountStatus != "active" and accountStatus != "deleted" and row.expiresAt <= at and row.kind == "expired" and reg.exists and reg.expiresAt <= at
      val deferNow = anyDue and accountStatus != "active" and accountStatus != "deleted" and row.expiresAt > at
      val startHttp = anyDue and accountStatus == "active" and owed
      val nextRow = if (clearNow) EMPTY_SRETRY else (if (deferNow) { ...row, attempts: row.attempts + 1, retryAt: at + BACKOFF } else row)
      val nextC = if (startHttp) { ...st, stage: "deliveringSyncer", ep: ep, kind: row.kind, rev: row.spaceRev, attempts: row.attempts, retryAt: row.retryAt, expiresAt: row.expiresAt } else { ...st, stage: "releasing" }
      all {
        keepEnv, keepRepo, keepSyncerTasks, lease' = lease, nextSpaceRev' = nextSpaceRev, staleExpiredRemoved' = staleExpiredRemoved, staleDeleteCleared' = staleDeleteCleared,
        sRetry1' = if (ep == "ep1") nextRow else sRetry1, sRetry2' = if (ep == "ep2") nextRow else sRetry2,
        reg1' = if (ep == "ep1" and abandonNow) EMPTY_REG else reg1, reg2' = if (ep == "ep2" and abandonNow) EMPTY_REG else reg2,
        cron1' = if (cron == "cron1") nextC else cron1, cron2' = if (cron == "cron2") nextC else cron2,
        delExp1' = if (ep == "ep1" and clearNow and row.kind == "deleted") false else delExp1, delExp2' = if (ep == "ep2" and clearNow and row.kind == "deleted") false else delExp2,
        term1' = if (ep == "ep1" and clearNow and row.kind == "expired") true else term1, term2' = if (ep == "ep2" and clearNow and row.kind == "expired") true else term2,
        inactiveHttp' = (inactiveHttp or (startHttp and accountStatus != "active")),
        lastStep' = mkStep("cronReadDueRow", cron, "syncer", if (anyDue) ep else "", if (anyDue) row.kind else "", if (anyDue) row.spaceRev else 0, false, if (not(anyDue)) "empty" else (if (startHttp) "httpStarted" else "noHttp")),
      },
    },
  }

  action cronDeliverRepoResult(cron: str, outcome: str, unboundedClearBug: bool): bool = all {
    getCron(cron).stage == "deliveringRepo",
    val st = getCron(cron)
    val nextC = { ...st, stage: "releasing" }
    all {
      keepEnv, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, lease' = lease, committedRepoRev' = committedRepoRev, wuRepo' = wuRepo,
      repoRetry' = if (outcome == "retryable") (
        if (repoRetry.exists and repoRetry.repoRev == st.rev and repoRetry.attempts == st.attempts and repoRetry.expiresAt == st.expiresAt)
          { ...repoRetry, attempts: st.attempts + 1, retryAt: st.readClock + BACKOFF } else repoRetry
      ) else (if (repoRetry.exists and (unboundedClearBug or repoRetry.repoRev <= st.rev)) EMPTY_REPO else repoRetry),
      cron1' = if (cron == "cron1") nextC else cron1, cron2' = if (cron == "cron2") nextC else cron2,
      clearedMaxRepoRev' = if (outcome == "retryable") clearedMaxRepoRev else maxInt(clearedMaxRepoRev, st.rev),
      lastStep' = mkStep("cronDeliverRepoResult", cron, "remote", outcome, "", st.rev, false, outcome),
    },
  }

  action cronDeliverSyncerResult(cron: str, outcome: str, dropNoticeKindBug: bool): bool = all {
    getCron(cron).stage == "deliveringSyncer",
    val st = getCron(cron)
    val ep = st.ep
    val row = getSRetry(ep)
    val reg = getReg(ep)
    val matches = if (dropNoticeKindBug) row.exists and row.attempts == st.attempts
      else row.exists and row.kind == st.kind and row.spaceRev == st.rev and row.attempts == st.attempts and row.retryAt == st.retryAt
    val expiredAfterRetry = outcome == "retryable" and st.expiresAt <= st.readClock
    val shouldClear = outcome != "retryable" or expiredAfterRetry
    val shouldAbandon = matches and shouldClear and (outcome == "permanent" or expiredAfterRetry) and st.kind == "expired" and reg.exists and reg.expiresAt <= st.readClock
    val nextRow = if (not(matches)) row else (if (shouldClear) EMPTY_SRETRY else { ...row, attempts: st.attempts + 1, retryAt: st.readClock + BACKOFF })
    val nextC = { ...st, stage: "releasing" }
    all {
      keepEnv, keepRepo, keepSyncerTasks, keepProbes, lease' = lease, nextSpaceRev' = nextSpaceRev,
      sRetry1' = if (ep == "ep1") nextRow else sRetry1, sRetry2' = if (ep == "ep2") nextRow else sRetry2,
      reg1' = if (ep == "ep1" and shouldAbandon) EMPTY_REG else reg1, reg2' = if (ep == "ep2" and shouldAbandon) EMPTY_REG else reg2,
      cron1' = if (cron == "cron1") nextC else cron1, cron2' = if (cron == "cron2") nextC else cron2,
      delExp1' = if (ep == "ep1" and matches and shouldClear and st.kind == "deleted") false else delExp1, delExp2' = if (ep == "ep2" and matches and shouldClear and st.kind == "deleted") false else delExp2,
      term1' = if (ep == "ep1" and matches and shouldClear and st.kind == "expired") true else term1, term2' = if (ep == "ep2" and matches and shouldClear and st.kind == "expired") true else term2,
      lastStep' = mkStep("cronDeliverSyncerResult", cron, ep, outcome, st.kind, st.rev, false, outcome),
    },
  }

  action cronReleaseLease(cron: str, dropOwnerBug: bool): bool = all {
    getCron(cron).stage == "releasing",
    // Intentionally NOT guarded on lease.owner == cron so stale release exercises SQL WHERE owner = ?.
    keepEnv, keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes,
    lease' = if (lease.exists and (dropOwnerBug or lease.owner == cron)) { ...lease, expiresAt: -1 } else lease,
    cron1' = if (cron == "cron1") IDLE_CRON else cron1, cron2' = if (cron == "cron2") IDLE_CRON else cron2,
    lastStep' = mkStep("cronReleaseLease", cron, "", "", "", 0, false, "ok"),
  }

  action cronCrash(cron: str): bool = all {
    getCron(cron).stage != "idle",
    keepEnv, keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, lease' = lease,
    cron1' = if (cron == "cron1") IDLE_CRON else cron1, cron2' = if (cron == "cron2") IDLE_CRON else cron2,
    lastStep' = mkStep("cronCrash", cron, "", "", "", 0, false, "crashed"),
  }

  action changeAccountStatus(status: str): bool = all {
    accountStatus != "deleted", status != accountStatus,
    clock' = clock, accountStatus' = status, spaceState' = spaceState, lastDeleteClock' = lastDeleteClock, overflowChecked' = overflowChecked,
    keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
    lastStep' = mkStep("changeAccountStatus", "account", status, "", "", 0, false, "ok"),
  }

  action tickClockTo(nextClock: int): bool = all {
    clock < nextClock, nextClock <= CLOCK_MAX,
    clock' = nextClock, accountStatus' = accountStatus, spaceState' = spaceState, lastDeleteClock' = lastDeleteClock, overflowChecked' = overflowChecked,
    keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
    lastStep' = mkStep("tickClock", "clock", "", "", "", nextClock, false, "ok"),
  }

  action idleAtHorizon: bool = all {
    clock == CLOCK_MAX, keepEnv, keepRepo, keepSyncerData, keepSyncerTasks, keepSyncerGhost, keepProbes, keepCron,
    lastStep' = mkStep("idleAtHorizon", "clock", "", "", "", clock, false, "idle"),
  }

  action stepWithFlags(upsertBug: bool, unboundedClearBug: bool, dropNoticeKindBug: bool, dropOwnerBug: bool, unguardedRemoveBug: bool, dropDeleteRetryAtBug: bool): bool = any {
    commitRemoteWriteWithOutbox,
    { nondet rev = oneOf(REVS); nondet out = oneOf(WU_OUTCOMES); waitUntilRepoFinish(rev, out, upsertBug, unboundedClearBug) },
    { nondet ep = oneOf(ENDPOINTS); nondet ttl = oneOf(Set(0, 1)); registerOrRenewSyncer(ep, ttl) },
    attemptOriginQuotaOverflow, claimLapsedAndStartWaitUntil, deleteSpaceWithOutbox, recreateSpace,
    { nondet ep = oneOf(ENDPOINTS); nondet out = oneOf(WU_OUTCOMES); waitUntilExpiredFinish(ep, out, unguardedRemoveBug) },
    { nondet ep = oneOf(ENDPOINTS); nondet out = oneOf(WU_OUTCOMES); waitUntilDeletedFinish(ep, out, false, dropDeleteRetryAtBug) },
    { nondet ep = oneOf(ENDPOINTS); nondet out = oneOf(WU_OUTCOMES); waitUntilDeletedFinish(ep, out, true, dropDeleteRetryAtBug) },
    { nondet cron = oneOf(CRONS); nondet kind = oneOf(Set("repo", "syncer")); cronAcquireLease(cron, kind) },
    { nondet cron = oneOf(CRONS); cronReadDueRepo(cron) },
    { nondet cron = oneOf(CRONS); nondet ep = oneOf(ENDPOINTS); cronReadDueSyncer(cron, ep) },
    { nondet cron = oneOf(CRONS); nondet out = oneOf(OUTCOMES); cronDeliverRepoResult(cron, out, unboundedClearBug) },
    { nondet cron = oneOf(CRONS); nondet out = oneOf(OUTCOMES); cronDeliverSyncerResult(cron, out, dropNoticeKindBug) },
    { nondet cron = oneOf(CRONS); cronReleaseLease(cron, dropOwnerBug) },
    { nondet cron = oneOf(CRONS); cronCrash(cron) },
    { nondet status = oneOf(ACCOUNT_STATUSES); changeAccountStatus(status) },
    { nondet nextClock = oneOf(CLOCK_STEPS); tickClockTo(nextClock) },
    idleAtHorizon,
  }

  action step: bool = stepWithFlags(false, false, false, false, false, false)
  action mutatedStep_upsertOnImmediateFail: bool = stepWithFlags(true, false, false, false, false, false)
  action mutatedStep_unboundedClear: bool = stepWithFlags(false, true, false, false, false, false)
  action mutatedStep_cronDropsNoticeKindGuard: bool = stepWithFlags(false, false, true, false, false, false)
  action mutatedStep_unguardedLeaseRelease: bool = stepWithFlags(false, false, false, true, false, false)
  action mutatedStep_unguardedExpiredRemove: bool = stepWithFlags(false, false, false, false, true, false)
  action mutatedStep_deleteWaitUntilDropsRetryAtGuard: bool = stepWithFlags(false, false, false, false, false, true)

  // --- Core Unweakened Safety Invariants ---
  invariant inv_no_zombie_repo_retry_resurrection = repoRetry.exists implies repoRetry.repoRev > clearedMaxRepoRev
  invariant inv_repo_retry_never_regresses_rev = (repoRetry.exists implies repoRetry.repoRev == committedRepoRev) and ((committedRepoRev > clearedMaxRepoRev) implies repoRetry.exists)
  invariant inv_active_registrations_within_quota = activeRegCount <= MAX_ORIGIN and (spaceState == "deleted" implies (not(reg1.exists) and not(reg2.exists)))
  invariant inv_inactive_account_never_delivers_http = not(inactiveHttp)
  invariant inv_lease_release_never_steals_other_owner =
    ((cron1.stage != "idle" and clock < cron1.readClock + LEASE_TTL) implies (lease.exists and lease.owner == "cron1" and lease.expiresAt == cron1.readClock + LEASE_TTL)) and
    ((cron2.stage != "idle" and clock < cron2.readClock + LEASE_TTL) implies (lease.exists and lease.owner == "cron2" and lease.expiresAt == cron2.readClock + LEASE_TTL))
  invariant inv_space_deleted_never_overwritten_by_expired_notice =
    spaceState == "deleted" implies ((delExp1 implies (sRetry1.exists and sRetry1.kind == "deleted")) and (delExp2 implies (sRetry2.exists and sRetry2.kind == "deleted")) and (sRetry1.exists implies sRetry1.kind == "deleted") and (sRetry2.exists implies sRetry2.kind == "deleted"))
  invariant inv_lapsed_notified_reg_has_outbox_or_delivery =
    (spaceState == "active" and accountStatus != "deleted") implies (((reg1.exists and reg1.expiryNotified) implies (term1 or (sRetry1.exists and sRetry1.kind == "expired"))) and ((reg2.exists and reg2.expiryNotified) implies (term2 or (sRetry2.exists and sRetry2.kind == "expired"))))
  invariant inv_no_stale_expired_waitUntil_deletes_unnotified_reg = not(staleExpiredRemoved)
  invariant inv_no_stale_delete_waitUntil_clears_newer_delete = not(staleDeleteCleared)

  // --- Tier 1 Witness Traces (replayed directly against real Miniflare D1) ---
  run witness_slowWaitUntilLosesToCronTest =
    init.then(commitRemoteWriteWithOutbox).then(tickClockTo(1)).then(cronAcquireLease("cron1", "repo")).then(cronReadDueRepo("cron1")).then(cronDeliverRepoResult("cron1", "ok", false)).then(cronReleaseLease("cron1", false)).then(waitUntilRepoFinish(1, "retryable", false, false)).expect(not(repoRetry.exists) and clearedMaxRepoRev == 1)
  run witness_supersedingCommitSurvivesOldWaitUntilClearTest =
    init.then(commitRemoteWriteWithOutbox).then(commitRemoteWriteWithOutbox).then(waitUntilRepoFinish(1, "ok", false, false)).then(waitUntilRepoFinish(2, "retryable", false, false)).expect(repoRetry.exists and repoRetry.repoRev == 2 and repoRetry.attempts == 1)
  run witness_cronCrashAndLeaseTakeoverTest =
    init.then(commitRemoteWriteWithOutbox).then(waitUntilRepoFinish(1, "crashed", false, false)).then(tickClockTo(1)).then(cronAcquireLease("cron1", "repo")).then(cronReadDueRepo("cron1")).then(cronCrash("cron1")).then(tickClockTo(2)).then(cronAcquireLease("cron2", "repo")).then(cronReadDueRepo("cron2")).then(cronReleaseLease("cron2", false)).expect(not(repoRetry.exists) and lease.owner == "cron2" and lease.expiresAt == -1)
  run witness_renewClearsStaleRetryTest =
    init.then(registerOrRenewSyncer("ep1", 0)).then(claimLapsedAndStartWaitUntil).then(registerOrRenewSyncer("ep1", 1)).then(waitUntilExpiredFinish("ep1", "ok", false)).then(tickClockTo(1)).then(claimLapsedAndStartWaitUntil).then(waitUntilExpiredFinish("ep1", "ok", false)).expect(reg1.expiryNotified and not(sRetry1.exists))
  run witness_deleteOverwritesExpiredNoticeTest =
    init.then(registerOrRenewSyncer("ep1", 0)).then(claimLapsedAndStartWaitUntil).then(tickClockTo(1)).then(cronAcquireLease("cron1", "syncer")).then(cronReadDueSyncer("cron1", "ep1")).then(deleteSpaceWithOutbox).then(waitUntilExpiredFinish("ep1", "ok", false)).then(cronDeliverSyncerResult("cron1", "ok", false)).then(tickClockTo(2)).then(cronAcquireLease("cron2", "syncer")).then(cronReleaseLease("cron1", false)).then(cronReadDueSyncer("cron2", "ep1")).then(cronDeliverSyncerResult("cron2", "ok", false)).then(cronReleaseLease("cron2", false)).then(recreateSpace).expect(spaceState == "active" and not(sRetry1.exists) and lease.owner == "cron2")
  run witness_quotaCapAndInactiveDeferTest =
    init.then(registerOrRenewSyncer("ep1", 1)).then(registerOrRenewSyncer("ep2", 1)).then(attemptOriginQuotaOverflow).then(commitRemoteWriteWithOutbox).then(waitUntilRepoFinish(1, "crashed", false, false)).then(changeAccountStatus("deactivated")).then(tickClockTo(1)).then(cronAcquireLease("cron1", "repo")).then(cronReadDueRepo("cron1")).then(cronReleaseLease("cron1", false)).then(changeAccountStatus("active")).expect(repoRetry.exists and repoRetry.attempts == 1 and not(inactiveHttp))
  run witness_bug12And13StaleWaitUntilGuardsTest =
    init.then(registerOrRenewSyncer("ep1", 0)).then(claimLapsedAndStartWaitUntil).then(registerOrRenewSyncer("ep1", 0)).then(waitUntilExpiredFinish("ep1", "permanent", false)).then(deleteSpaceWithOutbox).then(tickClockTo(1)).then(recreateSpace).then(registerOrRenewSyncer("ep1", 1)).then(deleteSpaceWithOutbox).then(waitUntilDeletedFinish("ep1", "ok", true, false)).then(waitUntilDeletedFinish("ep1", "ok", false, false)).expect(not(sRetry1.exists) and not(staleExpiredRemoved) and not(staleDeleteCleared))

  // --- Scripted Mutation Sanity Tests (complementing symbolic quint:mutate) ---
  run mutation_upsertOnImmediateFailTest =
    init.then(commitRemoteWriteWithOutbox).then(tickClockTo(1)).then(cronAcquireLease("cron1", "repo")).then(cronReadDueRepo("cron1")).then(cronDeliverRepoResult("cron1", "ok", false)).then(waitUntilRepoFinish(1, "retryable", true, false)).expect(not(inv_no_zombie_repo_retry_resurrection))
  run mutation_unboundedClearTest =
    init.then(commitRemoteWriteWithOutbox).then(commitRemoteWriteWithOutbox).then(waitUntilRepoFinish(1, "ok", false, true)).expect(not(inv_repo_retry_never_regresses_rev))
  run mutation_cronDropsNoticeKindGuardTest =
    init.then(registerOrRenewSyncer("ep1", 0)).then(claimLapsedAndStartWaitUntil).then(tickClockTo(1)).then(cronAcquireLease("cron1", "syncer")).then(cronReadDueSyncer("cron1", "ep1")).then(deleteSpaceWithOutbox).then(cronDeliverSyncerResult("cron1", "ok", true)).expect(not(inv_space_deleted_never_overwritten_by_expired_notice))
  run mutation_unguardedLeaseReleaseTest =
    init.then(commitRemoteWriteWithOutbox).then(tickClockTo(1)).then(cronAcquireLease("cron1", "repo")).then(cronReadDueRepo("cron1")).then(cronDeliverRepoResult("cron1", "retryable", false)).then(tickClockTo(2)).then(cronAcquireLease("cron2", "repo")).then(cronReleaseLease("cron1", true)).expect(not(inv_lease_release_never_steals_other_owner))
  run mutation_unguardedExpiredRemoveTest =
    init.then(registerOrRenewSyncer("ep1", 0)).then(claimLapsedAndStartWaitUntil).then(registerOrRenewSyncer("ep1", 0)).then(waitUntilExpiredFinish("ep1", "permanent", true)).expect(not(inv_no_stale_expired_waitUntil_deletes_unnotified_reg))
  run mutation_deleteWaitUntilDropsRetryAtGuardTest =
    init.then(registerOrRenewSyncer("ep1", 1)).then(deleteSpaceWithOutbox).then(tickClockTo(1)).then(recreateSpace).then(registerOrRenewSyncer("ep1", 1)).then(deleteSpaceWithOutbox).then(waitUntilDeletedFinish("ep1", "ok", true, true)).expect(not(inv_no_stale_delete_waitUntil_clears_newer_delete))
}
