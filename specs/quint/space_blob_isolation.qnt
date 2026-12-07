// @quint-max-steps 9
// @quint-mutation mutatedStep_noPublicDemote inv_public_usage_requires_fresh_public_upload 8
// @quint-mutation mutatedStep_gcIgnoresSpace inv_gc_preserves_referenced_blobs 8
// @quint-mutation mutatedStep_noAtomicCrossSpaceGuard inv_no_cross_space_unauthorized_link 8

// Formal specification of Alteran Domain 1:
// Blob privacy isolation (public_eligible), cross-space link authorization (Bug 10),
// deactivated migration retries (Bug 3a), and dual-table GC + R2 tombstone purge.
module space_blob_isolation {
  pure val BLOBS: Set[str] = Set("b1", "b2")
  pure val SPACES: Set[str] = Set("s1", "s2")
  pure val ACTORS: Set[str] = Set("a1", "a2")
  pure val BLOB_SIZE: int = 100
  pure val QUOTA_CAP: int = 200
  pure val CUTOFF: int = 1
  pure val GRACE: int = 1
  pure val CLOCK_MAX: int = 4

  type StepLog = {
    operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str
  }

  // Flat scalar state (-1 sentinels, zero Map/Set arenas) for fast Z3 BMC.
  var clock: int
  var accountDeactivated: bool
  var b1UploadedAt: int
  var b2UploadedAt: int
  var b1PublicEligible: bool
  var b2PublicEligible: bool
  var b1R2UploadedAt: int
  var b2R2UploadedAt: int
  var b1Tombstone: int
  var b2Tombstone: int
  var pubB1: bool
  var pubB2: bool
  var s1b1: bool
  var s1b2: bool
  var s2b1: bool
  var s2b2: bool
  var quotaBytes: int
  var quotaCount: int
  var a1UploadStage: str
  var a1UploadBlob: str
  var a1UploadFresh: bool
  var a1UploadDeactivated: bool
  var a2UploadStage: str
  var a2UploadBlob: str
  var a2UploadFresh: bool
  var a2UploadDeactivated: bool
  var a1WriteSpace: str
  var a1WriteBlob: str
  var a1WriteFullScope: bool
  var a2WriteSpace: str
  var a2WriteBlob: str
  var a2WriteFullScope: bool
  var pendingPurgeDelete: str
  // Ghost state for non-tautological safety invariants (#83 H2).
  var b1HasFreshPublicUpload: bool
  var b2HasFreshPublicUpload: bool
  var b1EverLiveSinceLinked: bool
  var b2EverLiveSinceLinked: bool
  var unauthorizedCrossSpaceLink: bool
  // Write-only observer decoded by the MBT replay harness.
  var lastStep: StepLog

  // Derived Set views of blob_usage and space_record_blob.
  val blobUsage: Set[str] = BLOBS.filter(b => if (b == "b1") pubB1 else pubB2)
  val spaceRecordBlob: Set[(str, str)] = Set(("s1", "b1"), ("s1", "b2"), ("s2", "b1"), ("s2", "b2")).filter(pair =>
    if (pair == ("s1", "b1")) s1b1 else if (pair == ("s1", "b2")) s1b2 else if (pair == ("s2", "b1")) s2b1 else s2b2
  )

  pure def mkStep(op: str, ac: str, tg: str, a1: str, a2: str, n1: int, f1: bool, out: str): StepLog =
    { operation: op, actor: ac, target: tg, arg1: a1, arg2: a2, num1: n1, flag1: f1, outcome: out }
  pure def pickInt(k: str, v1: int, v2: int): int = if (k == "b1" or k == "a1") v1 else v2
  pure def pickBool(k: str, v1: bool, v2: bool): bool = if (k == "b1" or k == "a1") v1 else v2
  pure def pickStr(k: str, v1: str, v2: str): str = if (k == "b1" or k == "a1") v1 else v2
  pure def inSpace(s: str, b: str, l11: bool, l12: bool, l21: bool, l22: bool): bool =
    if (s == "s1") pickBool(b, l11, l12) else pickBool(b, l21, l22)
  pure def inOtherSpace(s: str, b: str, l11: bool, l12: bool, l21: bool, l22: bool): bool =
    if (s == "s1") pickBool(b, l21, l22) else pickBool(b, l11, l12)
  pure def inAnySpace(b: str, l11: bool, l12: bool, l21: bool, l22: bool): bool = if (b == "b1") (l11 or l21) else (l12 or l22)
  pure def isReferenced(b: str, p1: bool, p2: bool, l11: bool, l12: bool, l21: bool, l22: bool): bool =
    pickBool(b, p1, p2) or inAnySpace(b, l11, l12, l21, l22)
  pure def isSpaceOnly(b: str, p1: bool, p2: bool, l11: bool, l12: bool, l21: bool, l22: bool): bool =
    inAnySpace(b, l11, l12, l21, l22) and not(pickBool(b, p1, p2))
  pure def countLive(u1: int, u2: int): int = (if (u1 != -1) 1 else 0) + (if (u2 != -1) 1 else 0)
  pure def crossSpaceAllowed(s: str, b: str, fs: bool, p1: bool, p2: bool, l11: bool, l12: bool, l21: bool, l22: bool): bool =
    fs or pickBool(b, p1, p2) or inSpace(s, b, l11, l12, l21, l22) or not(inOtherSpace(s, b, l11, l12, l21, l22))
  pure def isSweepEligible(b: str, upAt: int, r2At: int, p1: bool, p2: bool, l11: bool, l12: bool, l21: bool, l22: bool, clk: int): bool =
    upAt != -1 and upAt <= clk - CUTOFF and not(isReferenced(b, p1, p2, l11, l12, l21, l22)) and not(r2At != -1 and r2At > clk - CUTOFF)
  pure def purgeNextR2(tomb: int, upAt: int, r2At: int, clk: int): int =
    if (tomb != -1 and tomb <= clk - GRACE and upAt == -1 and r2At != -1 and r2At <= tomb) -1 else r2At
  pure def purgeNextTomb(tomb: int, clk: int): int = if (tomb != -1 and tomb <= clk - GRACE) -1 else tomb

  action keepTimeAccount = all { clock' = clock, accountDeactivated' = accountDeactivated }
  action keepUploads = all {
    a1UploadStage' = a1UploadStage, a1UploadBlob' = a1UploadBlob, a1UploadFresh' = a1UploadFresh, a1UploadDeactivated' = a1UploadDeactivated,
    a2UploadStage' = a2UploadStage, a2UploadBlob' = a2UploadBlob, a2UploadFresh' = a2UploadFresh, a2UploadDeactivated' = a2UploadDeactivated,
  }
  action keepWrites = all {
    a1WriteSpace' = a1WriteSpace, a1WriteBlob' = a1WriteBlob, a1WriteFullScope' = a1WriteFullScope,
    a2WriteSpace' = a2WriteSpace, a2WriteBlob' = a2WriteBlob, a2WriteFullScope' = a2WriteFullScope,
  }
  action keepFlights = all { keepUploads, keepWrites, pendingPurgeDelete' = pendingPurgeDelete }
  action keepFresh = all { b1HasFreshPublicUpload' = b1HasFreshPublicUpload, b2HasFreshPublicUpload' = b2HasFreshPublicUpload }
  action keepEver = all { b1EverLiveSinceLinked' = b1EverLiveSinceLinked, b2EverLiveSinceLinked' = b2EverLiveSinceLinked }
  action keepGhosts = all { keepFresh, keepEver, unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink }
  action keepPubLinks = all { pubB1' = pubB1, pubB2' = pubB2 }
  action keepSpaceLinks = all { s1b1' = s1b1, s1b2' = s1b2, s2b1' = s2b1, s2b2' = s2b2 }
  action keepRefs = all { keepPubLinks, keepSpaceLinks }
  action keepQuota = all { quotaBytes' = quotaBytes, quotaCount' = quotaCount }
  action keepUp = all { b1UploadedAt' = b1UploadedAt, b2UploadedAt' = b2UploadedAt }
  action keepPub = all { b1PublicEligible' = b1PublicEligible, b2PublicEligible' = b2PublicEligible }
  action keepR2 = all { b1R2UploadedAt' = b1R2UploadedAt, b2R2UploadedAt' = b2R2UploadedAt }
  action keepTomb = all { b1Tombstone' = b1Tombstone, b2Tombstone' = b2Tombstone }
  action keepBlobs = all { keepUp, keepPub, keepR2, keepTomb }
  action keepAllData = all { keepTimeAccount, keepBlobs, keepRefs, keepQuota, keepFlights, keepGhosts }

  action setUploadSlot(actor: str, stage: str, b: str, fresh: bool, deact: bool): bool = all {
    a1UploadStage' = if (actor == "a1") stage else a1UploadStage, a1UploadBlob' = if (actor == "a1") b else a1UploadBlob,
    a1UploadFresh' = if (actor == "a1") fresh else a1UploadFresh, a1UploadDeactivated' = if (actor == "a1") deact else a1UploadDeactivated,
    a2UploadStage' = if (actor == "a2") stage else a2UploadStage, a2UploadBlob' = if (actor == "a2") b else a2UploadBlob,
    a2UploadFresh' = if (actor == "a2") fresh else a2UploadFresh, a2UploadDeactivated' = if (actor == "a2") deact else a2UploadDeactivated,
  }

  action init = all {
    clock' = 0, accountDeactivated' = false, b1UploadedAt' = -1, b2UploadedAt' = -1,
    b1PublicEligible' = false, b2PublicEligible' = false, b1R2UploadedAt' = -1, b2R2UploadedAt' = -1,
    b1Tombstone' = -1, b2Tombstone' = -1, pubB1' = false, pubB2' = false, s1b1' = false, s1b2' = false, s2b1' = false, s2b2' = false,
    quotaBytes' = 0, quotaCount' = 0, a1UploadStage' = "idle", a1UploadBlob' = "", a1UploadFresh' = false, a1UploadDeactivated' = false,
    a2UploadStage' = "idle", a2UploadBlob' = "", a2UploadFresh' = false, a2UploadDeactivated' = false,
    a1WriteSpace' = "", a1WriteBlob' = "", a1WriteFullScope' = false, a2WriteSpace' = "", a2WriteBlob' = "", a2WriteFullScope' = false,
    pendingPurgeDelete' = "", b1HasFreshPublicUpload' = false, b2HasFreshPublicUpload' = false,
    b1EverLiveSinceLinked' = false, b2EverLiveSinceLinked' = false, unauthorizedCrossSpaceLink' = false,
    lastStep' = mkStep("init", "system", "", "", "", 0, false, "ok"),
  }

  action setAccountDeactivated(deactivated: bool): bool = all {
    accountDeactivated != deactivated, accountDeactivated' = deactivated, clock' = clock,
    keepBlobs, keepRefs, keepQuota, keepFlights, keepGhosts,
    lastStep' = mkStep("setAccountDeactivated", "owner", "", "", "", 0, deactivated, "ok"),
  }

  // Models uploadBlob.ts:90-108 (eligible orphans are swept first via sweepUnreferencedBlob).
  action uploadStartRegister(actor: str, b: str): bool = {
    val wasFresh = pickInt(b, b1UploadedAt, b2UploadedAt) == -1
    val nextU1 = if (b == "b1") clock else b1UploadedAt
    val nextU2 = if (b == "b2") clock else b2UploadedAt
    val nextLive = countLive(nextU1, nextU2)
    all {
      pickStr(actor, a1UploadStage, a2UploadStage) == "idle", actor == "a1" or a1UploadStage != "idle",
      not(isSweepEligible("b1", b1UploadedAt, b1R2UploadedAt, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2, clock)),
      not(isSweepEligible("b2", b2UploadedAt, b2R2UploadedAt, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2, clock)),
      b1UploadedAt' = nextU1, b2UploadedAt' = nextU2,
      b1PublicEligible' = if (b == "b1" and wasFresh) false else b1PublicEligible, b2PublicEligible' = if (b == "b2" and wasFresh) false else b2PublicEligible,
      b1Tombstone' = if (b == "b1") -1 else b1Tombstone, b2Tombstone' = if (b == "b2") -1 else b2Tombstone,
      quotaCount' = nextLive, quotaBytes' = nextLive * BLOB_SIZE,
      setUploadSlot(actor, "registered", b, wasFresh, accountDeactivated),
      b1EverLiveSinceLinked' = (b1EverLiveSinceLinked or (b == "b1" and isReferenced("b1", pubB1, pubB2, s1b1, s1b2, s2b1, s2b2))),
      b2EverLiveSinceLinked' = (b2EverLiveSinceLinked or (b == "b2" and isReferenced("b2", pubB1, pubB2, s1b1, s1b2, s2b1, s2b2))),
      keepTimeAccount, keepR2, keepRefs, keepWrites, pendingPurgeDelete' = pendingPurgeDelete, keepFresh,
      unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink, lastStep' = mkStep("uploadStartRegister", actor, b, "", "", 0, wasFresh, "ok"),
    }
  }

  action uploadWriteR2(actor: str): bool = {
    val b = pickStr(actor, a1UploadBlob, a2UploadBlob)
    val fresh = pickBool(actor, a1UploadFresh, a2UploadFresh)
    all {
      pickStr(actor, a1UploadStage, a2UploadStage) == "registered",
      b1R2UploadedAt' = if (b == "b1" and (fresh or b1R2UploadedAt == -1)) clock else b1R2UploadedAt,
      b2R2UploadedAt' = if (b == "b2" and (fresh or b2R2UploadedAt == -1)) clock else b2R2UploadedAt,
      setUploadSlot(actor, "r2Written", b, fresh, pickBool(actor, a1UploadDeactivated, a2UploadDeactivated)),
      keepTimeAccount, keepUp, keepPub, keepTomb, keepRefs, keepQuota, keepWrites, pendingPurgeDelete' = pendingPurgeDelete, keepGhosts,
      lastStep' = mkStep("uploadWriteR2", actor, b, "", "", 0, fresh, "ok"),
    }
  }

  // Models uploadBlob.ts:124-127 (Bug 3a: active re-upload promotes; fresh or deactivated stays private).
  action uploadFinishPromote(actor: str): bool = {
    val b = pickStr(actor, a1UploadBlob, a2UploadBlob)
    val live = pickInt(b, b1UploadedAt, b2UploadedAt) != -1
    val nextEligible = not((pickBool(actor, a1UploadFresh, a2UploadFresh) or pickBool(actor, a1UploadDeactivated, a2UploadDeactivated)) and isSpaceOnly(b, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2))
    all {
      pickStr(actor, a1UploadStage, a2UploadStage) == "r2Written",
      b1PublicEligible' = if (b == "b1" and live) nextEligible else b1PublicEligible, b2PublicEligible' = if (b == "b2" and live) nextEligible else b2PublicEligible,
      b1HasFreshPublicUpload' = if (b == "b1" and live) nextEligible else b1HasFreshPublicUpload, b2HasFreshPublicUpload' = if (b == "b2" and live) nextEligible else b2HasFreshPublicUpload,
      setUploadSlot(actor, "idle", "", false, false),
      keepTimeAccount, keepUp, keepR2, keepTomb, keepRefs, keepQuota, keepWrites, pendingPurgeDelete' = pendingPurgeDelete, keepEver,
      unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink, lastStep' = mkStep("uploadFinishPromote", actor, b, "", "", 0, live and nextEligible, "ok"),
    }
  }

  action uploadAbortCleanup(actor: str): bool = {
    val b = pickStr(actor, a1UploadBlob, a2UploadBlob)
    val fresh = pickBool(actor, a1UploadFresh, a2UploadFresh)
    val canDelete = fresh and pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and not(isReferenced(b, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2))
    val nextU1 = if (canDelete and b == "b1") -1 else b1UploadedAt
    val nextU2 = if (canDelete and b == "b2") -1 else b2UploadedAt
    val nextLive = countLive(nextU1, nextU2)
    all {
      pickStr(actor, a1UploadStage, a2UploadStage) != "idle", b1UploadedAt' = nextU1, b2UploadedAt' = nextU2,
      b1PublicEligible' = if (canDelete and b == "b1") false else b1PublicEligible, b2PublicEligible' = if (canDelete and b == "b2") false else b2PublicEligible,
      b1Tombstone' = if (canDelete and b == "b1") clock else b1Tombstone, b2Tombstone' = if (canDelete and b == "b2") clock else b2Tombstone,
      b1HasFreshPublicUpload' = if (canDelete and b == "b1") false else b1HasFreshPublicUpload, b2HasFreshPublicUpload' = if (canDelete and b == "b2") false else b2HasFreshPublicUpload,
      quotaCount' = nextLive, quotaBytes' = nextLive * BLOB_SIZE, setUploadSlot(actor, "idle", "", false, false),
      keepTimeAccount, keepR2, keepRefs, keepWrites, pendingPurgeDelete' = pendingPurgeDelete, keepEver,
      unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink, lastStep' = mkStep("uploadAbortCleanup", actor, b, "", "", 0, fresh, "aborted"),
    }
  }

  action spaceWritePrepare(actor: str, space: str, b: str, fullScope: bool): bool = {
    val ok = pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and pickInt(b, b1R2UploadedAt, b2R2UploadedAt) != -1
      and crossSpaceAllowed(space, b, fullScope, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2)
    all {
      pickStr(actor, a1WriteSpace, a2WriteSpace) == "", pickInt(b, b1UploadedAt, b2UploadedAt) != -1, actor == "a1" or a1WriteSpace != "",
      a1WriteSpace' = if (actor == "a1" and ok) space else a1WriteSpace, a1WriteBlob' = if (actor == "a1" and ok) b else a1WriteBlob,
      a1WriteFullScope' = if (actor == "a1" and ok) fullScope else a1WriteFullScope,
      a2WriteSpace' = if (actor == "a2" and ok) space else a2WriteSpace, a2WriteBlob' = if (actor == "a2" and ok) b else a2WriteBlob,
      a2WriteFullScope' = if (actor == "a2" and ok) fullScope else a2WriteFullScope,
      keepTimeAccount, keepBlobs, keepRefs, keepQuota, keepGhosts, keepUploads, pendingPurgeDelete' = pendingPurgeDelete,
      lastStep' = mkStep("spaceWritePrepare", actor, b, space, "", 0, fullScope, if (ok) "ok" else "blobNotFound"),
    }
  }

  // Models Phase 2: buildApplySpaceWritesBatch (Bug 10 atomic cross-space guard + public_eligible = 0).
  action spaceWriteCommitBatchImpl(actor: str, demotePublic: bool, enforceCrossSpaceGuard: bool): bool = {
    val s = pickStr(actor, a1WriteSpace, a2WriteSpace)
    val b = pickStr(actor, a1WriteBlob, a2WriteBlob)
    val fullScope = pickBool(actor, a1WriteFullScope, a2WriteFullScope)
    val authorizedNow = crossSpaceAllowed(s, b, fullScope, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2)
    val guardPasses = pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and (not(enforceCrossSpaceGuard) or authorizedNow)
    val shouldDemote = guardPasses and not(pickBool(b, pubB1, pubB2))
    all {
      s != "",
      b1PublicEligible' = if (shouldDemote and demotePublic and b == "b1") false else b1PublicEligible,
      b2PublicEligible' = if (shouldDemote and demotePublic and b == "b2") false else b2PublicEligible,
      b1HasFreshPublicUpload' = if (shouldDemote and b == "b1") false else b1HasFreshPublicUpload,
      b2HasFreshPublicUpload' = if (shouldDemote and b == "b2") false else b2HasFreshPublicUpload,
      b1EverLiveSinceLinked' = (b1EverLiveSinceLinked or (guardPasses and b == "b1")),
      b2EverLiveSinceLinked' = (b2EverLiveSinceLinked or (guardPasses and b == "b2")),
      s1b1' = (s1b1 or (guardPasses and s == "s1" and b == "b1")), s1b2' = (s1b2 or (guardPasses and s == "s1" and b == "b2")),
      s2b1' = (s2b1 or (guardPasses and s == "s2" and b == "b1")), s2b2' = (s2b2 or (guardPasses and s == "s2" and b == "b2")),
      a1WriteSpace' = if (actor == "a1") "" else a1WriteSpace, a1WriteBlob' = if (actor == "a1") "" else a1WriteBlob, a1WriteFullScope' = if (actor == "a1") false else a1WriteFullScope,
      a2WriteSpace' = if (actor == "a2") "" else a2WriteSpace, a2WriteBlob' = if (actor == "a2") "" else a2WriteBlob, a2WriteFullScope' = if (actor == "a2") false else a2WriteFullScope,
      unauthorizedCrossSpaceLink' = (unauthorizedCrossSpaceLink or (guardPasses and not(authorizedNow))),
      keepTimeAccount, keepUp, keepR2, keepTomb, keepPubLinks, keepQuota, keepUploads, pendingPurgeDelete' = pendingPurgeDelete,
      lastStep' = mkStep("spaceWriteCommitBatch", actor, b, s, "", 0, fullScope, if (guardPasses) "ok" else "blobNotFound"),
    }
  }

  action spaceWriteCommitBatch(actor: str): bool = spaceWriteCommitBatchImpl(actor, true, true)

  action spaceClearRecord(space: str): bool = {
    val n11 = if (space == "s1") false else s1b1
    val n12 = if (space == "s1") false else s1b2
    val n21 = if (space == "s2") false else s2b1
    val n22 = if (space == "s2") false else s2b2
    all {
      (if (space == "s1") (s1b1 or s1b2) else (s2b1 or s2b2)), s1b1' = n11, s1b2' = n12, s2b1' = n21, s2b2' = n22,
      b1EverLiveSinceLinked' = (b1EverLiveSinceLinked and isReferenced("b1", pubB1, pubB2, n11, n12, n21, n22)),
      b2EverLiveSinceLinked' = (b2EverLiveSinceLinked and isReferenced("b2", pubB1, pubB2, n11, n12, n21, n22)),
      keepTimeAccount, keepBlobs, keepQuota, keepFlights, keepPubLinks, keepFresh,
      unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink, lastStep' = mkStep("spaceClearRecord", "owner", "", space, "", 0, false, "ok"),
    }
  }

  action importPrelinkBlob(space: str, b: str, fullScope: bool): bool = {
    val allowed = crossSpaceAllowed(space, b, fullScope, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2)
    val n11 = if (allowed and space == "s1") (b == "b1") else s1b1
    val n12 = if (allowed and space == "s1") (b == "b2") else s1b2
    val n21 = if (allowed and space == "s2") (b == "b1") else s2b1
    val n22 = if (allowed and space == "s2") (b == "b2") else s2b2
    val shouldDemote = allowed and pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and not(pickBool(b, pubB1, pubB2))
    all {
      not(inSpace(space, b, s1b1, s1b2, s2b1, s2b2)), s1b1' = n11, s1b2' = n12, s2b1' = n21, s2b2' = n22,
      b1PublicEligible' = if (shouldDemote and b == "b1") false else b1PublicEligible, b2PublicEligible' = if (shouldDemote and b == "b2") false else b2PublicEligible,
      b1HasFreshPublicUpload' = if (shouldDemote and b == "b1") false else b1HasFreshPublicUpload, b2HasFreshPublicUpload' = if (shouldDemote and b == "b2") false else b2HasFreshPublicUpload,
      b1EverLiveSinceLinked' = (isReferenced("b1", pubB1, pubB2, n11, n12, n21, n22) and (b1EverLiveSinceLinked or b1UploadedAt != -1)),
      b2EverLiveSinceLinked' = (isReferenced("b2", pubB1, pubB2, n11, n12, n21, n22) and (b2EverLiveSinceLinked or b2UploadedAt != -1)),
      keepTimeAccount, keepUp, keepR2, keepTomb, keepPubLinks, keepQuota, keepFlights, unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink,
      lastStep' = mkStep("importPrelinkBlob", "owner", b, space, "", 0, fullScope, if (allowed) "ok" else "forbidden"),
    }
  }

  action publicAttachRecord(b: str): bool = {
    val canAttach = pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and pickBool(b, b1PublicEligible, b2PublicEligible) and pickInt(b, b1R2UploadedAt, b2R2UploadedAt) != -1
    all {
      not(pickBool(b, pubB1, pubB2)), pickInt(b, b1UploadedAt, b2UploadedAt) != -1,
      pubB1' = (pubB1 or (canAttach and b == "b1")), pubB2' = (pubB2 or (canAttach and b == "b2")),
      b1EverLiveSinceLinked' = (b1EverLiveSinceLinked or (canAttach and b == "b1")), b2EverLiveSinceLinked' = (b2EverLiveSinceLinked or (canAttach and b == "b2")),
      keepTimeAccount, keepBlobs, keepQuota, keepFlights, keepSpaceLinks, keepFresh, unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink,
      lastStep' = mkStep("publicAttachRecord", "owner", b, "", "", 0, false, if (canAttach) "ok" else "blobNotFound"),
    }
  }

  action publicDetachRecord(b: str): bool = all {
    pickBool(b, pubB1, pubB2), pubB1' = (pubB1 and b != "b1"), pubB2' = (pubB2 and b != "b2"),
    b1EverLiveSinceLinked' = if (b == "b1" and not(s1b1 or s2b1)) false else b1EverLiveSinceLinked,
    b2EverLiveSinceLinked' = if (b == "b2" and not(s1b2 or s2b2)) false else b2EverLiveSinceLinked,
    keepTimeAccount, keepBlobs, keepQuota, keepFlights, keepSpaceLinks, keepFresh, unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink,
    lastStep' = mkStep("publicDetachRecord", "owner", b, "", "", 0, false, "ok"),
  }

  action sweepUnreferencedBlobImpl(b: str, checkSpaceTable: bool): bool = {
    val upAt = pickInt(b, b1UploadedAt, b2UploadedAt)
    val r2At = pickInt(b, b1R2UploadedAt, b2R2UploadedAt)
    val eligible = upAt != -1 and upAt <= clock - CUTOFF and not(pickBool(b, pubB1, pubB2))
      and (not(checkSpaceTable) or not(inAnySpace(b, s1b1, s1b2, s2b1, s2b2))) and not(r2At != -1 and r2At > clock - CUTOFF)
    val nextU1 = if (eligible and b == "b1") -1 else b1UploadedAt
    val nextU2 = if (eligible and b == "b2") -1 else b2UploadedAt
    val nextLive = countLive(nextU1, nextU2)
    all {
      upAt != -1, upAt <= clock - CUTOFF, b1UploadedAt' = nextU1, b2UploadedAt' = nextU2,
      b1PublicEligible' = if (eligible and b == "b1") false else b1PublicEligible, b2PublicEligible' = if (eligible and b == "b2") false else b2PublicEligible,
      b1Tombstone' = if (eligible and b == "b1") clock else b1Tombstone, b2Tombstone' = if (eligible and b == "b2") clock else b2Tombstone,
      b1HasFreshPublicUpload' = if (eligible and b == "b1") false else b1HasFreshPublicUpload, b2HasFreshPublicUpload' = if (eligible and b == "b2") false else b2HasFreshPublicUpload,
      quotaCount' = nextLive, quotaBytes' = nextLive * BLOB_SIZE,
      keepTimeAccount, keepR2, keepRefs, keepFlights, keepEver, unauthorizedCrossSpaceLink' = unauthorizedCrossSpaceLink,
      lastStep' = mkStep("sweepUnreferencedBlob", "gc", b, "", "", 0, false, if (eligible) "deleted" else "skipped"),
    }
  }

  action sweepUnreferencedBlob(b: str): bool = sweepUnreferencedBlobImpl(b, true)

  action purgeTombstonedBlob: bool = all {
    (b1Tombstone != -1 and b1Tombstone <= clock - GRACE) or (b2Tombstone != -1 and b2Tombstone <= clock - GRACE),
    b1R2UploadedAt' = purgeNextR2(b1Tombstone, b1UploadedAt, b1R2UploadedAt, clock), b2R2UploadedAt' = purgeNextR2(b2Tombstone, b2UploadedAt, b2R2UploadedAt, clock),
    b1Tombstone' = purgeNextTomb(b1Tombstone, clock), b2Tombstone' = purgeNextTomb(b2Tombstone, clock),
    keepTimeAccount, keepUp, keepPub, keepRefs, keepQuota, keepFlights, keepGhosts, lastStep' = mkStep("purgeTombstonedBlob", "gc", "", "", "", 0, false, "ok"),
  }

  // Two-step purge actions used ONLY in step_withR2DeleteWindow (#83 C2, #84 3b).
  action purgeArmUnconditionalDelete(b: str): bool = {
    val tomb = pickInt(b, b1Tombstone, b2Tombstone)
    val r2At = pickInt(b, b1R2UploadedAt, b2R2UploadedAt)
    all {
      pendingPurgeDelete == "", tomb != -1, tomb <= clock - GRACE, pickInt(b, b1UploadedAt, b2UploadedAt) == -1,
      r2At != -1, r2At <= tomb, pendingPurgeDelete' = b, keepTimeAccount, keepBlobs, keepRefs, keepQuota, keepGhosts, keepUploads, keepWrites,
      lastStep' = mkStep("purgeArmUnconditionalDelete", "gc", b, "", "", 0, false, "ok"),
    }
  }

  action purgeFireUnconditionalDelete: bool = all {
    pendingPurgeDelete != "", b1R2UploadedAt' = if (pendingPurgeDelete == "b1") -1 else b1R2UploadedAt,
    b2R2UploadedAt' = if (pendingPurgeDelete == "b2") -1 else b2R2UploadedAt,
    b1Tombstone' = if (pendingPurgeDelete == "b1") -1 else b1Tombstone, b2Tombstone' = if (pendingPurgeDelete == "b2") -1 else b2Tombstone,
    pendingPurgeDelete' = "", keepTimeAccount, keepUp, keepPub, keepRefs, keepQuota, keepGhosts, keepUploads, keepWrites,
    lastStep' = mkStep("purgeFireUnconditionalDelete", "gc", pendingPurgeDelete, "", "", 0, false, "ok"),
  }

  action readSyncGetBlob(b: str): bool = {
    val outcome = if (accountDeactivated) "repoDeactivated"
      else if (pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and pickBool(b, pubB1, pubB2) and pickInt(b, b1R2UploadedAt, b2R2UploadedAt) != -1) "ok" else "blobNotFound"
    all { pickInt(b, b1UploadedAt, b2UploadedAt) != -1, keepAllData, lastStep' = mkStep("readSyncGetBlob", "public", b, "", "", 0, false, outcome) }
  }

  action readSpaceGetBlob(space: str, b: str): bool = {
    val ok = inSpace(space, b, s1b1, s1b2, s2b1, s2b2) and pickInt(b, b1UploadedAt, b2UploadedAt) != -1 and pickInt(b, b1R2UploadedAt, b2R2UploadedAt) != -1
    all { pickInt(b, b1UploadedAt, b2UploadedAt) != -1 or inSpace(space, b, s1b1, s1b2, s2b1, s2b2), keepAllData, lastStep' = mkStep("readSpaceGetBlob", "owner", b, space, "", 0, false, if (ok) "ok" else "blobNotFound") }
  }

  action advanceClockTo(nextClock: int): bool = all {
    nextClock > clock, nextClock <= CLOCK_MAX, clock' = nextClock, accountDeactivated' = accountDeactivated,
    keepBlobs, keepRefs, keepQuota, keepFlights, keepGhosts, lastStep' = mkStep("advanceClock", "clock", "", "", "", nextClock, false, "ok"),
  }
  action advanceClock: bool = all { clock < CLOCK_MAX, nondet nextClock = oneOf((clock + 1).to(CLOCK_MAX)) advanceClockTo(nextClock) }
  action idleAtHorizon: bool = all { clock == CLOCK_MAX, keepAllData, lastStep' = mkStep("idleAtHorizon", "clock", "", "", "", clock, false, "ok") }

  action stepWithFlags(demotePublic: bool, enforceCrossSpaceGuard: bool, checkSpaceTableOnGc: bool): bool = any {
    nondet d = oneOf(Set(true, false)) setAccountDeactivated(d),
    nondet a = oneOf(ACTORS) nondet b = oneOf(BLOBS) uploadStartRegister(a, b),
    nondet a = oneOf(ACTORS) uploadWriteR2(a),
    nondet a = oneOf(ACTORS) uploadFinishPromote(a),
    nondet a = oneOf(ACTORS) uploadAbortCleanup(a),
    nondet a = oneOf(ACTORS) nondet s = oneOf(SPACES) nondet b = oneOf(BLOBS) nondet fs = oneOf(Set(true, false)) spaceWritePrepare(a, s, b, fs),
    nondet a = oneOf(ACTORS) spaceWriteCommitBatchImpl(a, demotePublic, enforceCrossSpaceGuard),
    nondet s = oneOf(SPACES) spaceClearRecord(s),
    nondet s = oneOf(SPACES) nondet b = oneOf(BLOBS) nondet fs = oneOf(Set(true, false)) importPrelinkBlob(s, b, fs),
    nondet b = oneOf(BLOBS) publicAttachRecord(b),
    nondet b = oneOf(BLOBS) publicDetachRecord(b),
    nondet b = oneOf(BLOBS) sweepUnreferencedBlobImpl(b, checkSpaceTableOnGc),
    purgeTombstonedBlob,
    nondet b = oneOf(BLOBS) readSyncGetBlob(b),
    nondet s = oneOf(SPACES) nondet b = oneOf(BLOBS) readSpaceGetBlob(s, b),
    advanceClock, idleAtHorizon,
  }

  action step = stepWithFlags(true, true, true)
  action mutatedStep_noPublicDemote = stepWithFlags(false, true, true)
  action mutatedStep_gcIgnoresSpace = stepWithFlags(true, true, false)
  action mutatedStep_noAtomicCrossSpaceGuard = stepWithFlags(true, false, true)
  action step_withR2DeleteWindow = any { step, nondet b = oneOf(BLOBS) purgeArmUnconditionalDelete(b), purgeFireUnconditionalDelete }

  // --- Safety Invariants & Documented R2 Boundary Probe ---

  invariant inv_public_usage_requires_fresh_public_upload =
    (pubB1 implies (b1HasFreshPublicUpload and b1UploadedAt != -1 and b1PublicEligible))
    and (pubB2 implies (b2HasFreshPublicUpload and b2UploadedAt != -1 and b2PublicEligible))
  invariant inv_no_private_blob_on_public_sync =
    (lastStep.operation == "readSyncGetBlob" and lastStep.outcome == "ok") implies all {
      not(accountDeactivated),
      pickBool(lastStep.target, pubB1, pubB2),
      pickBool(lastStep.target, b1HasFreshPublicUpload, b2HasFreshPublicUpload),
      pickBool(lastStep.target, b1PublicEligible, b2PublicEligible),
      not(isSpaceOnly(lastStep.target, pubB1, pubB2, s1b1, s1b2, s2b1, s2b2)),
      pickInt(lastStep.target, b1UploadedAt, b2UploadedAt) != -1,
      pickInt(lastStep.target, b1R2UploadedAt, b2R2UploadedAt) != -1,
    }
  invariant inv_no_cross_space_unauthorized_link = not(unauthorizedCrossSpaceLink)
  invariant inv_gc_preserves_referenced_blobs =
    ((pubB1 or b1EverLiveSinceLinked) implies b1UploadedAt != -1) and ((pubB2 or b2EverLiveSinceLinked) implies b2UploadedAt != -1)
  invariant inv_tombstone_disjoint_from_live_blob = (b1Tombstone != -1 implies b1UploadedAt == -1) and (b2Tombstone != -1 implies b2UploadedAt == -1)
  invariant inv_quota_exact = quotaCount == countLive(b1UploadedAt, b2UploadedAt) and quotaBytes == countLive(b1UploadedAt, b2UploadedAt) * BLOB_SIZE and quotaBytes <= QUOTA_CAP
  invariant inv_space_get_blob_isolated =
    (lastStep.operation == "readSpaceGetBlob" and lastStep.outcome == "ok") implies
      (inSpace(lastStep.arg1, lastStep.target, s1b1, s1b2, s2b1, s2b2) and pickInt(lastStep.target, b1UploadedAt, b2UploadedAt) != -1 and pickInt(lastStep.target, b1R2UploadedAt, b2R2UploadedAt) != -1)
  val probe_r2_delete_window = (pubB1 implies b1R2UploadedAt != -1) and (pubB2 implies b2R2UploadedAt != -1)

  // --- Tier 1 Witness Traces & Scripted Mutation Proofs ---

  run witness_uploadSpaceDemotePublicRejectReuploadPromoteTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(spaceWritePrepare("a1", "s1", "b1", true)).then(spaceWriteCommitBatch("a1")).expect(not(b1PublicEligible))
      .then(readSpaceGetBlob("s1", "b1")).expect(lastStep.outcome == "ok")
      .then(readSpaceGetBlob("s2", "b1")).expect(lastStep.outcome == "blobNotFound")
      .then(readSyncGetBlob("b1")).expect(lastStep.outcome == "blobNotFound")
      .then(publicAttachRecord("b1")).expect(lastStep.outcome == "blobNotFound")
      .then(spaceWritePrepare("a1", "s2", "b1", false)).expect(lastStep.outcome == "blobNotFound")
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1")).expect(b1PublicEligible)
      .then(spaceWritePrepare("a1", "s2", "b1", false)).expect(lastStep.outcome == "blobNotFound")
      .then(publicAttachRecord("b1")).expect(lastStep.outcome == "ok").then(readSyncGetBlob("b1")).expect(lastStep.outcome == "ok")
      .then(spaceWritePrepare("a1", "s2", "b1", false)).then(spaceWriteCommitBatch("a1")).expect(lastStep.outcome == "ok")

  run witness_importPrelinkDeactivatedRetryStaysPrivateTest =
    init.then(setAccountDeactivated(true))
      .then(importPrelinkBlob("s1", "b1", true)).expect(lastStep.outcome == "ok")
      .then(importPrelinkBlob("s2", "b1", false)).expect(lastStep.outcome == "forbidden")
      .then(readSpaceGetBlob("s1", "b1")).expect(lastStep.outcome == "blobNotFound")
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1")).expect(not(b1PublicEligible))
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1")).expect(not(b1PublicEligible))
      .then(readSpaceGetBlob("s1", "b1")).expect(lastStep.outcome == "ok").then(readSyncGetBlob("b1")).expect(lastStep.outcome == "repoDeactivated")
      .then(setAccountDeactivated(false)).then(publicAttachRecord("b1")).expect(lastStep.outcome == "blobNotFound")
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1")).expect(b1PublicEligible)
      .then(publicAttachRecord("b1")).expect(lastStep.outcome == "ok").then(readSyncGetBlob("b1")).expect(lastStep.outcome == "ok")

  run witness_toctouCrossSpaceLinkRejectedAtomicallyTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(spaceWritePrepare("a1", "s2", "b1", false)).expect(lastStep.outcome == "ok")
      .then(spaceWritePrepare("a2", "s1", "b1", true)).then(spaceWriteCommitBatch("a2")).expect(lastStep.outcome == "ok")
      .then(spaceWriteCommitBatch("a1")).expect(lastStep.outcome == "blobNotFound" and not(("s2", "b1").in(spaceRecordBlob)))
      .then(uploadStartRegister("a1", "b2")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(spaceWritePrepare("a1", "s2", "b2", true))
      .then(spaceWritePrepare("a2", "s1", "b2", true)).then(spaceWriteCommitBatch("a2"))
      .then(spaceWriteCommitBatch("a1")).expect(lastStep.outcome == "ok" and ("s2", "b2").in(spaceRecordBlob))

  run witness_dualTableGcTombstonePurgeResurrectTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(spaceWritePrepare("a1", "s1", "b1", true)).then(spaceWriteCommitBatch("a1")).then(advanceClockTo(1))
      .then(sweepUnreferencedBlob("b1")).expect(lastStep.outcome == "skipped" and b1UploadedAt != -1)
      .then(spaceClearRecord("s1"))
      .then(sweepUnreferencedBlob("b1")).expect(lastStep.outcome == "deleted" and b1Tombstone == 1 and quotaCount == 0)
      .then(advanceClockTo(2)).then(purgeTombstonedBlob).expect(b1R2UploadedAt == -1 and b1Tombstone == -1)
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(publicAttachRecord("b1")).then(readSyncGetBlob("b1")).expect(lastStep.outcome == "ok")
      .then(uploadStartRegister("a1", "b2")).then(uploadAbortCleanup("a1")).expect(b2Tombstone == 2 and quotaCount == 1)
      .then(uploadStartRegister("a1", "b2")).expect(b2Tombstone == -1 and quotaCount == 2)

  run mutation_noPublicDemoteTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(spaceWritePrepare("a1", "s1", "b1", true)).then(spaceWriteCommitBatchImpl("a1", false, true))
      .then(publicAttachRecord("b1")).expect(not(inv_public_usage_requires_fresh_public_upload))

  run mutation_gcIgnoresSpaceTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1"))
      .then(spaceWritePrepare("a1", "s1", "b1", true)).then(spaceWriteCommitBatch("a1"))
      .then(advanceClockTo(1)).then(sweepUnreferencedBlobImpl("b1", false)).expect(not(inv_gc_preserves_referenced_blobs))

  run mutation_noAtomicCrossSpaceGuardTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1"))
      .then(spaceWritePrepare("a1", "s2", "b1", false)).then(importPrelinkBlob("s1", "b1", true))
      .then(spaceWriteCommitBatchImpl("a1", true, false)).expect(not(inv_no_cross_space_unauthorized_link))

  run mutation_r2DeleteWindowProbeTest =
    init.then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(advanceClockTo(1)).then(sweepUnreferencedBlob("b1")).then(advanceClockTo(2)).then(purgeArmUnconditionalDelete("b1"))
      .then(uploadStartRegister("a1", "b1")).then(uploadWriteR2("a1")).then(uploadFinishPromote("a1"))
      .then(publicAttachRecord("b1")).expect(probe_r2_delete_window)
      .then(purgeFireUnconditionalDelete).expect(not(probe_r2_delete_window))
}
