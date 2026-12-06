// @quint-max-steps 6
// @quint-mutation mutatedStep_nonceTtlNoSkew inv_no_single_use_replay_even_after_prune 5
// @quint-mutation mutatedStep_nonceBeforeSig inv_invalid_sig_never_consumes_nonce 3
// @quint-mutation mutatedStep_tokenBeforeDeleted inv_space_deleted_precedes_token_errors 3
// @quint-mutation mutatedStep_noPostHttpDeleteCheck inv_no_credential_minted_after_delete 5

module space_auth_credentials {
  type StepLog = {
    operation: str, actor: str, target: str, arg1: str,
    arg2: str, num1: int, flag1: bool, outcome: str,
  }
  type SpaceRecord = { exists: bool, deleted: bool, hasRepoRow: bool, policy: str, regPresent: bool }
  type NonceSlot = { nonceExp: int, usedExp: int }
  type CredSlot = { exp: int, revExp: int }
  type PendingManagedSync = {
    active: bool, space: str, actor: str, managedResult: str, notifyMode: int, credJti: str,
  }

  pure val SPACES: Set[str] = Set("s1", "s2")
  pure val JTIS: Set[str] = Set("jti1", "jti2")
  pure val DID_NONCE_KEYS: Set[str] = Set(
    "service:didAuth:jti1", "service:didBob:jti1",
    "delegation:didAuth:jti1", "delegation:didAuth:jti2", "delegation:didBob:jti1"
  )
  pure val ATT_NONCE_KEYS: Set[str] = Set("attestation:app1:jti1", "attestation:app2:jti1")
  pure val SPACE_JTI_KEYS: Set[str] = Set("s1:jti1", "s1:jti2", "s2:jti1", "s2:jti2")
  pure val POLICIES: Set[str] = Set("personal", "memberDenied", "memberAllowedApp1", "managedOk", "managedOutage")
  pure val HOST_STATUSES: Set[str] = Set("active", "deactivated", "takendown", "suspended", "deleted")
  pure val EXP_DELTAS: Set[int] = Set(-2, 0, 1)

  pure val CLOCK_MAX: int = 6
  pure val SKEW: int = 1
  pure val SHORT_MAX_TTL: int = 1
  pure val CRED_MAX_AGE: int = 2
  pure val REVOCATION_TTL: int = 4
  pure val EMPTY_NONCE: NonceSlot = { nonceExp: -1, usedExp: -1 }
  pure val EMPTY_CRED: CredSlot = { exp: -1, revExp: -1 }
  pure val IDLE_PENDING: PendingManagedSync = { active: false, space: "", actor: "", managedResult: "", notifyMode: 0, credJti: "" }

  var clock: int
  var prunedAt: int
  var hostAccountStatus: str
  var spaces: str -> SpaceRecord
  // Fixed-domain -1 sentinel maps; active entries satisfy storedExp > prunedAt.
  var replayNonces: str -> NonceSlot
  var attNonces: str -> NonceSlot
  var credExp: str -> CredSlot
  var pendingSync: PendingManagedSync
  var replayAccepted: bool
  var invalidSigConsumed: bool
  var nsIsolationBreach: bool
  var deletedPrecedenceBreach: bool
  var accountPrecedenceBreach: bool
  var upstreamRegBreach: bool
  var credWriteBreach: bool
  var revokedCredAccepted: bool
  var mintedAfterDeleteBreach: bool
  // Write-only MBT observer (never read by guards or invariants).
  var lastStep: StepLog

  pure def mkStep(operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str): StepLog =
    { operation: operation, actor: actor, target: target, arg1: arg1, arg2: arg2, num1: num1, flag1: flag1, outcome: outcome }

  pure def didKeyNs(k: str): str = if (k.in(Set("service:didAuth:jti1", "service:didBob:jti1"))) "service" else "delegation"
  pure def didKeyIssuer(k: str): str = if (k.in(Set("service:didAuth:jti1", "delegation:didAuth:jti1", "delegation:didAuth:jti2"))) "didAuth" else "didBob"
  pure def didKeyJti(k: str): str = if (k == "delegation:didAuth:jti2") "jti2" else "jti1"
  pure def attKeyFor(app: str): str = if (app == "app1") "attestation:app1:jti1" else "attestation:app2:jti1"
  pure def spaceJtiKey(space: str, jti: str): str =
    if (space == "s1") (if (jti == "jti1") "s1:jti1" else "s1:jti2")
    else (if (jti == "jti1") "s2:jti1" else "s2:jti2")
  pure def hostUnavailableError(status: str): str =
    if (status == "deleted") "SpaceNotFound" else if (status == "takendown") "RepoTakendown"
    else if (status == "deactivated") "RepoDeactivated" else if (status == "suspended") "RepoSuspended" else "Ok"
  pure def accountAuthorizedForPolicy(policy: str, actor: str): bool =
    if (actor == "didAuth") true else if (policy == "memberAllowedApp1") actor == "didBob" else false
  pure def appAuthorizedForPolicy(policy: str, app: str): bool =
    if (policy == "memberDenied" or policy == "memberAllowedApp1") app == "app1" else true
  pure def hasRepoOrActiveSpace(spaceRec: SpaceRecord): bool =
    spaceRec.hasRepoRow or (spaceRec.exists and not(spaceRec.deleted))
  pure def pickFreshCredJti(slots: str -> CredSlot, space: str): str =
    if (slots.get(spaceJtiKey(space, "jti1")).exp == -1) "jti1"
    else if (slots.get(spaceJtiKey(space, "jti2")).exp == -1) "jti2" else ""
  pure def tokenExpired(nowClock: int, expVal: int): bool = nowClock - SKEW >= expVal

  action keepFlags: bool = all {
    replayAccepted' = replayAccepted, invalidSigConsumed' = invalidSigConsumed, nsIsolationBreach' = nsIsolationBreach,
    deletedPrecedenceBreach' = deletedPrecedenceBreach, accountPrecedenceBreach' = accountPrecedenceBreach,
    upstreamRegBreach' = upstreamRegBreach, credWriteBreach' = credWriteBreach,
    revokedCredAccepted' = revokedCredAccepted, mintedAfterDeleteBreach' = mintedAfterDeleteBreach,
  }
  action keepMaps: bool = all { replayNonces' = replayNonces, attNonces' = attNonces, credExp' = credExp }
  action keepTime: bool = all { clock' = clock, prunedAt' = prunedAt }

  action init = all {
    clock' = 0, prunedAt' = -1, hostAccountStatus' = "active",
    spaces' = SPACES.mapBy(s =>
      if (s == "s1") { exists: true, deleted: false, hasRepoRow: true, policy: "memberAllowedApp1", regPresent: false }
      else { exists: false, deleted: false, hasRepoRow: false, policy: "personal", regPresent: false }
    ),
    replayNonces' = DID_NONCE_KEYS.mapBy(_k => EMPTY_NONCE),
    attNonces' = ATT_NONCE_KEYS.mapBy(_k => EMPTY_NONCE),
    credExp' = SPACE_JTI_KEYS.mapBy(_k => EMPTY_CRED),
    pendingSync' = IDLE_PENDING,
    replayAccepted' = false, invalidSigConsumed' = false, nsIsolationBreach' = false,
    deletedPrecedenceBreach' = false, accountPrecedenceBreach' = false, upstreamRegBreach' = false,
    credWriteBreach' = false, revokedCredAccepted' = false, mintedAfterDeleteBreach' = false,
    lastStep' = mkStep("init", "", "", "", "", 0, false, "Ok"),
  }

  action jumpClockAction(nextClock: int): bool = all {
    clock < nextClock, nextClock <= CLOCK_MAX,
    clock' = nextClock, prunedAt' = prunedAt, hostAccountStatus' = hostAccountStatus,
    spaces' = spaces, keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("jumpClock", "", "", "", "", nextClock, false, "Ok"),
  }

  action setHostStatusAction(status: str): bool = all {
    status != hostAccountStatus, keepTime, hostAccountStatus' = status, spaces' = spaces,
    keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("setHostStatus", "", "", status, "", 0, false, "Ok"),
  }

  action setupSpaceAction(space: str, policy: str): bool = all {
    not(pendingSync.active), keepTime, hostAccountStatus' = hostAccountStatus,
    spaces' = spaces.set(space, { exists: true, deleted: false, hasRepoRow: true, policy: policy, regPresent: false }),
    keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("setupSpace", "didAuth", space, policy, "", 0, false, "Ok"),
  }

  // Models maintenance pruning an empty space_repo on an active authority space (Bug 5a-i).
  action pruneEmptySpaceRepoAction(space: str): bool = all {
    spaces.get(space).exists, not(spaces.get(space).deleted), spaces.get(space).hasRepoRow,
    keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces.set(space, { ...spaces.get(space), hasRepoRow: false }),
    keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("pruneEmptySpaceRepo", "didAuth", space, "", "", 0, false, "Ok"),
  }

  action deleteSpaceAction(space: str): bool = all {
    spaces.get(space).exists, not(spaces.get(space).deleted),
    keepTime, hostAccountStatus' = hostAccountStatus,
    spaces' = spaces.set(space, { ...spaces.get(space), deleted: true, hasRepoRow: false, regPresent: false }),
    keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("deleteSpace", "didAuth", space, "", "", 0, false, "Ok"),
  }

  action verifyDidTokenAction(key: str, expDelta: int, validSig: bool, omitSkewTtl: bool, consumeBeforeSig: bool): bool = {
    val slot = replayNonces.get(key)
    val isReplay = slot.usedExp != -1
    val effExp = if (isReplay) slot.usedExp else clock + expDelta
    val nonceExp = if (omitSkewTtl) effExp else effExp + 2 * SKEW
    val expired = tokenExpired(clock, effExp)
    val present = slot.nonceExp > prunedAt
    val accepted = not(expired) and validSig and not(present)
    val poisoned = consumeBeforeSig and not(expired) and not(validSig) and not(present)
    val outcome = if (expired) "JwtExpired" else if (not(validSig)) "BadJwtSignature" else if (present) "JwtReplayed" else "Ok"
    all {
      isReplay implies (validSig and expDelta == 0),
      keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces,
      replayNonces' = if (accepted or poisoned) replayNonces.set(key, { nonceExp: nonceExp, usedExp: if (accepted and not(isReplay)) effExp else slot.usedExp }) else replayNonces,
      attNonces' = attNonces, credExp' = credExp, pendingSync' = pendingSync,
      replayAccepted' = (accepted and isReplay),
      invalidSigConsumed' = poisoned,
      nsIsolationBreach' = (outcome == "JwtReplayed" and not(isReplay)),
      deletedPrecedenceBreach' = deletedPrecedenceBreach, accountPrecedenceBreach' = accountPrecedenceBreach,
      upstreamRegBreach' = upstreamRegBreach, credWriteBreach' = credWriteBreach,
      revokedCredAccepted' = revokedCredAccepted, mintedAfterDeleteBreach' = mintedAfterDeleteBreach,
      lastStep' = mkStep("verifyToken", didKeyIssuer(key), didKeyNs(key), didKeyJti(key), if (isReplay) "replay" else "fresh", effExp, validSig, outcome),
    }
  }

  action verifyAttTokenAction(app: str, expDelta: int, validSig: bool, omitSkewTtl: bool, consumeBeforeSig: bool): bool = {
    val key = attKeyFor(app)
    val slot = attNonces.get(key)
    val isReplay = slot.usedExp != -1
    val effExp = if (isReplay) slot.usedExp else clock + expDelta
    val nonceExp = if (omitSkewTtl) effExp else effExp + 2 * SKEW
    val expired = tokenExpired(clock, effExp)
    val present = slot.nonceExp > prunedAt
    val accepted = not(expired) and validSig and not(present)
    val poisoned = consumeBeforeSig and not(expired) and not(validSig) and not(present)
    val outcome = if (expired) "JwtExpired" else if (not(validSig)) "BadJwtSignature" else if (present) "JwtReplayed" else "Ok"
    all {
      isReplay implies (validSig and expDelta == 0),
      keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces, replayNonces' = replayNonces,
      attNonces' = if (accepted or poisoned) attNonces.set(key, { nonceExp: nonceExp, usedExp: if (accepted and not(isReplay)) effExp else slot.usedExp }) else attNonces,
      credExp' = credExp, pendingSync' = pendingSync,
      replayAccepted' = (accepted and isReplay),
      invalidSigConsumed' = poisoned,
      nsIsolationBreach' = (outcome == "JwtReplayed" and not(isReplay)),
      deletedPrecedenceBreach' = deletedPrecedenceBreach, accountPrecedenceBreach' = accountPrecedenceBreach,
      upstreamRegBreach' = upstreamRegBreach, credWriteBreach' = credWriteBreach,
      revokedCredAccepted' = revokedCredAccepted, mintedAfterDeleteBreach' = mintedAfterDeleteBreach,
      lastStep' = mkStep("verifyToken", app, "attestation", "jti1", if (isReplay) "replay" else "fresh", effExp, validSig, outcome),
    }
  }

  action authorizeSyncAction(space: str, delMode: str, appArg: str, notifyMode: int, tokenBeforeDeleted: bool): bool = {
    val spaceRec = spaces.get(space)
    val hostErr = hostUnavailableError(hostAccountStatus)
    val actor = if (delMode == "none") "none" else if (delMode == "authJ1" or delMode == "authJ2") "didAuth" else "didBob"
    val tokJti = if (delMode == "authJ2") "jti2" else "jti1"
    val delValid = delMode != "bobBad"
    val app = if (appArg == "app1" or appArg == "app1BadSig") "app1" else if (appArg == "app2") "app2" else "none"
    val attValid = appArg != "app1BadSig"
    val hasNotify = notifyMode > 0
    val delKey = if (delMode == "authJ1") "delegation:didAuth:jti1" else if (delMode == "authJ2") "delegation:didAuth:jti2" else "delegation:didBob:jti1"
    val delSlot = replayNonces.get(delKey)
    val delExp = if (delSlot.usedExp != -1) delSlot.usedExp else clock + SHORT_MAX_TTL
    val delOk = actor == "none" or (delValid and not(tokenExpired(clock, delExp)) and not(delSlot.nonceExp > prunedAt))
    val attKey = attKeyFor(if (app == "app1") "app1" else "app2")
    val attSlot = attNonces.get(attKey)
    val attExp = if (attSlot.usedExp != -1) attSlot.usedExp else clock + SHORT_MAX_TTL
    val attOk = app == "none" or (attValid and not(tokenExpired(clock, attExp)) and not(attSlot.nonceExp > prunedAt))
    val deletedEarly = not(tokenBeforeDeleted) and spaceRec.exists and spaceRec.deleted
    val tokensChecked = hostErr == "Ok" and not(deletedEarly)
    val delConsumed = tokensChecked and actor != "none" and delOk
    val attConsumed = tokensChecked and delOk and app != "none" and attOk
    val reachedPolicy = tokensChecked and delOk and attOk
    val deletedLate = reachedPolicy and tokenBeforeDeleted and spaceRec.exists and spaceRec.deleted
    val missingSpace = reachedPolicy and not(deletedLate) and (not(spaceRec.exists) or spaceRec.deleted)
    val isManagedAsync = reachedPolicy and not(deletedLate) and not(missingSpace) and (spaceRec.policy == "managedOk" or spaceRec.policy == "managedOutage") and actor != "didAuth"
    val syncPolicy = reachedPolicy and not(deletedLate) and not(missingSpace) and not(isManagedAsync)
    val accountOk = syncPolicy and accountAuthorizedForPolicy(spaceRec.policy, actor)
    val appOk = accountOk and appAuthorizedForPolicy(spaceRec.policy, app)
    val confirmFailed = appOk and hasNotify and not(spaceRec.regPresent) and notifyMode == 2
    val syncAuth = appOk and not(confirmFailed)
    val freshCredJti = pickFreshCredJti(credExp, space)
    val credKey = spaceJtiKey(space, if (freshCredJti == "jti2") "jti2" else "jti1")
    val credSlot = credExp.get(credKey)
    val outcome =
      if (hostErr != "Ok") hostErr else if (deletedEarly) "SpaceDeleted"
      else if (not(delOk)) "InvalidDelegationToken" else if (not(attOk)) "InvalidClientAttestation"
      else if (deletedLate) "SpaceDeleted" else if (missingSpace) "SpaceNotFound"
      else if (isManagedAsync) "PendingManaged" else if (not(accountOk)) "SpaceNotFound"
      else if (not(appOk)) "AppNotAuthorized" else if (confirmFailed) "RegistrationNotConfirmed" else "Authorized"
    val nextReg = if (syncPolicy and hasNotify and (not(accountOk) or not(appOk))) false else if (syncAuth and hasNotify) true else spaceRec.regPresent
    all {
      not(pendingSync.active), keepTime, hostAccountStatus' = hostAccountStatus,
      spaces' = spaces.set(space, { ...spaceRec, regPresent: nextReg }),
      replayNonces' = if (delConsumed) replayNonces.set(delKey, { nonceExp: delExp + 2 * SKEW, usedExp: if (delSlot.usedExp == -1) delExp else delSlot.usedExp }) else replayNonces,
      attNonces' = if (attConsumed) attNonces.set(attKey, { nonceExp: attExp + 2 * SKEW, usedExp: if (attSlot.usedExp == -1) attExp else attSlot.usedExp }) else attNonces,
      credExp' = if (syncAuth and freshCredJti != "" and credSlot.revExp == -1) credExp.set(credKey, { ...credSlot, exp: clock + CRED_MAX_AGE }) else credExp,
      pendingSync' = if (isManagedAsync) { active: true, space: space, actor: actor, managedResult: if (spaceRec.policy == "managedOk") "allow" else "outage", notifyMode: notifyMode, credJti: freshCredJti } else pendingSync,
      replayAccepted' = ((delConsumed and delSlot.usedExp != -1) or (attConsumed and attSlot.usedExp != -1)),
      invalidSigConsumed' = invalidSigConsumed, nsIsolationBreach' = nsIsolationBreach,
      deletedPrecedenceBreach' = (hostAccountStatus == "active" and spaceRec.exists and spaceRec.deleted and outcome != "SpaceDeleted"),
      accountPrecedenceBreach' = (outcome == "AppNotAuthorized" and not(accountAuthorizedForPolicy(spaceRec.policy, actor))),
      upstreamRegBreach' = upstreamRegBreach, credWriteBreach' = credWriteBreach, revokedCredAccepted' = revokedCredAccepted,
      mintedAfterDeleteBreach' = (spaceRec.deleted and (outcome == "Authorized" or nextReg)),
      lastStep' = mkStep("authorizeSpaceSync", actor, space, appArg, tokJti, notifyMode, delValid, outcome),
    }
  }

  // Phase 2 of managed authorizeSpaceSync after outbound checkManagedSpaceAccess returns (Bug 5b).
  action finishManagedSyncAction(skipPostDeleteCheck: bool): bool = {
    val p = pendingSync
    val spaceRec = spaces.get(p.space)
    val hasNotify = p.notifyMode > 0
    val isOutage = p.managedResult == "outage"
    val confirmFailed = not(isOutage) and hasNotify and not(spaceRec.regPresent) and p.notifyMode == 2
    val deletedNow = not(spaceRec.exists) or spaceRec.deleted
    val putRegDeleted = not(isOutage) and not(confirmFailed) and hasNotify and deletedNow
    val postDeleted = not(isOutage) and not(confirmFailed) and not(putRegDeleted) and not(skipPostDeleteCheck) and deletedNow
    val authorized = not(isOutage) and not(confirmFailed) and not(putRegDeleted) and not(postDeleted)
    val outcome = if (isOutage) "UpstreamFailure" else if (confirmFailed) "RegistrationNotConfirmed" else if (putRegDeleted or postDeleted) "SpaceDeleted" else "Authorized"
    val nextReg = if (authorized and hasNotify) true else spaceRec.regPresent
    val credKey = spaceJtiKey(p.space, if (p.credJti == "jti2") "jti2" else "jti1")
    val credSlot = credExp.get(credKey)
    all {
      p.active, keepTime, hostAccountStatus' = hostAccountStatus,
      spaces' = spaces.set(p.space, { ...spaceRec, regPresent: nextReg }),
      replayNonces' = replayNonces, attNonces' = attNonces,
      credExp' = if (authorized and p.credJti != "" and credSlot.revExp == -1) credExp.set(credKey, { ...credSlot, exp: clock + CRED_MAX_AGE }) else credExp,
      pendingSync' = IDLE_PENDING,
      replayAccepted' = replayAccepted, invalidSigConsumed' = invalidSigConsumed, nsIsolationBreach' = nsIsolationBreach,
      deletedPrecedenceBreach' = deletedPrecedenceBreach, accountPrecedenceBreach' = accountPrecedenceBreach,
      upstreamRegBreach' = (outcome == "UpstreamFailure" and spaceRec.regPresent and not(nextReg)),
      credWriteBreach' = credWriteBreach, revokedCredAccepted' = revokedCredAccepted,
      mintedAfterDeleteBreach' = (spaceRec.deleted and (outcome == "Authorized" or nextReg)),
      lastStep' = mkStep("authorizeSyncFinish", p.actor, p.space, p.managedResult, p.credJti, p.notifyMode, hasNotify, outcome),
    }
  }

  action mintSpaceCredAction(space: str, jti: str, skewedIat: bool): bool = {
    val key = spaceJtiKey(space, jti)
    val slot = credExp.get(key)
    val expVal = (if (skewedIat) clock + SKEW else clock) + CRED_MAX_AGE
    all {
      spaces.get(space).exists, not(spaces.get(space).deleted), slot.exp == -1, slot.revExp == -1,
      keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces,
      replayNonces' = replayNonces, attNonces' = attNonces, credExp' = credExp.set(key, { ...slot, exp: expVal }),
      pendingSync' = pendingSync, keepFlags,
      lastStep' = mkStep("mintSpaceCred", "didAuth", space, jti, "", expVal, skewedIat, "Ok"),
    }
  }

  action notifyRevokedAction(space: str, jti: str, issIsAuthority: bool): bool = {
    val key = spaceJtiKey(space, jti)
    val slot = credExp.get(key)
    val forbidden = not(issIsAuthority) or hostAccountStatus == "deleted"
    val shouldPersist = not(forbidden) and hasRepoOrActiveSpace(spaces.get(space))
    val outcome = if (forbidden) "Forbidden" else if (shouldPersist) "OkPersisted" else "OkSilent"
    all {
      keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces,
      replayNonces' = replayNonces, attNonces' = attNonces,
      credExp' = if (shouldPersist) credExp.set(key, { ...slot, revExp: clock + REVOCATION_TTL }) else credExp,
      pendingSync' = pendingSync, keepFlags,
      lastStep' = mkStep("notifyRevoked", if (issIsAuthority) "didAuth" else "didBob", space, jti, "", clock + REVOCATION_TTL, issIsAuthority, outcome),
    }
  }

  action useSpaceCredentialAction(space: str, jti: str, isWrite: bool, checkMode: str): bool = {
    val key = spaceJtiKey(space, jti)
    val slot = credExp.get(key)
    val outcome =
      if (isWrite) "InvalidToken" else if (tokenExpired(clock, slot.exp)) "JwtExpired"
      else if (checkMode == "badSig") "BadSpaceSignature"
      else if (slot.revExp > prunedAt and slot.revExp > clock) "CredentialRevoked"
      else if (checkMode == "badAud") "BadSpaceAudience"
      else if (checkMode == "wrongSpace") "InvalidCredential" else "Ok"
    all {
      slot.exp != -1, keepTime, hostAccountStatus' = hostAccountStatus, spaces' = spaces, keepMaps, pendingSync' = pendingSync,
      replayAccepted' = replayAccepted, invalidSigConsumed' = invalidSigConsumed, nsIsolationBreach' = nsIsolationBreach,
      deletedPrecedenceBreach' = deletedPrecedenceBreach, accountPrecedenceBreach' = accountPrecedenceBreach,
      upstreamRegBreach' = upstreamRegBreach,
      credWriteBreach' = (isWrite and outcome != "InvalidToken"),
      revokedCredAccepted' = (outcome == "Ok" and slot.revExp != -1),
      mintedAfterDeleteBreach' = mintedAfterDeleteBreach,
      lastStep' = mkStep("useSpaceCredential", "syncer", space, jti, checkMode, slot.exp, isWrite, outcome),
    }
  }

  action pruneExpiredAction: bool = all {
    clock > prunedAt, clock' = clock, prunedAt' = clock,
    hostAccountStatus' = hostAccountStatus, spaces' = spaces, keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("pruneExpired", "", "", "", "", clock, false, "Ok"),
  }

  action idleAtHorizon: bool = all {
    clock == CLOCK_MAX, not(pendingSync.active), keepTime,
    hostAccountStatus' = hostAccountStatus, spaces' = spaces, keepMaps, pendingSync' = pendingSync, keepFlags,
    lastStep' = mkStep("idle", "", "", "", "", clock, false, "Ok"),
  }

  action sharedActions: bool = any {
    all { clock < CLOCK_MAX, nondet nextClock = oneOf((clock + 1).to(CLOCK_MAX)); jumpClockAction(nextClock) },
    { nondet status = oneOf(HOST_STATUSES); setHostStatusAction(status) },
    { nondet space = oneOf(SPACES); nondet policy = oneOf(POLICIES); setupSpaceAction(space, policy) },
    { nondet space = oneOf(SPACES); pruneEmptySpaceRepoAction(space) },
    { nondet space = oneOf(SPACES); deleteSpaceAction(space) },
    { nondet space = oneOf(SPACES); nondet jti = oneOf(JTIS); nondet skewed = oneOf(Set(true, false)); mintSpaceCredAction(space, jti, skewed) },
    { nondet space = oneOf(SPACES); nondet jti = oneOf(JTIS); nondet isAuth = oneOf(Set(true, false)); notifyRevokedAction(space, jti, isAuth) },
    { nondet space = oneOf(SPACES); nondet jti = oneOf(JTIS); nondet isWrite = oneOf(Set(true, false)); nondet mode = oneOf(Set("valid", "badSig", "badAud", "wrongSpace")); useSpaceCredentialAction(space, jti, isWrite, mode) },
    pruneExpiredAction,
    idleAtHorizon,
  }

  action verifyTokenStep(omitSkewTtl: bool, consumeBeforeSig: bool): bool = any {
    { nondet key = oneOf(DID_NONCE_KEYS); nondet d = oneOf(EXP_DELTAS); nondet s = oneOf(Set(true, false)); verifyDidTokenAction(key, d, s, omitSkewTtl, consumeBeforeSig) },
    { nondet app = oneOf(Set("app1", "app2")); nondet d = oneOf(EXP_DELTAS); nondet s = oneOf(Set(true, false)); verifyAttTokenAction(app, d, s, omitSkewTtl, consumeBeforeSig) },
  }

  action authorizeSyncStep(tokenBeforeDeleted: bool): bool = {
    nondet space = oneOf(SPACES); nondet delMode = oneOf(Set("none", "authJ1", "authJ2", "bobJ1", "bobBad"))
    nondet appArg = oneOf(Set("none", "app1", "app2", "app1BadSig")); nondet notifyMode = oneOf(Set(0, 1, 2))
    authorizeSyncAction(space, delMode, appArg, notifyMode, tokenBeforeDeleted)
  }

  action step = any { sharedActions, verifyTokenStep(false, false), authorizeSyncStep(false), finishManagedSyncAction(false) }
  action mutatedStep_nonceTtlNoSkew = any { sharedActions, verifyTokenStep(true, false), authorizeSyncStep(false), finishManagedSyncAction(false) }
  action mutatedStep_nonceBeforeSig = any { sharedActions, verifyTokenStep(false, true), authorizeSyncStep(false), finishManagedSyncAction(false) }
  action mutatedStep_tokenBeforeDeleted = any { sharedActions, verifyTokenStep(false, false), authorizeSyncStep(true), finishManagedSyncAction(false) }
  action mutatedStep_noPostHttpDeleteCheck = any { sharedActions, verifyTokenStep(false, false), authorizeSyncStep(false), finishManagedSyncAction(true) }

  invariant inv_no_single_use_replay_even_after_prune = not(replayAccepted)
  invariant inv_invalid_sig_never_consumes_nonce = not(invalidSigConsumed)
  invariant inv_namespace_isolation = not(nsIsolationBreach)
  invariant inv_space_deleted_precedes_token_errors = not(deletedPrecedenceBreach)
  invariant inv_account_check_precedes_app_check = not(accountPrecedenceBreach)
  invariant inv_upstream_failure_preserves_notify_reg = not(upstreamRegBreach)
  invariant inv_space_credential_is_read_only = not(credWriteBreach)
  invariant inv_revoked_credential_rejected_within_lifetime = not(revokedCredAccepted)
  invariant inv_no_credential_minted_after_delete = not(mintedAfterDeleteBreach)

  run witness_precedence_deleted_beats_bad_delegationTest =
    init.then(deleteSpaceAction("s1"))
      .then(authorizeSyncAction("s1", "bobBad", "app1BadSig", 0, false))
      .expect(lastStep.outcome == "SpaceDeleted" and replayNonces.get("delegation:didBob:jti1").nonceExp == -1)

  run witness_account_before_app_and_namespace_isolationTest =
    init.then(setupSpaceAction("s1", "memberDenied"))
      .then(authorizeSyncAction("s1", "bobJ1", "app2", 0, false)).expect(lastStep.outcome == "SpaceNotFound")
      .then(verifyDidTokenAction("service:didBob:jti1", 1, true, false, false)).expect(lastStep.outcome == "Ok")
      .then(verifyDidTokenAction("delegation:didBob:jti1", 0, true, false, false)).expect(lastStep.outcome == "JwtReplayed")

  run witness_revoke_prune_and_reject_at_skew_boundaryTest =
    init.then(mintSpaceCredAction("s1", "jti1", true)).then(pruneEmptySpaceRepoAction("s1"))
      .then(notifyRevokedAction("s1", "jti1", true)).expect(lastStep.outcome == "OkPersisted")
      .then(jumpClockAction(3)).then(pruneExpiredAction)
      .then(useSpaceCredentialAction("s1", "jti1", false, "valid")).expect(lastStep.outcome == "CredentialRevoked")
      .then(useSpaceCredentialAction("s1", "jti1", true, "valid")).expect(lastStep.outcome == "InvalidToken")
      .then(jumpClockAction(4)).then(pruneExpiredAction)
      .then(useSpaceCredentialAction("s1", "jti1", false, "valid")).expect(lastStep.outcome == "JwtExpired")

  run witness_502_keeps_reg_400_removes_regTest =
    init.then(setupSpaceAction("s1", "managedOutage"))
      .then(authorizeSyncAction("s1", "authJ1", "none", 1, false)).expect(lastStep.outcome == "Authorized" and spaces.get("s1").regPresent)
      .then(authorizeSyncAction("s1", "bobJ1", "none", 1, false)).expect(lastStep.outcome == "PendingManaged")
      .then(finishManagedSyncAction(false)).expect(lastStep.outcome == "UpstreamFailure" and spaces.get("s1").regPresent)
      .then(setupSpaceAction("s2", "memberDenied"))
      .then(authorizeSyncAction("s2", "authJ2", "app1", 1, false)).expect(lastStep.outcome == "Authorized" and spaces.get("s2").regPresent)
      .then(authorizeSyncAction("s2", "none", "app2", 1, false)).expect(lastStep.outcome == "SpaceNotFound" and not(spaces.get("s2").regPresent))

  run witness_managed_delete_race_rejects_credentialTest =
    init.then(setupSpaceAction("s1", "managedOk"))
      .then(authorizeSyncAction("s1", "bobJ1", "none", 0, false)).expect(lastStep.outcome == "PendingManaged")
      .then(deleteSpaceAction("s1"))
      .then(finishManagedSyncAction(false)).expect(lastStep.outcome == "SpaceDeleted" and credExp.get("s1:jti1").exp == -1)
      .then(notifyRevokedAction("s1", "jti2", true)).expect(lastStep.outcome == "OkSilent")

  run mutation_nonceTtlOmitsSkewTest =
    init.then(verifyDidTokenAction("service:didAuth:jti1", 0, true, true, false))
      .then(pruneExpiredAction).then(verifyDidTokenAction("service:didAuth:jti1", 0, true, true, false))
      .expect(not(inv_no_single_use_replay_even_after_prune))

  run mutation_consumeNonceBeforeSigTest =
    init.then(verifyDidTokenAction("service:didAuth:jti1", 1, false, false, true)).expect(not(inv_invalid_sig_never_consumes_nonce))

  run mutation_checkTokenBeforeSpaceDeletedTest =
    init.then(deleteSpaceAction("s1")).then(authorizeSyncAction("s1", "bobBad", "none", 0, true)).expect(not(inv_space_deleted_precedes_token_errors))

  run mutation_skipPostHttpDeleteCheckTest =
    init.then(setupSpaceAction("s1", "managedOk")).then(authorizeSyncAction("s1", "bobJ1", "none", 0, false))
      .then(deleteSpaceAction("s1")).then(finishManagedSyncAction(true)).expect(not(inv_no_credential_minted_after_delete))
}
