// @quint-max-steps 2
// @quint-mutation mutatedStep_allowSelf inv_unresolved_self_matches_nothing 2
// @quint-mutation mutatedStep_transitionGenericSpace inv_transition_generic_and_app_password_never_access_space 2
// @quint-mutation mutatedStep_publicWriteBypass inv_explicit_member_write_false_overrides_public_write 2
// @quint-mutation mutatedStep_takendownAllowGetSpace inv_takendown_exact_five_export_allowlist 2

module space_scopes_policies {
  type StepLog = {
    operation: str, actor: str, target: str, arg1: str,
    arg2: str, num1: int, flag1: bool, outcome: str,
  }
  type ScopeEval = {
    rawSpaceType: str, rawAuthority: str, rawSkey: str, rawCollection: str, rawActions: str, rawManage: str,
    targetSpaceType: str, targetAuthority: str, targetSkey: str, scopeOp: str, scopeCol: str,
    rawMatched: bool, matMatched: bool, matIdempotent: bool, matReadMatched: bool, matReadSelfMatched: bool,
  }
  type PermEval = { parent: str, resource: str, child: str, emitted: bool }
  type PolicyEval = {
    kind: str, publicRead: bool, publicWrite: bool, restrictApp1: bool,
    bobMember: str, managedDecision: str, repoDid: str, clientId: str, readOutcome: str, writeOutcome: str,
  }
  type MatrixEval = {
    status: str, auth: str, endpoint: str,
    allowed: bool, canAccessSpace: bool, canDeleteAny: bool, rpcProtected: bool,
  }

  pure val DIDS: Set[str] = Set("didAlice", "didBob")
  pure val SPACE_TYPES: Set[str] = Set("app.a.chat", "app.b.notes")
  pure val SKEYS: Set[str] = Set("k1", "k2")
  pure val COLLECTIONS: Set[str] = Set("app.a.msg", "app.b.note")
  pure val PERM_PARENTS: Set[str] = Set("app.a.perm", "app.b.perm")
  pure val ACCOUNT_STATUSES: Set[str] = Set("active", "deactivated", "takendown", "suspended", "deleted")
  pure val AUTH_KINDS: Set[str] = Set("legacyFull", "legacyTakendown", "appPassword", "oauthSpace", "oauthTransitionGeneric", "spaceCredential")
  pure val TAKENDOWN_EXPORT_ALLOWLIST: Set[str] = Set("listSpaces", "exportSpaceMeta", "getRepo", "listBlobs", "getBlob")
  pure val DEACTIVATED_OWNER_ALLOWED: Set[str] = Set(
    "listSpaces", "exportSpaceMeta", "getRepo", "listBlobs", "getBlob",
    "getSpace", "listMembers", "getRecord", "importRepo", "importSpaceMeta"
  )
  pure val ENDPOINTS: Set[str] = Set(
    "listSpaces", "exportSpaceMeta", "getRepo", "listBlobs", "getBlob", "getSpace", "listMembers",
    "getRecord", "createRecord", "clearRecords", "manageSpace", "importRepo", "importSpaceMeta", "rpcProtectedSpace"
  )

  var evalKind: str
  var scopeEval: ScopeEval
  var permEval: PermEval
  var policyEval: PolicyEval
  var matrixEval: MatrixEval
  var lastStep: StepLog

  pure def mkStep(operation: str, actor: str, target: str, arg1: str, arg2: str, num1: int, flag1: bool, outcome: str): StepLog =
    { operation: operation, actor: actor, target: target, arg1: arg1, arg2: arg2, num1: num1, flag1: flag1, outcome: outcome }

  pure def defaultCollectionForSpaceType(spaceType: str): str =
    if (spaceType == "app.a.chat") "app.a.msg" else if (spaceType == "app.b.notes") "app.b.note" else "none"

  pure def materializedCollection(spaceType: str, collection: str): str =
    if (spaceType != "*" and collection == "none") defaultCollectionForSpaceType(spaceType) else collection

  pure def materializedAuthority(authority: str, userDid: str): str =
    if (authority == "self") userDid else authority

  pure def actionSetContains(actionsPreset: str, needed: str): bool =
    if (actionsPreset == "default") needed.in(Set("read", "create", "update", "delete"))
    else if (actionsPreset == "readOnly") needed == "read"
    else if (actionsPreset == "readSelfOnly") needed == "read_self"
    else if (actionsPreset == "writeOnly") needed.in(Set("create", "update", "delete"))
    else needed == "delete"

  pure def manageAllows(managePreset: str, needed: str): bool =
    if (managePreset == "all") true else if (managePreset == "none") false else managePreset == needed

  pure def matchesGrant(
    gSpaceType: str, gAuthority: str, gSkey: str, gCollection: str, gActions: str, gManage: str,
    tSpaceType: str, tAuthority: str, tSkey: str, opKind: str, opCol: str, allowSelfBug: bool
  ): bool =
    if (gAuthority == "self" and not(allowSelfBug)) false
    else if (gSpaceType != "*" and gSpaceType != tSpaceType) false
    else if (gAuthority != "*" and not(allowSelfBug and gAuthority == "self") and gAuthority != tAuthority) false
    else if (gSkey != "*" and gSkey != tSkey) false
    else if (opKind == "manageCreate") manageAllows(gManage, "create")
    else if (opKind == "manageUpdate") manageAllows(gManage, "update")
    else if (opKind == "manageDelete") manageAllows(gManage, "delete")
    else if (opKind == "read") actionSetContains(gActions, "read")
    else if (opKind == "read_self") actionSetContains(gActions, "read") or actionSetContains(gActions, "read_self")
    else actionSetContains(gActions, opKind) and gCollection != "none" and (gCollection == "*" or gCollection == opCol)

  pure def isParentAuthority(parentNsid: str, childNsid: str): bool =
    if (childNsid == "*") false
    else if (parentNsid == "app.a.perm") childNsid.in(Set("app.a.chat", "app.a.msg"))
    else if (parentNsid == "app.b.perm") childNsid.in(Set("app.b.notes", "app.b.note"))
    else false

  pure def expandPermSetEmits(parentNsid: str, resource: str, childNsid: str): bool =
    resource.in(Set("space", "repo", "rpc")) and childNsid != "*" and isParentAuthority(parentNsid, childNsid)

  pure def evalPolicyReadOutcome(
    pKind: str, repoDid: str, clientId: str, pubRead: bool, restrictApp1: bool, bobMember: str, managedDecision: str
  ): str = {
    val accountDecision =
      if (repoDid == "didAlice") "Allowed"
      else if (pKind == "personal") "SpaceNotFound"
      else if (pKind == "memberspace") (if (pubRead or (repoDid == "didBob" and bobMember.in(Set("readOnly", "readWrite")))) "Allowed" else "SpaceNotFound")
      else (if (managedDecision == "outage") "UpstreamFailure" else if (managedDecision.in(Set("allowBoth", "readOnly"))) "Allowed" else "SpaceNotFound")
    if (accountDecision != "Allowed") accountDecision
    else if (pKind == "memberspace" and restrictApp1 and clientId != "app1") "AppNotAuthorized"
    else "Allowed"
  }

  pure def evalPolicyWriteOutcome(
    pKind: str, repoDid: str, pubWrite: bool, bobMember: str, managedDecision: str, publicWriteBypassBug: bool
  ): str =
    if (repoDid == "didAlice") "Allowed"
    else if (pKind == "personal") "Denied"
    else if (pKind == "memberspace") (
      if (publicWriteBypassBug and pubWrite) "Allowed"
      else if (bobMember != "absent") (if (bobMember.in(Set("writeOnly", "readWrite"))) "Allowed" else "Denied")
      else (if (pubWrite) "Allowed" else "Denied")
    )
    else (if (managedDecision == "outage") "UpstreamFailure" else if (managedDecision == "allowBoth") "Allowed" else "Denied")

  pure def canAccessSpaceModel(status: str, auth: str, allowTakendown: bool, isReadSelf: bool, transitionGenericBug: bool): bool =
    if (status == "deleted") false
    else if ((status.in(Set("takendown", "suspended")) or auth == "legacyTakendown") and not(allowTakendown)) false
    else if (auth == "appPassword" or auth == "spaceCredential") false
    else if (auth == "legacyFull" or auth == "oauthSpace") true
    else if (auth == "legacyTakendown") allowTakendown and isReadSelf
    else if (auth == "oauthTransitionGeneric") transitionGenericBug
    else false

  pure def canDeleteAnyModel(status: str, auth: str, transitionGenericBug: bool): bool =
    if (status.in(Set("deleted", "takendown", "suspended"))) false
    else if (auth.in(Set("legacyFull", "oauthSpace"))) true
    else if (auth == "oauthTransitionGeneric") transitionGenericBug
    else false

  pure def canMakeProtectedRpcModel(status: str, auth: str): bool =
    if (status == "takendown" or auth == "legacyTakendown") false else auth == "legacyFull"

  pure def endpointAllowedModel(
    status: str, auth: str, endpoint: str, transitionGenericBug: bool, takendownAllowGetSpaceBug: bool
  ): bool =
    if (status == "deleted") false
    else if (endpoint == "rpcProtectedSpace") auth == "legacyFull" and status == "active"
    else if (endpoint.in(Set("getRepo", "listBlobs", "getBlob"))) (if (auth == "spaceCredential") status == "active" else canAccessSpaceModel(status, auth, true, true, transitionGenericBug))
    else if (endpoint.in(Set("listSpaces", "exportSpaceMeta"))) (if (auth == "spaceCredential") false else canAccessSpaceModel(status, auth, true, true, transitionGenericBug))
    else if (endpoint == "getRecord") (if (auth == "spaceCredential") status == "active" else canAccessSpaceModel(status, auth, false, true, transitionGenericBug))
    else if (endpoint.in(Set("getSpace", "listMembers"))) (if (auth == "spaceCredential") false else canAccessSpaceModel(status, auth, takendownAllowGetSpaceBug and endpoint == "getSpace", true, transitionGenericBug))
    else if (endpoint.in(Set("importRepo", "importSpaceMeta"))) (if (auth == "spaceCredential") false else canAccessSpaceModel(status, auth, false, false, transitionGenericBug))
    else (if (auth == "spaceCredential" or status == "deactivated") false else canAccessSpaceModel(status, auth, false, false, transitionGenericBug))

  action init = all {
    evalKind' = "init",
    scopeEval' = {
      rawSpaceType: "app.a.chat", rawAuthority: "self", rawSkey: "*", rawCollection: "none", rawActions: "default", rawManage: "none",
      targetSpaceType: "app.a.chat", targetAuthority: "didAlice", targetSkey: "k1", scopeOp: "read", scopeCol: "app.a.msg",
      rawMatched: false, matMatched: false, matIdempotent: true, matReadMatched: false, matReadSelfMatched: false,
    },
    permEval' = { parent: "app.a.perm", resource: "space", child: "app.a.chat", emitted: false },
    policyEval' = {
      kind: "personal", publicRead: false, publicWrite: false, restrictApp1: false,
      bobMember: "absent", managedDecision: "allowBoth", repoDid: "didAlice", clientId: "none", readOutcome: "Allowed", writeOutcome: "Allowed",
    },
    matrixEval' = { status: "active", auth: "legacyFull", endpoint: "getSpace", allowed: true, canAccessSpace: true, canDeleteAny: true, rpcProtected: true },
    lastStep' = mkStep("init", "", "", "", "", 0, false, "Ok"),
  }

  action evalScopeAction(
    gSpaceType: str, gAuthority: str, gSkey: str, gCollection: str, gActions: str, gManage: str,
    tSpaceType: str, tAuthority: str, tSkey: str, opKind: str, opCol: str, allowSelfBug: bool
  ): bool = {
    val matAuthVal = materializedAuthority(gAuthority, "didAlice")
    val matColVal = materializedCollection(gSpaceType, gCollection)
    val rawHit = matchesGrant(gSpaceType, gAuthority, gSkey, gCollection, gActions, gManage, tSpaceType, tAuthority, tSkey, opKind, opCol, allowSelfBug)
    val matHit = matchesGrant(gSpaceType, matAuthVal, gSkey, matColVal, gActions, gManage, tSpaceType, tAuthority, tSkey, opKind, opCol, allowSelfBug)
    all {
      evalKind' = "scope",
      scopeEval' = {
        rawSpaceType: gSpaceType, rawAuthority: gAuthority, rawSkey: gSkey, rawCollection: gCollection, rawActions: gActions, rawManage: gManage,
        targetSpaceType: tSpaceType, targetAuthority: tAuthority, targetSkey: tSkey, scopeOp: opKind, scopeCol: opCol,
        rawMatched: rawHit, matMatched: matHit,
        matIdempotent: (materializedAuthority(matAuthVal, "didAlice") == matAuthVal and materializedCollection(gSpaceType, matColVal) == matColVal),
        matReadMatched: matchesGrant(gSpaceType, matAuthVal, gSkey, matColVal, gActions, gManage, tSpaceType, tAuthority, tSkey, "read", "", allowSelfBug),
        matReadSelfMatched: matchesGrant(gSpaceType, matAuthVal, gSkey, matColVal, gActions, gManage, tSpaceType, tAuthority, tSkey, "read_self", "", allowSelfBug),
      },
      permEval' = permEval, policyEval' = policyEval, matrixEval' = matrixEval,
      lastStep' = mkStep("evalScope", gAuthority, gSpaceType, opKind, opCol, 0, rawHit, if (matHit) "Allow" else "Deny"),
    }
  }

  action evalPermSetAction(parentNsid: str, resource: str, childNsid: str): bool = {
    val emitted = expandPermSetEmits(parentNsid, resource, childNsid)
    all {
      evalKind' = "permSet", scopeEval' = scopeEval,
      permEval' = { parent: parentNsid, resource: resource, child: childNsid, emitted: emitted },
      policyEval' = policyEval, matrixEval' = matrixEval,
      lastStep' = mkStep("evalPermSet", parentNsid, resource, childNsid, "", 0, emitted, if (emitted) "Emit" else "Drop"),
    }
  }

  action evalPolicyAction(
    pKind: str, pubRead: bool, pubWrite: bool, restrictApp1: bool,
    bobMember: str, managedDecision: str, repoDid: str, clientId: str, publicWriteBypassBug: bool
  ): bool = {
    val readOut = evalPolicyReadOutcome(pKind, repoDid, clientId, pubRead, restrictApp1, bobMember, managedDecision)
    val writeOut = if (repoDid == "none") "Skipped" else evalPolicyWriteOutcome(pKind, repoDid, pubWrite, bobMember, managedDecision, publicWriteBypassBug)
    all {
      pKind != "memberspace" implies (not(pubRead) and not(pubWrite) and not(restrictApp1) and bobMember == "absent"),
      pKind != "managed" implies managedDecision == "allowBoth",
      evalKind' = "policy", scopeEval' = scopeEval, permEval' = permEval,
      policyEval' = {
        kind: pKind, publicRead: pubRead, publicWrite: pubWrite, restrictApp1: restrictApp1,
        bobMember: bobMember, managedDecision: managedDecision, repoDid: repoDid, clientId: clientId, readOutcome: readOut, writeOutcome: writeOut,
      },
      matrixEval' = matrixEval,
      lastStep' = mkStep("evalPolicy", repoDid, pKind, clientId, bobMember, 0, pubWrite, writeOut),
    }
  }

  action evalMatrixAction(status: str, auth: str, endpoint: str, transitionGenericBug: bool, takendownAllowGetSpaceBug: bool): bool = {
    val allowed = endpointAllowedModel(status, auth, endpoint, transitionGenericBug, takendownAllowGetSpaceBug)
    all {
      evalKind' = "matrix", scopeEval' = scopeEval, permEval' = permEval, policyEval' = policyEval,
      matrixEval' = {
        status: status, auth: auth, endpoint: endpoint, allowed: allowed,
        canAccessSpace: canAccessSpaceModel(status, auth, endpoint.in(TAKENDOWN_EXPORT_ALLOWLIST), true, transitionGenericBug),
        canDeleteAny: canDeleteAnyModel(status, auth, transitionGenericBug),
        rpcProtected: canMakeProtectedRpcModel(status, auth),
      },
      lastStep' = mkStep("evalMatrix", auth, endpoint, status, "", 0, allowed, if (allowed) "Allow" else "Deny"),
    }
  }

  action scopeStep(allowSelfBug: bool): bool = {
    nondet gSt = oneOf(Set("*", "app.a.chat", "app.b.notes")); nondet gAu = oneOf(Set("*", "self", "didAlice", "didBob"))
    nondet gSk = oneOf(Set("*", "k1")); nondet gCo = oneOf(Set("none", "*", "app.a.msg", "app.b.note"))
    nondet gAc = oneOf(Set("default", "readOnly", "readSelfOnly", "writeOnly", "deleteOnly"))
    nondet gMa = oneOf(Set("none", "create", "update", "delete", "all"))
    nondet tSt = oneOf(SPACE_TYPES); nondet tAu = oneOf(DIDS); nondet tSk = oneOf(SKEYS)
    nondet opK = oneOf(Set("read", "read_self", "create", "update", "delete", "manageCreate", "manageUpdate", "manageDelete"))
    nondet opC = oneOf(COLLECTIONS)
    evalScopeAction(gSt, gAu, gSk, gCo, gAc, gMa, tSt, tAu, tSk, opK, opC, allowSelfBug)
  }

  action permSetStep: bool = {
    nondet parentNsid = oneOf(PERM_PARENTS)
    nondet resource = oneOf(Set("space", "repo", "rpc", "include", "account", "identity", "blob", "transition"))
    nondet childNsid = oneOf(Set("*", "app.a.chat", "app.b.notes", "app.a.msg", "app.b.note"))
    evalPermSetAction(parentNsid, resource, childNsid)
  }

  action policyStep(publicWriteBypassBug: bool): bool = {
    nondet pKind = oneOf(Set("personal", "memberspace", "managed"))
    nondet pubR = oneOf(Set(true, false)); nondet pubW = oneOf(Set(true, false)); nondet restApp = oneOf(Set(true, false))
    nondet bobM = oneOf(Set("absent", "readOnly", "writeOnly", "readWrite", "denyBoth"))
    nondet mDec = oneOf(Set("allowBoth", "readOnly", "denyBoth", "outage"))
    nondet repoDid = oneOf(Set("none", "didAlice", "didBob")); nondet clientId = oneOf(Set("none", "app1", "app2"))
    evalPolicyAction(pKind, pubR, pubW, restApp, bobM, mDec, repoDid, clientId, publicWriteBypassBug)
  }

  action matrixStep(transitionGenericBug: bool, takendownAllowGetSpaceBug: bool): bool = {
    nondet status = oneOf(ACCOUNT_STATUSES); nondet auth = oneOf(AUTH_KINDS); nondet endpoint = oneOf(ENDPOINTS)
    evalMatrixAction(status, auth, endpoint, transitionGenericBug, takendownAllowGetSpaceBug)
  }

  action step = any { scopeStep(false), permSetStep, policyStep(false), matrixStep(false, false) }
  action mutatedStep_allowSelf = any { scopeStep(true), permSetStep, policyStep(false), matrixStep(false, false) }
  action mutatedStep_transitionGenericSpace = any { scopeStep(false), permSetStep, policyStep(false), matrixStep(true, false) }
  action mutatedStep_publicWriteBypass = any { scopeStep(false), permSetStep, policyStep(true), matrixStep(false, false) }
  action mutatedStep_takendownAllowGetSpace = any { scopeStep(false), permSetStep, policyStep(false), matrixStep(false, true) }

  invariant inv_unresolved_self_matches_nothing = (evalKind == "scope" and scopeEval.rawAuthority == "self") implies not(scopeEval.rawMatched)
  invariant inv_read_implies_read_self_not_converse =
    evalKind == "scope" implies ((scopeEval.matReadMatched implies scopeEval.matReadSelfMatched) and (scopeEval.rawActions == "readSelfOnly" implies not(scopeEval.matReadMatched)) and scopeEval.matIdempotent)
  invariant inv_space_wildcard_without_collection_grants_no_writes =
    (evalKind == "scope" and scopeEval.rawSpaceType == "*" and scopeEval.rawCollection == "none" and scopeEval.scopeOp.in(Set("create", "update", "delete"))) implies (not(scopeEval.rawMatched) and not(scopeEval.matMatched))
  invariant inv_transition_generic_and_app_password_never_access_space =
    (evalKind == "matrix" and matrixEval.auth.in(Set("appPassword", "oauthTransitionGeneric"))) implies (not(matrixEval.allowed) and not(matrixEval.canAccessSpace) and not(matrixEval.canDeleteAny) and not(matrixEval.rpcProtected))
  invariant inv_permission_set_authority_containment =
    (evalKind == "permSet" and permEval.emitted) implies (permEval.resource.in(Set("space", "repo", "rpc")) and permEval.child != "*" and isParentAuthority(permEval.parent, permEval.child))
  invariant inv_space_authority_never_locked_out =
    (evalKind == "policy" and policyEval.repoDid == "didAlice") implies (policyEval.writeOutcome == "Allowed" and policyEval.readOutcome != "SpaceNotFound" and policyEval.readOutcome != "UpstreamFailure")
  invariant inv_explicit_member_write_false_overrides_public_write =
    (evalKind == "policy" and policyEval.kind == "memberspace" and policyEval.repoDid == "didBob" and policyEval.publicWrite and policyEval.bobMember.in(Set("readOnly", "denyBoth"))) implies policyEval.writeOutcome == "Denied"
  invariant inv_deleted_account_always_denied =
    (evalKind == "matrix" and matrixEval.status == "deleted") implies (not(matrixEval.allowed) and not(matrixEval.canAccessSpace) and not(matrixEval.canDeleteAny))
  invariant inv_deactivated_allows_migration_blocks_writes =
    (evalKind == "matrix" and matrixEval.status == "deactivated") implies (
      ((matrixEval.endpoint.in(Set("createRecord", "clearRecords", "manageSpace"))) implies not(matrixEval.allowed)) and
      ((matrixEval.auth.in(Set("legacyFull", "oauthSpace")) and matrixEval.endpoint.in(DEACTIVATED_OWNER_ALLOWED)) implies matrixEval.allowed) and
      ((matrixEval.auth == "spaceCredential") implies not(matrixEval.allowed))
    )
  invariant inv_takendown_exact_five_export_allowlist =
    (evalKind == "matrix" and matrixEval.status.in(Set("takendown", "suspended"))) implies (matrixEval.allowed == (matrixEval.endpoint.in(TAKENDOWN_EXPORT_ALLOWLIST) and matrixEval.auth.in(Set("legacyFull", "legacyTakendown", "oauthSpace"))))

  run witness_include_expand_materialize_writeTest =
    init.then(evalPermSetAction("app.a.perm", "space", "app.a.chat")).expect(permEval.emitted)
      .then(evalPermSetAction("app.a.perm", "space", "app.b.notes")).expect(not(permEval.emitted))
      .then(evalPermSetAction("app.a.perm", "include", "app.a.chat")).expect(not(permEval.emitted))
      .then(evalScopeAction("app.a.chat", "self", "*", "none", "default", "none", "app.a.chat", "didAlice", "k1", "create", "app.a.msg", false)).expect(not(scopeEval.rawMatched) and scopeEval.matMatched)
      .then(evalScopeAction("*", "didAlice", "*", "none", "default", "none", "app.a.chat", "didAlice", "k1", "create", "app.a.msg", false)).expect(not(scopeEval.rawMatched) and not(scopeEval.matMatched))
      .then(evalScopeAction("app.a.chat", "didAlice", "*", "none", "readSelfOnly", "none", "app.a.chat", "didAlice", "k1", "read_self", "app.a.msg", false)).expect(scopeEval.matReadSelfMatched and not(scopeEval.matReadMatched))

  run witness_member_override_public_writeTest =
    init.then(evalPolicyAction("memberspace", false, true, false, "readOnly", "allowBoth", "didBob", "none", false)).expect(policyEval.readOutcome == "Allowed" and policyEval.writeOutcome == "Denied")
      .then(evalPolicyAction("memberspace", false, true, false, "absent", "allowBoth", "didBob", "none", false)).expect(policyEval.readOutcome == "SpaceNotFound" and policyEval.writeOutcome == "Allowed")
      .then(evalPolicyAction("managed", false, false, false, "absent", "outage", "didAlice", "none", false)).expect(policyEval.readOutcome == "Allowed" and policyEval.writeOutcome == "Allowed")

  run witness_takendown_export_allowed_write_deniedTest =
    init.then(evalMatrixAction("takendown", "legacyFull", "exportSpaceMeta", false, false)).expect(matrixEval.allowed)
      .then(evalMatrixAction("takendown", "legacyTakendown", "getRepo", false, false)).expect(matrixEval.allowed)
      .then(evalMatrixAction("takendown", "legacyFull", "getSpace", false, false)).expect(not(matrixEval.allowed))
      .then(evalMatrixAction("takendown", "legacyFull", "listMembers", false, false)).expect(not(matrixEval.allowed))
      .then(evalMatrixAction("deactivated", "legacyFull", "getSpace", false, false)).expect(matrixEval.allowed)
      .then(evalMatrixAction("deactivated", "legacyFull", "createRecord", false, false)).expect(not(matrixEval.allowed))
      .then(evalMatrixAction("active", "oauthTransitionGeneric", "getRecord", false, false)).expect(not(matrixEval.allowed) and not(matrixEval.rpcProtected))
      .then(evalMatrixAction("deleted", "legacyFull", "exportSpaceMeta", false, false)).expect(not(matrixEval.allowed))

  run mutation_allowUnresolvedSelfTest =
    init.then(evalScopeAction("app.a.chat", "self", "*", "app.a.msg", "default", "none", "app.a.chat", "didAlice", "k1", "read", "app.a.msg", true)).expect(not(inv_unresolved_self_matches_nothing))
  run mutation_transitionGenericGrantsSpaceTest =
    init.then(evalMatrixAction("active", "oauthTransitionGeneric", "getRecord", true, false)).expect(not(inv_transition_generic_and_app_password_never_access_space))
  run mutation_publicWriteIgnoresExplicitMemberDenyTest =
    init.then(evalPolicyAction("memberspace", false, true, false, "readOnly", "allowBoth", "didBob", "none", true)).expect(not(inv_explicit_member_write_false_overrides_public_write))
  run mutation_takendownAllowGetSpaceTest =
    init.then(evalMatrixAction("takendown", "legacyFull", "getSpace", false, true)).expect(not(inv_takendown_exact_five_export_allowlist))
}
