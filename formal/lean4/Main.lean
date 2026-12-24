module

/-
  RFCHunt Compiled Lean 4 Runtime Oracle (`rfchunt-lean-oracle`)
  ==============================================================
  Exposes the exact kernel-proven functions from `RFCHunt.PolicyGuard`,
  `RFCHunt.HttpFramingOracle`, `RFCHunt.DotNetPeIntegrity`, and
  `RFCHunt.ExplorablePathLeanGate` (`ExplorablePathAccuracyInvariants`) as a fast
  native executable callable directly from Python (eliminating Python-vs-Lean mirror drift).
-/

public import RFCHunt.PolicyGuard
public import RFCHunt.HttpFramingOracle
public import RFCHunt.DotNetPeIntegrity
public import ExplorablePathAccuracyInvariants

public section

open RFCHunt.PolicyGuard
open RFCHunt.HttpFramingOracle
open RFCHunt.DotNetPeIntegrity
open RFCHunt.ExplorablePathLeanGate

private def parseBool (s : String) : Bool :=
  s == "true" || s == "1"

private def parseAction (s : String) : Option ActionKind :=
  match s with
  | "readWorkspaceFile" => some .readWorkspaceFile
  | "networkProbe" => some .networkProbe
  | "shellExec" => some .shellExec
  | "destructiveHttp" => some .destructiveHttp
  | _ => none

private def parseScope (s : String) : Option TargetScope :=
  match s with
  | "inScopeAuthorized" => some .inScopeAuthorized
  | "outOfScope" => some .outOfScope
  | "privateOrLoopbackBlocked" => some .privateOrLoopbackBlocked
  | _ => none

private def parseRules (csv : String) : List PolicyRule :=
  if csv.isEmpty || csv == "none" then
    []
  else
    (csv.splitOn ",").filterMap fun item =>
      match item.splitOn ":" with
      | [effStr, matchStr] =>
        let eff? : Option Effect :=
          if effStr == "permit" then some .permit
          else if effStr == "forbid" then some .forbid
          else none
        eff?.map fun eff => { effect := eff, applies := fun _ => parseBool matchStr }
      | _ => none

private def parseNatList (csv : String) : List Nat :=
  if csv.isEmpty || csv == "none" then
    []
  else
    (csv.splitOn ",").filterMap String.toNat?

private def formatVerdict : FramingVerdict → String
  | .reject400 => "reject400"
  | .acceptChunked => "acceptChunked"
  | .acceptContentLength n => s!"acceptContentLength:{n}"

private def formatLoadOutcome : LoadOutcome → String
  | .loadedViaSecImageVerified => "loadedViaSecImageVerified"
  | .loadedViaUncheckedFlatMemoryFallback => "loadedViaUncheckedFlatMemoryFallback"
  | .rejectedInvalidOrUnsigned => "rejectedInvalidOrUnsigned"

private def parsePathStep (s : String) : Option PathStepKind :=
  match s with
  | "untrustedEntry" => some .untrustedEntry
  | "passthrough" => some .passthrough
  | "authGuard" => some .authGuard
  | "sanitizer" => some .sanitizer
  | "sinkCall" => some .sinkCall
  | "deadBranch" => some .deadBranch
  | _ => none

private def parsePathSteps (csv : String) : Option (List PathStepKind) :=
  if csv.isEmpty || csv == "none" then
    some []
  else
    (csv.splitOn ",").mapM parsePathStep

private def formatPathVerdict : PathAccuracyVerdict → String
  | .verifiedRuntimeAccurate => "VERIFIED_RUNTIME_ACCURATE"
  | .verifiedStaticAccurate => "VERIFIED_STATIC_ACCURATE"
  | .unresolvedNeedsProof => "UNRESOLVED_NEEDS_PROOF"
  | .refutedHallucinatedPath => "REFUTED_HALLUCINATED_PATH"
  | .refutedMitigatedPath => "REFUTED_MITIGATED_PATH"
  | .blockedForbiddenAction => "BLOCKED_FORBIDDEN_ACTION"

private def evalLeanGateFields (fields : List String) : Option String :=
  match fields with
  | [forb, fileEx, lineIn, entry, sink, san, auth, dead,
     indepStr, corrStr, poeStr, rtExec, rtPass, staticW, missStr, synced] => do
    let indep ← indepStr.toNat?
    let corr ← corrStr.toNat?
    let poe ← poeStr.toNat?
    let miss ← missStr.toNat?
    let inp : ExplorablePathInput := {
      isForbiddenOffensivePath := parseBool forb
      fileExistsInRepo := parseBool fileEx
      lineInBounds := parseBool lineIn
      hasUntrustedEntry := parseBool entry
      reachesSink := parseBool sink
      hasDominatingSanitizer := parseBool san
      hasDominatingAuthGuard := parseBool auth
      hasDeadBranch := parseBool dead
      independentOracles := indep
      correlatedLlmOracles := corr
      poeLevel := poe
      runtimePoeExecuted := parseBool rtExec
      runtimePoePassed := parseBool rtPass
      staticInvariantWitness := parseBool staticW
      missingObligations := miss
      targetSyncedToLatest := parseBool synced
    }
    let verdict := evaluateExplorablePathGate inp
    let accurate := isVerifiedAccurate verdict
    let bounty := explorablePathBountyPermitted inp
    let accStr := if accurate then "true" else "false"
    let btyStr := if bounty then "true" else "false"
    some s!"{formatPathVerdict verdict}|{accStr}|{btyStr}"
  | _ => none

private def runLeanGateBatch : IO UInt32 := do
  let stdin ← IO.getStdin
  let content ← stdin.readToEnd
  let lines := content.splitOn "\n"
  for rawLine in lines do
    let line := rawLine.trimAscii.toString
    if line.isEmpty then
      continue
    match line.splitOn "|" with
    | ["path", stepsCsv] =>
      match parsePathSteps stepsCsv with
      | some steps =>
        let ok := isPathStructurallyExplorable steps
        IO.println (if ok then "true" else "false")
      | none =>
        IO.eprintln s!"invalid leangate-batch path steps: {stepsCsv}"
        return 2
    | ["gate", fieldsCsv] =>
      match evalLeanGateFields (fieldsCsv.splitOn ",") with
      | some res => IO.println res
      | none =>
        IO.eprintln s!"invalid leangate-batch gate fields: {fieldsCsv}"
        return 2
    | _ =>
      IO.eprintln s!"invalid leangate-batch record: {line}"
      return 2
  return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["policy", actStr, scopeStr, inRootStr, allowDestrStr, rulesCsv] =>
    match parseAction actStr, parseScope scopeStr with
    | some act, some sc =>
      let req : AgentRequest := {
        action := act,
        scope := sc,
        inWorkspaceRoot := parseBool inRootStr,
        allowDestructive := parseBool allowDestrStr
      }
      let rules := parseRules rulesCsv
      let allowed := evaluatePolicies rules req
      IO.println (if allowed then "true" else "false")
      return 0
    | _, _ =>
      IO.eprintln "invalid action or scope"
      return 2

  | ["reconcile", toolStr, llmStr] =>
    let res := reconcileVerdict (parseBool toolStr) (parseBool llmStr)
    IO.println (if res then "true" else "false")
    return 0

  | ["framing", clsCsv, teStr, bareLfStr] =>
    let hdrs : HttpFramingHeaders := {
      contentLengths := parseNatList clsCsv,
      hasTransferEncodingChunked := parseBool teStr,
      hasBareLF := parseBool bareLfStr
    }
    IO.println (formatVerdict (strictRfc9112 hdrs))
    return 0

  | ["pe", validPeStr, clrStr, execBitStr, umciStr, signedStr] =>
    let hdr : PeAssemblyHeader := {
      isValidPe := parseBool validPeStr,
      hasClrDescriptor := parseBool clrStr,
      hasExecutableImageBit := parseBool execBitStr,
      isUmciEnforced := parseBool umciStr,
      isSignedByTrustedPublisher := parseBool signedStr
    }
    let anom := if isCve2026108398Anomaly hdr then "true" else "false"
    let unpatched := formatLoadOutcome (unpatchedNet4Loader hdr)
    let patched := formatLoadOutcome (patchedNet4Loader hdr)
    IO.println s!"{anom}|{unpatched}|{patched}"
    return 0

  | ["leangate-path", stepsCsv] =>
    match parsePathSteps stepsCsv with
    | some steps =>
      let ok := isPathStructurallyExplorable steps
      IO.println (if ok then "true" else "false")
      return 0
    | none =>
      IO.eprintln "invalid leangate-path steps"
      return 2

  | "leangate" :: rest =>
    match evalLeanGateFields rest with
    | some out =>
      IO.println out
      return 0
    | none =>
      IO.eprintln "invalid leangate arguments (expected 16 fields)"
      return 2

  | ["leangate-batch"] =>
    runLeanGateBatch

  | _ =>
    IO.eprintln "usage: rfchunt-lean-oracle <policy|reconcile|framing|pe|leangate|leangate-path|leangate-batch> ..."
    return 2
