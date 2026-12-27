/**
 * The Lean programs the judge runs: one that puts a compiled file into text, in a container where
 * nothing it does can matter, and the judge, which reads only that text.
 *
 * The text is one thing a line: a letter for its kind, then numbers after spaces, and strings as
 * their length in bytes, a colon, and the bytes. Names, levels, and expressions are numbered as
 * they appear, each kind on its own (the empty name and level zero are 0), and named by number from
 * then on. `s` and `i` are names, `+`, `m`, `x`, and `p` levels, `b t c a l f e n z j` expressions,
 * `M` an import, `A D T O Q I C R` a constant, and `.` the end.
 */

/** Writes `<module>.txt` beside `<module>.olean`, in the directory and for the modules it is given. */
export const LEAN_TELL = String.raw`import Lean.Environment

open Lean

structure Tell where
  names : Std.HashMap Name Nat := {}
  levels : Std.HashMap Level Nat := {}
  exprs : Std.HashMap Expr Nat := {}
  line : String := ""
  out : IO.FS.Handle

abbrev TellM := StateRefT Tell IO

@[inline] def put (s : String) : TellM Unit := modify fun t => { t with line := t.line ++ s }

/-- Ends a line, and writes what has gathered once there is a good deal of it. -/
def done : TellM Unit := do
  put "\n"
  if (← get).line.utf8ByteSize > 65536 then
    let t ← get
    t.out.putStr t.line
    set { t with line := "" }

def text (s : String) : TellM Unit := put s!" {s.utf8ByteSize}:{s}"
def num (n : Nat) : TellM Unit := do put " "; put (toString n)
def flag (b : Bool) : TellM Unit := put (if b then " 1" else " 0")

partial def name (n : Name) : TellM Nat := do
  if n.isAnonymous then return 0
  if let some i := (← get).names[n]? then return i
  match n with
  | .anonymous => return 0
  | .str p s => let p ← name p; put "s"; num p; text s
  | .num p k => let p ← name p; put "i"; num p; num k
  done
  modifyGet fun t => let i := t.names.size + 1; (i, { t with names := t.names.insert n i })

partial def level (l : Level) : TellM Nat := do
  if l matches .zero then return 0
  if let some i := (← get).levels[l]? then return i
  match l with
  | .succ a => let a ← level a; put "+"; num a
  | .max a b => let a ← level a; let b ← level b; put "m"; num a; num b
  | .imax a b => let a ← level a; let b ← level b; put "x"; num a; num b
  | .param n => let n ← name n; put "p"; num n
  | _ => throw <| IO.userError "a level that isn't finished"
  done
  modifyGet fun t => let i := t.levels.size + 1; (i, { t with levels := t.levels.insert l i })

def binder : BinderInfo → Nat
  | .default => 0 | .implicit => 1 | .strictImplicit => 2 | .instImplicit => 3

partial def expr (e : Expr) : TellM Nat := do
  if let .mdata _ e := e then return ← expr e
  if let some i := (← get).exprs[e]? then return i
  match e with
  | .bvar k => put "b"; num k
  | .sort l => let l ← level l; put "t"; num l
  | .const n ls => let n ← name n; let ls ← ls.mapM level; put "c"; num n; num ls.length; ls.forM num
  | .app f x => let f ← expr f; let x ← expr x; put "a"; num f; num x
  | .lam n t b i => let n ← name n; let t ← expr t; let b ← expr b; put "l"; num (binder i); num n; num t; num b
  | .forallE n t b i => let n ← name n; let t ← expr t; let b ← expr b; put "f"; num (binder i); num n; num t; num b
  | .letE n t v b nd => let n ← name n; let t ← expr t; let v ← expr v; let b ← expr b; put "e"; flag nd; num n; num t; num v; num b
  | .lit (.natVal k) => put "n"; num k
  | .lit (.strVal s) => put "z"; text s
  | .proj n i s => let n ← name n; let s ← expr s; put "j"; num n; num i; num s
  | _ => throw <| IO.userError "an expression that isn't finished"
  done
  modifyGet fun t => let i := t.exprs.size; (i, { t with exprs := t.exprs.insert e i })

def names (ns : List Name) : TellM (TellM Unit) := do
  let is ← ns.mapM name
  return do num is.length; is.forM num

def constant (info : ConstantInfo) : TellM Unit := do
  let n ← name info.name
  let ps ← names info.levelParams
  let type ← expr info.type
  let start (kind : String) : TellM Unit := do put kind; num n; ps; num type
  match info with
  | .axiomInfo v => start "A"; flag v.isUnsafe
  | .defnInfo v =>
    let value ← expr v.value; let all ← names v.all
    start "D"; num value
    match v.hints with
    | .opaque => num 0; num 0
    | .abbrev => num 1; num 0
    | .regular h => num 2; num h.toNat
    num (match v.safety with | .unsafe => 0 | .safe => 1 | .partial => 2); all
  | .thmInfo v => let value ← expr v.value; let all ← names v.all; start "T"; num value; all
  | .opaqueInfo v => let value ← expr v.value; let all ← names v.all; start "O"; num value; flag v.isUnsafe; all
  | .quotInfo v => start "Q"; num (match v.kind with | .type => 0 | .ctor => 1 | .lift => 2 | .ind => 3)
  | .inductInfo v =>
    let all ← names v.all; let ctors ← names v.ctors
    start "I"; num v.numParams; num v.numIndices; all; ctors; num v.numNested; flag v.isRec; flag v.isUnsafe; flag v.isReflexive
  | .ctorInfo v => let i ← name v.induct; start "C"; num i; num v.cidx; num v.numParams; num v.numFields; flag v.isUnsafe
  | .recInfo v =>
    let all ← names v.all
    let rules ← v.rules.mapM fun r => return (← name r.ctor, r.nfields, ← expr r.rhs)
    start "R"; all; num v.numParams; num v.numIndices; num v.numMotives; num v.numMinors
    num rules.length; for (c, k, r) in rules do num c; num k; num r
    flag v.k; flag v.isUnsafe
  done

/-- Reads a compiled module as Lean's own import does: its other parts count only if it says it has them. -/
unsafe def tell (dir : System.FilePath) (module : String) : IO Unit := do
  let file := dir / s!"{module}.olean"
  let mut parts ← readModuleDataParts #[file]
  if h : parts.size = 0 then throw <| IO.userError s!"{module} holds nothing" else
  if parts[0].1.isModule then
    let mut files := #[file]
    for level in [OLeanLevel.server, OLeanLevel.private] do
      let part := level.adjustFileName file
      if (← part.pathExists) then files := files.push part else break
    parts ← readModuleDataParts files
  let mut imports := #[]
  for (data, _) in parts do for i in data.imports do
    unless imports.contains i.module do imports := imports.push i.module
  IO.FS.withFile (dir / s!"{module}.txt") .write fun out => do
    let work : TellM Unit := do
      for i in imports do let n ← name i; put "M"; num n; done
      if let some (data, _) := parts.back? then for c in data.constants do constant c
      put "."; done
      (← get).out.putStr (← get).line
    discard <| work.run { out }

unsafe def main (args : List String) : IO UInt32 := do
  let dir :: modules := args | return 2
  for m in modules do tell dir m
  return 0
`;

/**
 * The judge's Lean program. It is the harness's own and never changes with the work. The text of a
 * compiled module says what it holds, and whoever compiled it could have had it say anything, so
 * the judge believes none of it. It builds each name, level, and expression itself, line by line,
 * so nothing it hands the kernel carries a file's own word about its shape. For each theorem it starts from the toolchain's own libraries alone
 * and hands the kernel every declaration of the modules involved, the statement's before the
 * proof's; then it answers from what the kernel holds at the end, never from the modules: whether
 * the theorem is there, whether it states exactly what it must, and which axioms it rests on,
 * found by walking the constants it uses.
 *
 * So a module's copy of a declaration counts for nothing once the kernel has its own: a second
 * theorem of a name it already has is dropped, and a second anything else is refused. The compiled
 * modules are never on the search path, and an import must be a library's plain name, not a path to
 * a file, so none can bring in another that the kernel wasn't given.
 * And Lean's Init is always loaded first, so a file that imports nothing can't declare a propext of
 * its own and pass for resting on Lean's. Loading modules this way runs none of their code: no
 * initializer runs, and no environment extension is loaded.
 *
 * Where SJ_SECOND names a directory, it also writes there, for a second kernel, every theorem that
 * passed and all it rests on down to the axioms, in lean4export's format, read back from its own
 * kernel. Beside it goes known.ndjson, theorems of Lean's own, so that a second kernel which can't
 * read what this writes is known by it.
 */
export const LEAN_JUDGE = String.raw`import Lean.CoreM
import Lean.Replay
import Lean.Data.Json

open Lean

/-- A compiled module as its file tells it: what it imports and what it declares. None of it is believed. -/
structure Told where
  imports : Array Name
  constants : Std.HashMap Name ConstantInfo

/-- What has been read of a module's text so far: a table of each kind of thing, and the constants. -/
structure Reading where
  text : ByteArray
  at_ : Nat := 0
  names : Array Name := #[.anonymous]
  levels : Array Level := #[.zero]
  exprs : Array Expr := #[]
  imports : Array Name := #[]
  constants : Std.HashMap Name ConstantInfo := {}

abbrev ReadM := EStateM String Reading

@[inline] def peek : ReadM UInt8 := do
  let r ← get
  if h : r.at_ < r.text.size then pure (r.text[r.at_]'h) else throw "the text ends early"

@[inline] def step (n : Nat := 1) : ReadM Unit := modify fun r => { r with at_ := r.at_ + n }

/-- A character that must be next. -/
@[inline] def expect (c : Char) : ReadM Unit := do
  unless (← peek) == c.toNat.toUInt8 do throw s!"the text at {(← get).at_} isn't what it should be"
  step

/-- Digits after a space. Long ones, eighteen at a time, so a number is never built one digit at a time. -/
partial def number : ReadM Nat := do
  expect ' '
  let rec digits (whole part : Nat) (count : Nat) (any : Bool) : ReadM Nat := do
    let c ← peek
    if c < 48 || c > 57 then
      unless any do throw s!"the text at {(← get).at_} has no number where one belongs"
      return whole * 10 ^ count + part
    step
    let part := part * 10 + (c.toNat - 48)
    if count == 17 then digits (whole * 1000000000000000000 + part) 0 0 true
    else digits whole part (count + 1) true
  digits 0 0 0 false

def flag : ReadM Bool := do
  match ← number with | 0 => return false | 1 => return true | _ => throw "a flag that is neither 0 nor 1"

def text : ReadM String := do
  let size ← number
  expect ':'
  let r ← get
  if r.at_ + size > r.text.size then throw "a string runs past the end"
  let some s := String.fromUTF8? (r.text.extract r.at_ (r.at_ + size)) | throw "a string that isn't UTF-8"
  step size
  return s

def nameAt : ReadM Name := do
  let i ← number
  match (← get).names[i]? with
  | some n => return n
  | none => throw "a name not yet given"
def levelAt : ReadM Level := do
  let i ← number
  match (← get).levels[i]? with
  | some l => return l
  | none => throw "a level not yet given"
def exprAt : ReadM Expr := do
  let i ← number
  match (← get).exprs[i]? with
  | some e => return e
  | none => throw "an expression not yet given"

/-- A count, then that many. Bounded by the text itself: each takes at least two of its bytes. -/
@[specialize] def many (one : ReadM α) : ReadM (List α) := do
  let count ← number
  let r ← get
  if count > r.text.size - r.at_ then throw "a list longer than the text"
  let mut all := #[]
  for _ in [0:count] do all := all.push (← one)
  return all.toList

@[inline] def addName (n : Name) : ReadM Unit := modify fun r => { r with names := r.names.push n }
/-- Lean keeps each level's depth in 24 bits and each expression's reach in 20, so a table past either is refused. -/
def addLevel (l : Level) : ReadM Unit := do
  if (← get).levels.size > 1000000 then throw "more levels than a proof has"
  modify fun r => { r with levels := r.levels.push l }
@[inline] def addExpr (e : Expr) : ReadM Unit := modify fun r => { r with exprs := r.exprs.push e }

def binder : ReadM BinderInfo := do
  match ← number with
  | 0 => return .default | 1 => return .implicit | 2 => return .strictImplicit | 3 => return .instImplicit
  | _ => throw "a binder of no known kind"

def constant (kind : Char) : ReadM ConstantInfo := do
  let name ← nameAt
  let levelParams ← many nameAt
  let type ← exprAt
  match kind with
  | 'A' => return .axiomInfo { name, levelParams, type, isUnsafe := ← flag }
  | 'D' =>
    let value ← exprAt
    let how ← number; let height ← number
    let hints ← match how with
      | 0 => pure .opaque | 1 => pure .abbrev | 2 => pure (.regular height.toUInt32) | _ => throw "hints of no known kind"
    let safety ← match ← number with
      | 0 => pure .unsafe | 1 => pure .safe | 2 => pure .partial | _ => throw "a safety of no known kind"
    return .defnInfo { name, levelParams, type, value, hints, safety, all := ← many nameAt }
  | 'T' => return .thmInfo { name, levelParams, type, value := ← exprAt, all := ← many nameAt }
  | 'O' => return .opaqueInfo { name, levelParams, type, value := ← exprAt, isUnsafe := ← flag, all := ← many nameAt }
  | 'Q' =>
    let kind ← match ← number with
      | 0 => pure .type | 1 => pure .ctor | 2 => pure .lift | 3 => pure .ind | _ => throw "a quotient of no known kind"
    return .quotInfo { name, levelParams, type, kind }
  | 'I' => return .inductInfo { name, levelParams, type, numParams := ← number, numIndices := ← number, all := ← many nameAt, ctors := ← many nameAt, numNested := ← number, isRec := ← flag, isUnsafe := ← flag, isReflexive := ← flag }
  | 'C' => return .ctorInfo { name, levelParams, type, induct := ← nameAt, cidx := ← number, numParams := ← number, numFields := ← number, isUnsafe := ← flag }
  | 'R' =>
    let all ← many nameAt
    let numParams ← number; let numIndices ← number; let numMotives ← number; let numMinors ← number
    let rules ← many do return { ctor := ← nameAt, nfields := ← number, rhs := ← exprAt : RecursorRule }
    return .recInfo { name, levelParams, type, all, numParams, numIndices, numMotives, numMinors, rules, k := ← flag, isUnsafe := ← flag }
  | c => throw s!"a line of no known kind, {c.toNat}"

/-- Reads lines until the one that says the text is whole. -/
partial def lines : ReadM Unit := do
  let kind := Char.ofNat (← peek).toNat
  step
  match kind with
  | '.' =>
    expect '\n'
    unless (← get).at_ == (← get).text.size do throw "more after the end"
    return
  | 's' => addName (.str (← nameAt) (← text))
  | 'i' => addName (.num (← nameAt) (← number))
  | '+' => addLevel (.succ (← levelAt))
  | 'm' => addLevel (.max (← levelAt) (← levelAt))
  | 'x' => addLevel (.imax (← levelAt) (← levelAt))
  | 'p' => addLevel (.param (← nameAt))
  | 'b' =>
    let i ← number
    if i > 1000000 then throw "a variable bound further out than Lean can hold"
    addExpr (.bvar i)
  | 't' => addExpr (.sort (← levelAt))
  | 'c' => addExpr (.const (← nameAt) (← many levelAt))
  | 'a' => addExpr (.app (← exprAt) (← exprAt))
  | 'l' => let i ← binder; addExpr (.lam (← nameAt) (← exprAt) (← exprAt) i)
  | 'f' => let i ← binder; addExpr (.forallE (← nameAt) (← exprAt) (← exprAt) i)
  | 'e' => let nd ← flag; addExpr (.letE (← nameAt) (← exprAt) (← exprAt) (← exprAt) nd)
  | 'n' => addExpr (.lit (.natVal (← number)))
  | 'z' => addExpr (.lit (.strVal (← text)))
  | 'j' => addExpr (.proj (← nameAt) (← number) (← exprAt))
  | 'M' => let n ← nameAt; modify fun r => { r with imports := r.imports.push n }
  | kind => let info ← constant kind; modify fun r => { r with constants := r.constants.insert info.name info }
  expect '\n'
  lines

/-- Reads what a compiled module holds, as the text it was put into. -/
def readTold (out : System.FilePath) (module : Name) : IO Told := do
  let file := out / s!"{module}.txt"
  unless (← file.pathExists) do throw <| IO.userError s!"{module} has no compiled file that Lean can read"
  match lines.run { text := ← IO.FS.readBinFile file } with
  | .ok _ r => return { imports := r.imports, constants := r.constants }
  | .error why _ => throw <| IO.userError s!"{module}: {why}"

/-- Whether a name can only be a library's: a part that is a path, or two dots, would lead out of the libraries. -/
def plain : Name → Bool
  | .anonymous => true
  | .str p s => !s.isEmpty && s.all (fun c => c.isAlphanum || c == '_') && plain p
  | .num _ _ => false

partial def axiomsOf (env : Kernel.Environment) (root : Name) : Array Name := Id.run do
  let mut seen : NameSet := {}
  let mut todo := #[root]
  let mut found : NameSet := {}
  while h : todo.size > 0 do
    let c := todo[todo.size - 1]
    todo := todo.pop
    if seen.contains c then continue
    seen := seen.insert c
    let uses (e : Expr) := e.getUsedConstants
    match env.find? c with
    | some (.axiomInfo v) => found := found.insert c; todo := todo ++ uses v.type
    | some (.defnInfo v) => todo := todo ++ uses v.type ++ uses v.value
    | some (.thmInfo v) => todo := todo ++ uses v.type ++ uses v.value
    | some (.opaqueInfo v) => todo := todo ++ uses v.type ++ uses v.value
    | some (.quotInfo _) => pure ()
    | some (.ctorInfo v) => todo := todo ++ uses v.type
    | some (.recInfo v) => todo := todo ++ uses v.type
    | some (.inductInfo v) => todo := todo ++ uses v.type ++ v.ctors.toArray
    | none => found := found.insert c
  return found.toArray.qsort Name.lt

/-- An expression as its parts' numbers: two that differ only in notes Lean keeps or in bound names are written once. -/
inductive Node where
  | bvar (k : Nat) | sort (l : Nat) | const (n : Nat) (ls : List Nat) | app (f x : Nat)
  | lam (t b : Nat) | pi (t b : Nat) | letE (t v b : Nat) | nat (k : Nat) | str (s : String) | proj (n i s : Nat)
  deriving BEq, Hashable

/-- What has been written of a second kernel's copy: each name, level, and expression by its number, and the constants done. -/
structure Copying where
  env : Kernel.Environment
  out : IO.FS.Handle
  line : String := ""
  names : Std.HashMap Name Nat := {}
  levels : Std.HashMap Level Nat := {}
  exprs : Std.HashMap Expr Nat := {}
  nodes : Std.HashMap Node Nat := {}
  done : NameSet := {}

abbrev CopyM := StateRefT Copying IO

def copyLine (s : String) : CopyM Unit := do
  modify fun c => { c with line := c.line ++ s ++ "\n" }
  if (← get).line.utf8ByteSize > 65536 then
    (← get).out.putStr (← get).line
    modify fun c => { c with line := "" }

partial def copyName (n : Name) : CopyM Nat := do
  if n.isAnonymous then return 0
  if let some i := (← get).names[n]? then return i
  let what ← match n with
    | .str p s => pure s!"\"str\":\{\"pre\":{← copyName p},\"str\":{(Json.str s).compress}}"
    | .num p k => pure s!"\"num\":\{\"i\":{k},\"pre\":{← copyName p}}"
    | .anonymous => return 0
  let i := (← get).names.size + 1
  modify fun c => { c with names := c.names.insert n i }
  copyLine s!"\{\"in\":{i},{what}}"
  return i

partial def copyLevel (l : Level) : CopyM Nat := do
  if l matches .zero then return 0
  if let some i := (← get).levels[l]? then return i
  let what ← match l with
    | .succ a => pure s!"\"succ\":{← copyLevel a}"
    | .max a b => pure s!"\"max\":[{← copyLevel a},{← copyLevel b}]"
    | .imax a b => pure s!"\"imax\":[{← copyLevel a},{← copyLevel b}]"
    | .param n => pure s!"\"param\":{← copyName n}"
    | _ => throw <| IO.userError "a level that isn't finished"
  let i := (← get).levels.size + 1
  modify fun c => { c with levels := c.levels.insert l i }
  copyLine s!"\{\"il\":{i},{what}}"
  return i

def listed (is : List Nat) : String := "[" ++ ",".intercalate (is.map toString) ++ "]"

mutual
partial def copyExpr (e : Expr) : CopyM Nat := do
  if let .mdata _ e := e then return ← copyExpr e
  if let some i := (← get).exprs[e]? then return i
  let bound (i : BinderInfo) := match i with
    | .default => "default" | .implicit => "implicit" | .strictImplicit => "strictImplicit" | .instImplicit => "instImplicit"
  let (node, what) ← match e with
    | .bvar k => pure (Node.bvar k, s!"\"bvar\":{k}")
    | .sort l => let l ← copyLevel l; pure (.sort l, s!"\"sort\":{l}")
    | .const n ls => let n ← copyName n; let ls ← ls.mapM copyLevel; pure (.const n ls, s!"\"const\":\{\"name\":{n},\"us\":{listed ls}}")
    | .app f x => let f ← copyExpr f; let x ← copyExpr x; pure (.app f x, s!"\"app\":\{\"arg\":{x},\"fn\":{f}}")
    | .lam n t b i =>
      let n ← copyName n; let t ← copyExpr t; let b ← copyExpr b
      pure (.lam t b, s!"\"lam\":\{\"binderInfo\":\"{bound i}\",\"body\":{b},\"name\":{n},\"type\":{t}}")
    | .forallE n t b i =>
      let n ← copyName n; let t ← copyExpr t; let b ← copyExpr b
      pure (.pi t b, s!"\"forallE\":\{\"binderInfo\":\"{bound i}\",\"body\":{b},\"name\":{n},\"type\":{t}}")
    | .letE n t v b nd =>
      let n ← copyName n; let t ← copyExpr t; let v ← copyExpr v; let b ← copyExpr b
      pure (.letE t v b, s!"\"letE\":\{\"body\":{b},\"name\":{n},\"nondep\":{nd},\"type\":{t},\"value\":{v}}")
    | .lit (.natVal k) => copyConstant "Nat".toName; pure (.nat k, s!"\"natVal\":\"{k}\"")
    | .lit (.strVal s) =>
      for n in ["String".toName, "Char.ofNat".toName, "String.ofList".toName, "String.mk".toName, "List.cons".toName] do copyConstant n
      pure (.str s, s!"\"strVal\":{(Json.str s).compress}")
    | .proj n i s =>
      copyConstant n
      let n ← copyName n; let s ← copyExpr s
      pure (.proj n i s, s!"\"proj\":\{\"idx\":{i},\"struct\":{s},\"typeName\":{n}}")
    | _ => throw <| IO.userError "an expression that isn't finished"
  if let some i := (← get).nodes[node]? then
    modify fun c => { c with exprs := c.exprs.insert e i }
    return i
  let i := (← get).nodes.size
  modify fun c => { c with exprs := c.exprs.insert e i, nodes := c.nodes.insert node i }
  copyLine s!"\{\"ie\":{i},{what}}"
  return i

/-- Writes a constant after everything it uses. An inductive type goes with its constructors and recursors. -/
partial def copyConstant (n : Name) : CopyM Unit := do
  if (← get).done.contains n then return
  let find (n : Name) : CopyM (Option ConstantInfo) := return (← get).env.find? n
  let some info ← find n | return
  let first (es : List Expr) : CopyM Unit := for e in es do for u in e.getUsedConstants do copyConstant u
  let finish (n : Name) : CopyM Unit := modify fun c => { c with done := c.done.insert n }
  let names (ns : List Name) : CopyM String := return listed (← ns.mapM copyName)
  let head (v : ConstantVal) : CopyM String := return s!"\"levelParams\":{← names v.levelParams},\"name\":{← copyName v.name},\"type\":{← copyExpr v.type}"
  match info with
  | .axiomInfo v =>
    finish n; first [v.type]
    copyLine s!"\{\"axiom\":\{\"isUnsafe\":{v.isUnsafe},{← head v.toConstantVal}}}"
  | .defnInfo v =>
    finish n; first [v.type, v.value]
    let hints := match v.hints with | .opaque => "\"opaque\"" | .abbrev => "\"abbrev\"" | .regular h => s!"\{\"regular\":{h.toNat}}"
    let safety := match v.safety with | .unsafe => "unsafe" | .safe => "safe" | .partial => "partial"
    let value ← copyExpr v.value
    copyLine s!"\{\"def\":\{\"all\":{← names v.all},\"hints\":{hints},\"safety\":\"{safety}\",\"value\":{value},{← head v.toConstantVal}}}"
  | .thmInfo v =>
    finish n; first [v.type, v.value]
    let value ← copyExpr v.value
    copyLine s!"\{\"thm\":\{\"all\":{← names v.all},\"value\":{value},{← head v.toConstantVal}}}"
  | .opaqueInfo v =>
    finish n; first [v.type, v.value]
    let value ← copyExpr v.value
    copyLine s!"\{\"opaque\":\{\"all\":{← names v.all},\"isUnsafe\":{v.isUnsafe},\"value\":{value},{← head v.toConstantVal}}}"
  | .quotInfo _ =>
    copyConstant "Eq".toName
    for (n, kind) in [("Quot".toName, "type"), ("Quot.mk".toName, "ctor"), ("Quot.lift".toName, "lift"), ("Quot.ind".toName, "ind")] do
      finish n
      if let some (.quotInfo v) ← find n then
        copyLine s!"\{\"quot\":\{\"kind\":\"{kind}\",{← head v.toConstantVal}}}"
  | .ctorInfo v => copyConstant v.induct
  | .recInfo v => for i in v.all do copyConstant i
  | .inductInfo first' =>
    let mut types := #[]
    for i in first'.all do if let some (.inductInfo v) ← find i then types := types.push v
    let mut ctors := #[]
    for t in types do for c in t.ctors do if let some (.ctorInfo v) ← find c then ctors := ctors.push v
    let nested := (List.range first'.numNested).map fun k => (first'.all.headD n).str s!"rec_{k + 1}"
    let mut recs := #[]
    for r in first'.all.map (·.str "rec") ++ nested do if let some (.recInfo v) ← find r then recs := recs.push v
    for t in types do finish t.name
    for c in ctors do finish c.name
    for r in recs do finish r.name
    first ((types.map (·.type)).toList ++ (ctors.map (·.type)).toList ++ (recs.map (·.type)).toList ++ (recs.toList.flatMap (·.rules)).map (·.rhs))
    let typesText ← types.mapM fun v => return s!"\{\"all\":{← names v.all},\"ctors\":{← names v.ctors},\"isRec\":{v.isRec},\"isReflexive\":{v.isReflexive},\"isUnsafe\":{v.isUnsafe},\"numIndices\":{v.numIndices},\"numNested\":{v.numNested},\"numParams\":{v.numParams},{← head v.toConstantVal}}"
    let ctorsText ← ctors.mapM fun v => return s!"\{\"cidx\":{v.cidx},\"induct\":{← copyName v.induct},\"isUnsafe\":{v.isUnsafe},\"numFields\":{v.numFields},\"numParams\":{v.numParams},{← head v.toConstantVal}}"
    let recsText ← recs.mapM fun v => do
      let rules ← v.rules.mapM fun r => return s!"\{\"ctor\":{← copyName r.ctor},\"nfields\":{r.nfields},\"rhs\":{← copyExpr r.rhs}}"
      return s!"\{\"all\":{← names v.all},\"isUnsafe\":{v.isUnsafe},\"k\":{v.k},\"numIndices\":{v.numIndices},\"numMinors\":{v.numMinors},\"numMotives\":{v.numMotives},\"numParams\":{v.numParams},\"rules\":[{",".intercalate rules}],{← head v.toConstantVal}}"
    let all (xs : Array String) := ",".intercalate xs.toList
    copyLine s!"\{\"inductive\":\{\"ctors\":[{all ctorsText}],\"recs\":[{all recsText}],\"types\":[{all typesText}]}}"
end

/-- Writes the theorems and all they rest on, down to the axioms, as a second kernel reads them. -/
def copyFor (env : Kernel.Environment) (theorems : Array Name) (file : System.FilePath) : IO Unit := do
  IO.FS.withFile file .write fun out => do
    let work : CopyM Unit := do
      copyLine s!"\{\"meta\":\{\"exporter\":\{\"name\":\"lean4export\",\"version\":\"3.1.0\"},\"format\":\{\"version\":\"3.1.0\"},\"lean\":\{\"githash\":\"{Lean.githash}\",\"version\":\"{Lean.versionString}\"}}}"
      for t in theorems do copyConstant t
      (← get).out.putStr (← get).line
    discard <| work.run { env, out }

def nameOf (parts : Array Json) : Except String Name :=
  parts.foldlM (init := Name.anonymous) fun n part => do
    let s ← part.getStr?
    if s.isEmpty then throw "an empty name part" else pure (Name.mkStr n s)

def say (ask : Nat) (status : String) (reason : String) (axioms : Array Name := #[]) : IO Unit := do
  IO.println <| "sj-judge " ++ (Json.mkObj [
    ("ask", toJson ask), ("status", toJson status), ("reason", toJson reason),
    ("axioms", toJson (axioms.map toString))]).compress
  (← IO.getStdout).flush

/-- The axioms of Lean's own that a proof may rest on; one that rests on any other fails, so a second kernel never sees it. -/
def standard : Array Name := #["propext".toName, "Classical.choice".toName, "Quot.sound".toName]

structure Ask where
  module : Name
  thm : Name
  states : Option (Name × Name)
  before : Array Name
  uses : Array Name

/-- Every module an ask involves but the proof's own, in the order the kernel gets them. -/
def Ask.earlier (ask : Ask) : Array Name := ask.before ++ (ask.states.map (·.1)).toArray ++ ask.uses

def parseAsk (j : Json) : Except String Ask := do
  let module := (← j.getObjValAs? String "module").toName
  let thm ← nameOf (← j.getObjValAs? (Array Json) "theorem")
  let states ← match j.getObjVal? "states" with
    | .ok s => pure (some ((← s.getObjValAs? String "module").toName, ← nameOf (← s.getObjValAs? (Array Json) "name")))
    | .error _ => pure none
  let modules (key : String) := match j.getObjVal? key with
    | .ok a => do (← a.getArr?).mapM fun m => return (← m.getStr?).toName
    | .error _ => pure #[]
  return { module, thm, states, before := ← modules "before", uses := ← modules "uses" }

/-- Answers every ask about one proof module read beside the same others. -/
unsafe def judge (out : System.FilePath) (asks : Array (Nat × Ask)) (second : Option System.FilePath) : IO Unit := do
  let some (_, first) := asks[0]? | return
  let modules := first.earlier.push first.module
  let all (status why : String) := for (i, _) in asks do say i status why
  let mut told : Array (Name × Told) := #[]
  try for m in modules do told := told.push (m, ← readTold out m)
  catch e => return ← all "unknown" s!"the compiled proof couldn't be loaded: {e}"
  -- The libraries the modules import, from the toolchain and the image, and Init whatever they say.
  let mut libraries := #[.mkSimple "Init"]
  for (_, t) in told do for i in t.imports do
    unless libraries.contains i || modules.contains i do libraries := libraries.push i
  if let some odd := libraries.find? (!plain ·) then
    return ← all "failed" s!"the compiled proof imports {odd}, which isn't a library's name"
  let base? ← (try pure (.ok (← importModules (libraries.map ({ module := · })) {} 0 (loadExts := false)))
    catch e => pure (.error (toString e)) : IO (Except String Environment))
  let base ← match base? with
    | .ok base => pure base
    | .error why => return ← all "unknown" s!"what the compiled proof imports couldn't be loaded: {why}"
  let mut env := base.toKernelEnv
  -- What the kernel holds before the statement's own module, and before the proof's.
  let mut beforeStatement := env
  let mut beforeProof := env
  for (m, t) in told do
    if first.states.any (·.1 == m) then beforeStatement := env
    if m == first.module then beforeProof := env
    match ← (try pure (.ok (← env.replay t.constants)) catch e => pure (.error (toString e)) : IO (Except String Kernel.Environment)) with
    | .ok next => env := next
    | .error why => return ← all "failed" s!"the kernel rejected a declaration: {why}"
  let mut accepted := #[]
  for (i, ask) in asks do
    if (beforeProof.find? ask.thm).isSome then
      say i "failed" s!"{ask.thm} isn't declared in the proof itself"; continue
    let some info := env.find? ask.thm | say i "failed" s!"{ask.thm} isn't in the compiled proof"; continue
    unless info matches .thmInfo _ do say i "failed" s!"{ask.thm} isn't a theorem"; continue
    if let some (_, stmt) := ask.states then
      if (beforeStatement.find? stmt).isSome then
        say i "failed" s!"{stmt} doesn't come from the statement"; continue
      let some s := beforeProof.find? stmt | say i "failed" s!"{stmt} isn't in the statement"; continue
      let expected := mkConst stmt (info.levelParams.map mkLevelParam)
      unless info.type == expected && s.levelParams.length == info.levelParams.length do
        say i "failed" s!"{ask.thm} states something other than the goal"; continue
    let axioms := axiomsOf env ask.thm
    say i "checked" s!"the kernel accepted {ask.thm}" axioms
    if axioms.all standard.contains then accepted := accepted.push (i, ask.thm)
  if let (some dir, some (i, _)) := (second, accepted[0]?) then
    IO.println "sj-copying"
    (← IO.getStdout).flush
    copyFor env (accepted.map (·.2)) (dir / s!"{i}.ndjson")
    copyFor base.toKernelEnv #["Classical.em".toName, "Nat.add_comm".toName, "String.append_empty".toName] (dir / "known.ndjson")
    IO.println <| "sj-second " ++ (toJson (accepted.map (·.1))).compress
    (← IO.getStdout).flush

unsafe def main (args : List String) : IO UInt32 := do
  let [request] := args | IO.eprintln "The judge takes one JSON argument."; return 2
  let some (out, asks) := (do
      let j ← Json.parse request
      let out ← j.getObjValAs? String "out"
      let asks ← (← j.getObjValAs? (Array Json) "asks").mapM parseAsk
      return (out, asks) : Except String _).toOption
    | IO.eprintln "The judge's request isn't what it expects."; return 2
  -- The compiled modules stay off the search path: only the libraries are ever imported.
  initSearchPath (← findSysroot)
  searchPathRef.modify fun (path : List System.FilePath) => path.filter (·.isAbsolute)
  let second := (← IO.getEnv "SJ_SECOND").map System.FilePath.mk
  let mut left := asks.mapIdx fun i ask => (i, ask)
  while h : left.size > 0 do
    let (_, first) := left[0]
    let together := fun ((_, ask) : Nat × Ask) => ask.module == first.module && ask.earlier == first.earlier && ask.states.map (·.1) == first.states.map (·.1)
    judge out (left.filter together) second
    left := left.filter (!together ·)
  return 0
`;
