import { describe, expect, it } from "vitest";
import { PARENT_MODULE, premiseModule, proofSource, STATEMENT_MODULE, statementModules, usedModule, usedSource } from "./goal-check";

const imports = (source: string) => source.split("\n").filter((line) => line.startsWith("import "));

describe("the modules a goal check compiles before the proof", () => {
  it("are the statement alone for a proof that assumes nothing", () => {
    const modules = statementModules({ imports: ["Mathlib"], contexts: ["def two : Nat := 2"], statement: "two = 2", proves: "goal" });
    expect(modules.map((module) => module.module)).toEqual([STATEMENT_MODULE]);
    expect(modules[0].source).toContain("def two : Nat := 2");
  });

  it("put each statement on its own chain, and compile a context the chains share once", () => {
    const modules = statementModules({
      imports: ["Mathlib"],
      contexts: ["def two : Nat := 2", "def four : Nat := 4"],
      statement: "two + two = four",
      proves: "goal",
      premises: [
        // A smaller goal of the goal, on its chain, and a lemma from another branch.
        { goal: "goal:under", contexts: ["def two : Nat := 2", "def four : Nat := 4", "def eight : Nat := 8"], statement: "four + four = eight" },
        { goal: "goal:elsewhere", contexts: ["def two : Nat := 2", "def six : Nat := 6"], statement: "two + four = six" },
      ],
    });
    const byName = new Map(modules.map((module) => [module.module, module]));
    // The root's context, the goal's, the smaller goal's, and the other branch's: four, each once.
    const contexts = modules.filter((module) => module.holds === "context");
    expect(contexts.map((module) => module.source.split("\n").find((line) => line.startsWith("def")))).toEqual([
      "def two : Nat := 2",
      "def four : Nat := 4",
      "def eight : Nat := 8",
      "def six : Nat := 6",
    ]);
    // The first imports the swarm's imports; each after it, the context above it.
    expect(imports(contexts[0].source)).toEqual(["import Mathlib"]);
    expect(imports(contexts[1].source)).toEqual([`import ${contexts[0].module}`]);
    expect(imports(contexts[2].source)).toEqual([`import ${contexts[1].module}`]);
    expect(imports(contexts[3].source)).toEqual([`import ${contexts[0].module}`]);
    expect(imports(byName.get(PARENT_MODULE)!.source)).toEqual([`import ${contexts[1].module}`]);
    expect(imports(byName.get(premiseModule(0))!.source)).toEqual([`import ${contexts[2].module}`]);
    expect(imports(byName.get(premiseModule(1))!.source)).toEqual([`import ${contexts[3].module}`]);
    // The statement joins them, last, naming constants only.
    expect(modules.at(-1)!.module).toBe(STATEMENT_MODULE);
    expect(imports(modules.at(-1)!.source)).toEqual([`import ${PARENT_MODULE}`, `import ${premiseModule(0)}`, `import ${premiseModule(1)}`]);
    expect(modules.at(-1)!.source).toContain("SJGoal.premise1 → SJGoal.premise2 → SJGoal.parent");
  });

  it("start a goal with no contexts from the swarm's imports", () => {
    const modules = statementModules({ imports: [], contexts: [], statement: "True", proves: "negation", premises: [{ goal: "goal:a", contexts: [], statement: "False" }] });
    expect(modules.map((module) => module.holds)).toEqual(["parent", "premise", "statement"]);
    expect(modules.at(-1)!.source).toContain("SJGoal.premise1 → ¬ SJGoal.parent");
  });
});

describe("the shared files a proof uses", () => {
  const uses = [
    { digest: "sha256:a", file: "theorem first : True := trivial" },
    { digest: "sha256:b", file: "theorem second : True := first\n" },
  ];

  it("are each a module after the statement, seeing the files before it", () => {
    expect(usedSource(uses, 0)).toBe(`import ${STATEMENT_MODULE}\ntheorem first : True := trivial\n`);
    expect(usedSource(uses, 1)).toBe(`import ${STATEMENT_MODULE}\nimport ${usedModule(0)}\ntheorem second : True := first\n`);
  });

  it("come before the proof, which imports them all and nothing else", () => {
    const source = proofSource({ file: "theorem main : True := second", theorem: "main", uses });
    expect(imports(source)).toEqual([`import ${STATEMENT_MODULE}`, `import ${usedModule(0)}`, `import ${usedModule(1)}`]);
    expect(source.endsWith("theorem main : True := second\n\ntheorem SJGoal.check : SJGoal.stmt := main\n")).toBe(true);
    // A proof that uses none is compiled as it always was.
    expect(proofSource({ file: "theorem main : True := trivial\n", theorem: "main" })).toBe(`import ${STATEMENT_MODULE}\ntheorem main : True := trivial\n\ntheorem SJGoal.check : SJGoal.stmt := main\n`);
  });

  it("never change the modules the statement is compiled from", () => {
    const input = { imports: [], contexts: ["def two : Nat := 2"], statement: "two = 2", proves: "goal" as const };
    expect(statementModules({ ...input, uses } as typeof input)).toEqual(statementModules(input));
  });
});
