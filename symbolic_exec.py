#!/usr/bin/env python3
"""symbolic_exec - Symbolic execution engine for simple programs."""
import sys, json, re
from dataclasses import dataclass, field
from typing import Any

@dataclass
class SymVar:
    name: str
    def __repr__(self): return f"Sym({self.name})"

@dataclass
class SymExpr:
    op: str; left: Any; right: Any = None
    def __repr__(self):
        if self.right is None: return f"({self.op} {self.left})"
        return f"({self.left} {self.op} {self.right})"

@dataclass
class PathState:
    vars: dict = field(default_factory=dict)
    constraints: list = field(default_factory=list)
    path: list = field(default_factory=list)

class SymbolicExecutor:
    def __init__(self):
        self.paths = []
        self.errors = []
    
    def eval_expr(self, expr, state):
        if isinstance(expr, (int, float)): return expr
        if isinstance(expr, str):
            if expr in state.vars: return state.vars[expr]
            try: return int(expr)
            except: return SymVar(expr)
        return expr
    
    def execute(self, program, initial_syms=None):
        state = PathState()
        if initial_syms:
            for name in initial_syms:
                state.vars[name] = SymVar(name)
        lines = [l.strip() for l in program.strip().split("\n") if l.strip() and not l.strip().startswith("#")]
        self._exec_block(lines, 0, state)
        return self.paths
    
    def _exec_block(self, lines, pc, state):
        while pc < len(lines):
            line = lines[pc]
            if line.startswith("if "):
                cond = line[3:].rstrip(":")
                true_state = PathState(dict(state.vars), list(state.constraints) + [cond], list(state.path) + [f"if {cond}"])
                false_state = PathState(dict(state.vars), list(state.constraints) + [f"not ({cond})"], list(state.path) + [f"else {cond}"])
                # Find else/end
                depth = 1; epc = pc + 1
                else_pc = None
                while epc < len(lines) and depth > 0:
                    if lines[epc].startswith("if "): depth += 1
                    elif lines[epc] == "else:" and depth == 1: else_pc = epc
                    elif lines[epc] == "end": depth -= 1
                    epc += 1
                # Execute branches
                self._exec_block(lines, pc + 1, true_state)
                if else_pc:
                    self._exec_block(lines, else_pc + 1, false_state)
                else:
                    self.paths.append(false_state)
                return
            elif line.startswith("assert "):
                cond = line[7:]
                state.path.append(f"assert {cond}")
                state.constraints.append(cond)
            elif line in ("else:", "end"):
                self.paths.append(state)
                return
            elif "=" in line:
                parts = line.split("=", 1)
                var = parts[0].strip()
                val = parts[1].strip()
                tokens = val.split()
                if len(tokens) == 3:
                    l = self.eval_expr(tokens[0], state)
                    r = self.eval_expr(tokens[2], state)
                    state.vars[var] = SymExpr(tokens[1], l, r)
                else:
                    state.vars[var] = self.eval_expr(val, state)
                state.path.append(f"{var} = {val}")
            elif line.startswith("error"):
                state.path.append(f"ERROR: {line}")
                self.errors.append({"path": list(state.path), "constraints": list(state.constraints)})
                return
            pc += 1
        self.paths.append(state)
    
    def report(self):
        results = []
        for i, p in enumerate(self.paths):
            results.append({"path_id": i, "steps": p.path, "constraints": p.constraints,
                           "vars": {k: str(v) for k, v in p.vars.items()}})
        return {"paths": results, "errors": [{"constraints": e["constraints"], "path": e["path"]} for e in self.errors]}

def main():
    if len(sys.argv) < 2:
        prog = "x = a + b\nif x > 0:\ny = x * 2\nelse:\ny = 0 - x\nend"
        se = SymbolicExecutor()
        se.execute(prog, ["a", "b"])
        print(json.dumps(se.report(), indent=2))
        return
    with open(sys.argv[1]) as f:
        prog = f.read()
    syms = sys.argv[2:] if len(sys.argv) > 2 else []
    se = SymbolicExecutor()
    se.execute(prog, syms)
    print(json.dumps(se.report(), indent=2))

if __name__ == "__main__":
    main()
