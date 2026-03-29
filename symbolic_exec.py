#!/usr/bin/env python3
"""symbolic_exec - Symbolic execution engine with path constraints."""
import argparse

class SymVar:
    def __init__(s,n): s.name=n
    def __repr__(s): return s.name
class SymConst:
    def __init__(s,v): s.value=v
    def __repr__(s): return str(s.value)
class SymBinOp:
    def __init__(s,o,l,r): s.op,s.left,s.right=o,l,r
    def __repr__(s): return f"({s.left} {s.op} {s.right})"

class SymState:
    def __init__(s): s.vars={};s.constraints=[];s.path=[]
    def copy(s):
        ns=SymState();ns.vars=dict(s.vars);ns.constraints=list(s.constraints);ns.path=list(s.path);return ns

class SymExecutor:
    def __init__(s): s.paths=[]
    def execute(s,program,inputs):
        state=SymState()
        for v in inputs: state.vars[v]=SymVar(v)
        s._run(program,state,0)
    def _run(s,prog,state,pc):
        if pc>=len(prog): s.paths.append(state);return
        inst=prog[pc]
        if inst[0]=="assign":
            _,dest,op,a,b=inst
            va=state.vars.get(a,SymVar(a)) if isinstance(a,str) else SymConst(a)
            vb=state.vars.get(b,SymVar(b)) if isinstance(b,str) else SymConst(b)
            state.vars[dest]=SymBinOp(op,va,vb)
            s._run(prog,state,pc+1)
        elif inst[0]=="if":
            _,var,tpc,fpc=inst
            cond=state.vars.get(var,SymVar(var))
            ts=state.copy();ts.constraints.append(f"{cond} > 0");ts.path.append("TRUE")
            s._run(prog,ts,tpc)
            fs=state.copy();fs.constraints.append(f"NOT({cond} > 0)");fs.path.append("FALSE")
            s._run(prog,fs,fpc)
        elif inst[0]=="return":
            val=state.vars.get(inst[1],SymVar(inst[1]))
            state.path.append(f"return {val}");s.paths.append(state)

def main():
    p=argparse.ArgumentParser(description="Symbolic execution");args=p.parse_args()
    prog=[
        ("assign","y","+","x",1),
        ("assign","z","*","y",2),
        ("if","x",3,5),
        ("assign","r","+","z",10),
        ("return","r"),
        ("assign","r","-","z",5),
        ("return","r"),
    ]
    exe=SymExecutor()
    exe.execute(prog,["x"])
    print("Symbolic Execution:\n")
    for i,path in enumerate(exe.paths):
        print(f"  Path {i+1}: {' -> '.join(path.path)}")
        print(f"    Constraints: {path.constraints}")
        print(f"    Vars: {dict((k,str(v)) for k,v in path.vars.items())}\n")

if __name__=="__main__":
    main()
