import os

import ida_auto
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_segment
import idautils
import idc

ida_auto.auto_wait()

OUT = r"D:\github\FlowLens\docs\reverse-engineering\_raw_mcp"
os.makedirs(OUT, exist_ok=True)


def w(name, lines):
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# segments
segs = []
for ea in idautils.Segments():
    s = ida_segment.getseg(ea)
    segs.append("%s\t%x\t%x" % (ida_segment.get_segm_name(s), s.start_ea, s.end_ea))
w("segments.txt", segs)

# functions
funcs = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    funcs.append("%x\t%x\t%s" % (ea, (f.end_ea - f.start_ea) if f else 0, idc.get_func_name(ea)))
w("functions.txt", funcs)

# strings
strs = []
for s in idautils.Strings():
    raw = idc.get_strlit_contents(s.ea, s.length, s.strtype) or b""
    t = (raw.decode("utf-8", "replace")
         .replace("\n", "\\n")
         .replace("\r", "\\r")
         .replace("\t", "\\t"))
    strs.append("%x\t%d\t%s" % (s.ea, s.length, t[:400]))
w("strings.txt", strs)

# imports
imps = []
qty = ida_nalt.get_import_module_qty()
for i in range(qty):
    mod = ida_nalt.get_import_module_name(i) or "?"

    def cb(ea, name, ordinal):
        imps.append("%x\t%s\t%s" % (ea, mod, name or ("ord_%d" % ordinal)))
        return True

    ida_nalt.enum_import_names(i, cb)
w("imports.txt", imps)

# call graph
edges = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    if not f:
        continue
    seen = set()
    for insn in idautils.Heads(f.start_ea, f.end_ea):
        for x in idautils.CodeRefsFrom(insn, 0):
            t = ida_funcs.get_func(x)
            if t and t.start_ea != f.start_ea and t.start_ea not in seen:
                seen.add(t.start_ea)
                edges.append("%x\t%x" % (f.start_ea, t.start_ea))
w("call_edges.txt", edges)

# string xrefs
sx = []
for s in idautils.Strings():
    for x in idautils.XrefsTo(s.ea):
        f = ida_funcs.get_func(x.frm)
        sx.append("%x\t%x\t%x" % (s.ea, x.frm, f.start_ea if f else 0))
w("string_xrefs.txt", sx)

# decompile functions (largest first, cap 400)
dec_dir = os.path.join(OUT, "decomp")
os.makedirs(dec_dir, exist_ok=True)
targets = []
for ea in idautils.Functions():
    f = ida_funcs.get_func(ea)
    if f and (f.end_ea - f.start_ea) >= 0x30:
        targets.append((ea, f))
targets.sort(key=lambda t: t[1].end_ea - t[1].start_ea, reverse=True)

ok = 0
fail = []
for ea, f in targets[:400]:
    try:
        cf = ida_hexrays.decompile(ea)
        with open(os.path.join(dec_dir, "%x.c" % ea), "w", encoding="utf-8") as fh:
            fh.write(str(cf))
        ok += 1
    except Exception as e:
        fail.append("%x %s" % (ea, e))

print("MCP EXPORT DONE funcs=%d strings=%d imports=%d decomp=%d fail=%d"
      % (len(funcs), len(strs), len(imps), ok, len(fail)))
for x in fail[:20]:
    print("FAIL", x)
