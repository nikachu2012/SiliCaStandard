import ctypes,sys,os
lib=ctypes.CDLL('/Applications/KiCad/KiCad.app/Contents/PlugIns/sim/libngspice.dylib')
PF=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p)
SF=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p)
EF=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_int,ctypes.c_bool,ctypes.c_bool,ctypes.c_int,ctypes.c_void_p)
out=[]
def pf(s,i,p):
    s=s.decode(errors='replace')
    if 'rror' in s or 'arning' in s: out.append(s)
    return 0
_pf=PF(pf);_sf=SF(lambda s,i,p:0);_ef=EF(lambda a,b,c,d,e:0)
lib.ngSpice_Init(_pf,_sf,_ef,None,None,None,None)
def cmd(c): return lib.ngSpice_Command(c.encode())
def run(cir,vecs,outfile):
    f=outfile+'.cir'; open(f,'w').write(cir)
    cmd('source '+f); cmd('run'); cmd(f'wrdata {outfile} '+' '.join(vecs)); cmd('destroy all'); cmd('remcirc')
    if out: print('\n'.join(out[:8])); out.clear()
