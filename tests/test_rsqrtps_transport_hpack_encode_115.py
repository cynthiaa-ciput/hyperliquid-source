import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import transport_hpack_encode_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr+i,0) for i in range(count))
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute rsqrtps/rcpps/rsqrtss/rcpss (0F 52/53, F3 0F 52/53) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem(); m.xmm=[0]*16
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_rsqrtps(self):
        import struct
        def f(v): return struct.unpack("<I", struct.pack("<f", v))[0]
        m=self.machine(); m.xmm=[0]*16
        m.xmm[1]=f(4.0)|f(16.0)<<32|f(1.0)<<64|f(0.25)<<96
        ins=self.dec(bytes([0x0F,0x52,0xC1])); self.assertEqual(ins.op,"rsqrtps"); self.assertEqual(ins.size,3)
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0],f(0.5)|f(0.25)<<32|f(1.0)<<64|f(2.0)<<96)
        ins=self.dec(bytes([0x0F,0x53,0xC1])); m.step(ins)
        self.assertEqual(m.xmm[0],f(0.25)|f(0.0625)<<32|f(1.0)<<64|f(4.0)<<96)
        m.xmm[0]=0xDEADBEEF00000000; m.xmm[1]=f(4.0)
        ins=self.dec(bytes([0xF3,0x0F,0x53,0xC1])); self.assertEqual(ins.op,"rcpss"); m.step(ins)
        self.assertEqual(m.xmm[0],0xDEADBEEF00000000|f(0.25))
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
