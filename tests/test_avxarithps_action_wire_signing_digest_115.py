import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as target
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
    """decode and execute vaddps/vmulps/vsubps/vminps/vdivps/vmaxps (VEX.128 0F 58/59/5C/5D/5E/5F) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_avxarithps(self):
        import struct
        def f(v): return struct.unpack("<I", struct.pack("<f", v))[0]
        m=self.machine(); m.xmm=[0]*16
        m.xmm[1]=f(1.0)|f(2.0)<<32; m.xmm[2]=f(10.0)|f(20.0)<<32
        ins=self.dec(bytes([0xC5,0xF0,0x58,0xC2])); self.assertEqual(ins.op,"vaddps")
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.xmm[0]&((1<<64)-1),f(11.0)|f(22.0)<<32)
        ins=self.dec(bytes([0xC5,0xF0,0x5C,0xC2])); self.assertEqual(ins.op,"vsubps"); m.step(ins)
        self.assertEqual(m.xmm[0]&((1<<64)-1),f(-9.0)|f(-18.0)<<32)
        ins=self.dec(bytes([0xC5,0xF0,0x5F,0xC2])); self.assertEqual(ins.op,"vmaxps"); m.step(ins)
        self.assertEqual(m.xmm[0]&((1<<64)-1),f(10.0)|f(20.0)<<32)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
