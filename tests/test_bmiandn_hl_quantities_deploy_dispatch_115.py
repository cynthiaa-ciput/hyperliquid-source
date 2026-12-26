import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target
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
    """decode and execute andn/bzhi/pdep/pext (VEX 0F38 F5) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_bmiandn(self):
        m=self.machine()
        # C4 E2 68 F5 C3: VEX.66.0F38, vvvv inverted 1101 -> src1=rcx(1)? use regs[1]
        m.regs[1]=0xFF00; m.regs[3]=0xFFFF
        ins=self.dec(bytes([0xC4,0xE2,0x71,0xF5,0xC3])); self.assertEqual(ins.op,"andn")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[0],0x00FF)
        m.regs[1]=8; m.regs[3]=0xFFFF
        ins=self.dec(bytes([0xC4,0xE2,0x70,0xF5,0xC3])); self.assertEqual(ins.op,"bzhi"); m.step(ins)
        self.assertEqual(m.regs[0],0xFF)
        m.regs[1]=0xF0F0; m.regs[3]=0xAB
        ins=self.dec(bytes([0xC4,0xE2,0x73,0xF5,0xC3])); self.assertEqual(ins.op,"pdep"); m.step(ins)
        self.assertEqual(m.regs[0],0xA0B0)
        m.regs[1]=0xF0F0; m.regs[3]=0xA0B0
        ins=self.dec(bytes([0xC4,0xE2,0x72,0xF5,0xC3])); self.assertEqual(ins.op,"pext"); m.step(ins)
        self.assertEqual(m.regs[0],0xAB)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
