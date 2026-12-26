import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute push/pop GS (0F A8/0F A9) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        m.push=lambda v,width=8: (m.regs.__setitem__(4,(m.regs[4]-width)&((1<<64)-1)), m.memory.write(m.regs[4],width,v))
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_pushpopgs(self):
        ins=self.dec(bytes([0x0F,0xA8])); self.assertEqual(ins.op,"pushgs"); self.assertEqual(ins.size,2)
        m=self.machine(); m.regs[4]=0x4000; m.gs=0x1234
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(m.regs[4],0x3FF8); self.assertEqual(m.memory.read(0x3FF8,8),0x1234)
        ins=self.dec(bytes([0x0F,0xA9])); self.assertEqual(ins.op,"popgs")
        m.gs=0; m.step(ins); self.assertEqual(m.regs[4],0x4000); self.assertEqual(m.gs,0x1234)
        word=self.dec(bytes([0x66,0x0F,0xA8])); self.assertEqual((word.op,word.size,word.width),("pushgs",3,2))
        m.step(word); self.assertEqual(m.regs[4],0x3FFE); self.assertEqual(m.memory.read(0x3FFE,2),0x1234)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
