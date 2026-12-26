import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bridge_eth_event_wire_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute bts/btr/btc imm8 (0F BA /5-/7) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_btimm(self):
        m=self.machine(); m.regs[3]=0b1010
        ins=self.dec(bytes([0x0F,0xBA,0xEB,2])); self.assertEqual(ins.op,"btsimm"); self.assertEqual(ins.size,4)
        m.step(ins); self.assertFalse(m.cf); self.assertEqual(m.regs[3],0b1110)
        ins=self.dec(bytes([0x0F,0xBA,0xF3,1])); self.assertEqual(ins.op,"btrimm")
        m.step(ins); self.assertTrue(m.cf); self.assertEqual(m.regs[3],0b1100)
        ins=self.dec(bytes([0x0F,0xBA,0xFB,2])); self.assertEqual(ins.op,"btcimm")
        m.step(ins); self.assertTrue(m.cf); self.assertEqual(m.regs[3],0b1000)
        mem=self.dec(bytes([0x0F,0xBA,0x3B,13])); m.regs[3]=0x5000; m.memory.write(0x5001,1,0x20)
        m.step(mem); self.assertTrue(m.cf); self.assertEqual(m.memory.read(0x5001,1),0)
        bt=self.dec(bytes([0x0F,0xBA,0xE3,3])); self.assertEqual(bt.op,"bt")
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
