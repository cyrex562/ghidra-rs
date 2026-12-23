
f64 frexp(f64 x,c_int *e)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [16];
  ulong uVar3;
  ulong uVar4;
  c_int cVar5;
  byte in_cr0;
  undefined8 in_vs1;
  
  auVar1._0_8_ = x;
  auVar1._8_8_ = in_vs1;
  auVar2._0_8_ = x;
  auVar2._8_8_ = in_vs1;
                    /* Unresolved local var: math.frexp.Frexp(f64) r@[???] */
  xscmpudpOp(in_cr0,auVar1,auVar2);
  if ((bool)(in_cr0 & 1)) {
    *e = 0;
    return x;
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  cVar5 = 0;
  uVar3 = (ulong)x >> 0x34 & 0x7ff;
  if (uVar3 != 0x7ff) {
    if (uVar3 != 0) {
      *e = ((uint)((ulong)x >> 0x34) & 0x7ff) - 0x3fe;
      return (f64)((ulong)x & 0x800fffffffffffff | 0x3fe0000000000000);
    }
    if (((ulong)x & 0xfffffffffffff) != 0) {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
      uVar4 = LZCOUNT((long)x << 0xc);
      cVar5 = -0x3fe - (int)uVar4;
                    /* Unresolved local var: bool is_shl@[???] */
      uVar3 = 0;
      if ((uVar4 & 0x3f) < 0x33) {
        uVar3 = (long)x << (uVar4 + 1 & 0x3f) & 0xfffffffffffff;
      }
      x = (f64)((ulong)x & 0x8000000000000000 | uVar3 | 0x3fe0000000000000);
    }
  }
  *e = cVar5;
  return x;
}

