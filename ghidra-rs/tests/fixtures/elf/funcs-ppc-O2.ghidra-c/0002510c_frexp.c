
f64 frexp(f64 x,c_int *e)

{
  undefined4 in__r4;
  ulonglong uVar1;
  c_int cVar2;
  uint uVar3;
  uint uVar4;
  double in_f1;
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: math.frexp.Frexp(f64) r@[???] */
  if (NAN(in_f1)) {
    *e = 0;
    return (f64)CONCAT44(e,in__r4);
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  local_10 = (uint)((ulonglong)in_f1 >> 0x20);
  uStack_c = SUB84(in_f1,0);
  uVar3 = local_10 >> 0x14 & 0x7ff;
  if (uVar3 != 0x7ff) {
    if (uVar3 != 0) {
      uVar3 = local_10 >> 0x14;
      local_10 = local_10 & 0x800fffff | 0x3fe00000;
      cVar2 = (uVar3 & 0x7ff) - 0x3fe;
      goto LAB_000251fc;
    }
    if (((ulonglong)in_f1 & 0xffffffff) != 0 || ((ulonglong)in_f1 & 0xfffff00000000) != 0) {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
      uVar3 = local_10 << 0xc | uStack_c >> 0x14;
      if (uVar3 == 0) {
        uVar1 = LZCOUNT(uStack_c << 0xc) + 0x20;
      }
      else {
        uVar1 = LZCOUNT(uVar3);
      }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
      uVar4 = (int)uVar1 + 1U & 0x3f;
      uVar3 = 0;
      if ((uVar1 & 0x3f) < 0x33) {
        uVar3 = (local_10 << uVar4 | uStack_c >> (0x20 - uVar4 & 0x3f) |
                uStack_c << (uVar4 - 0x20 & 0x3f)) & 0xfffff;
      }
      local_10 = uVar3 | local_10 & 0x80000000 | 0x3fe00000;
      cVar2 = -0x3fe - (int)uVar1;
      goto LAB_000251fc;
    }
  }
  cVar2 = 0;
LAB_000251fc:
  *e = cVar2;
  return (f64)CONCAT44(e,local_10);
}

