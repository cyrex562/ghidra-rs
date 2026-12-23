
/* WARNING: Unknown calling convention */

f128 __extenddftf2(f64 a)

{
  uint uVar1;
  undefined1 auVar2 [16];
  bool bVar3;
  f64 fVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  
                    /* Unresolved local var: u64 sign@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u128 result@[???] */
  fVar4 = (f64)ABS((double)a);
  if ((long)fVar4 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
    uVar6 = (long)a << 0x3c;
    uVar5 = ((ulong)fVar4 >> 4) + 0x3c00000000000000;
  }
  else if ((ulong)fVar4 >> 0x34 < 0x7ff) {
    if (fVar4 == 0.0) {
      uVar6 = 0;
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar1 = (int)LZCOUNT(fVar4) + 0x31;
      bVar3 = (uVar1 & 0x40) == 0;
      uVar7 = (long)fVar4 << ((ulong)uVar1 & 0x3f);
      uVar5 = uVar7;
      if (bVar3) {
        uVar5 = ((ulong)fVar4 >> 1) >> ((ulong)~uVar1 & 0x3f);
      }
      uVar5 = uVar5 ^ 0x1000000000000 |
              (ulong)(0x3c01 - ((int)LZCOUNT(fVar4) + 0x75U & 0x7f)) << 0x30;
      uVar6 = 0;
      if (bVar3) {
        uVar6 = uVar7;
      }
    }
  }
  else {
    uVar6 = (long)a << 0x3c;
    uVar5 = (ulong)fVar4 >> 4 | 0x7fff000000000000;
  }
  auVar2._8_8_ = uVar5 | (ulong)a & 0x8000000000000000;
  auVar2._0_8_ = uVar6;
  return (f128)auVar2;
}

