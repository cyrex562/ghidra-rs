
/* WARNING: Unknown calling convention */

f64 __extendsfdf2(f32 a)

{
  f32 fVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u64 result@[???] */
  fVar1 = (f32)ABS((float)a);
  if ((int)fVar1 - 0x800000U >> 0x18 < 0x7f) {
    uVar4 = ((uint)fVar1 >> 3) + 0x38000000;
    uVar2 = (int)a << 0x1d;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    if (fVar1 == 0.0) {
      uVar2 = 0;
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar5 = LZCOUNT(fVar1) + 0x15;
      uVar3 = (int)fVar1 << (uVar5 & 0x1f);
      uVar2 = uVar3;
      uVar4 = ((uint)fVar1 >> 1) >> ((uVar5 ^ 0x1f) & 0x1f);
      if ((uVar5 & 0x20) != 0) {
        uVar2 = 0;
        uVar4 = uVar3;
      }
      uVar4 = (0x381 - (LZCOUNT(fVar1) + 0x38U & 0x3f)) * 0x100000 | uVar4 ^ 0x100000;
    }
  }
  else {
    uVar4 = (uint)fVar1 >> 3 | 0x7ff00000;
    uVar2 = (int)a << 0x1d;
  }
  return (f64)CONCAT44(uVar4 | (uint)a & 0x80000000,uVar2);
}

