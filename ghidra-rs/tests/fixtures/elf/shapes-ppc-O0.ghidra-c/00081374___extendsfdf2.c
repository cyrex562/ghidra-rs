
/* WARNING: Unknown calling convention */

f64 __extendsfdf2(f32 a)

{
  float fVar1;
  int iVar2;
  uint uVar3;
  undefined4 in_f1;
  
  fVar1 = (float)(double)CONCAT44(a,in_f1);
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u64 dstMinNormal@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u64 result@[???] */
  if ((((ulonglong)(uint)fVar1 & 0x7fffffff) - 0x800000 & 0xffffffff) >> 0x18 < 0x7f) {
    uVar3 = ((uint)fVar1 >> 3 & 0xfffffff) + 0x38000000;
  }
  else if (((uint)fVar1 >> 0x17 & 0xff) < 0xff) {
    if (ABS(fVar1) == 0.0) {
      uVar3 = 0;
    }
    else {
      uVar3 = (uint)((ulonglong)(uint)fVar1 & 0x7fffffff);
                    /* Unresolved local var: u32 resultExponent@[???] */
      iVar2 = (int)LZCOUNT(uVar3);
      uVar3 = (uint)((0x381 - (LZCOUNT(uVar3) + 0x38U & 0x3f) & 0xffffffff) << 0x14) |
              (uVar3 >> (0xbU - iVar2 & 0x3f) | uVar3 << (iVar2 - 0xbU & 0x3f)) ^ 0x100000;
    }
  }
  else {
    uVar3 = (uint)fVar1 >> 3 & 0xfffffff | 0x7ff00000;
  }
  return (f64)CONCAT44(uVar3 | (uint)(float)(double)CONCAT44(a,in_f1) & 0x80000000,uVar3);
}

