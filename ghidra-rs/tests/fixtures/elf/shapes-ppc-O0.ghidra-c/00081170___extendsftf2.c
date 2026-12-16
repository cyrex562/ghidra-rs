
/* WARNING: Unknown calling convention */

compiler_rt_f128__struct_0_Abi__struct_1 * __extendsftf2(f32 a)

{
  float fVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined4 in_f1;
  int local_28 [10];
  
  fVar1 = (float)(double)CONCAT44(a,in_f1);
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u128 absResult@[???] */
  if ((((ulonglong)(uint)fVar1 & 0x7fffffff) - 0x800000 & 0xffffffff) >> 0x18 < 0x7f) {
    uVar4 = ((uint)fVar1 >> 7 & 0xffffff) + 0x3f800000;
  }
  else if (((uint)fVar1 >> 0x17 & 0xff) < 0xff) {
    if (ABS(fVar1) == 0.0) {
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      uVar2 = LZCOUNT((int)((ulonglong)(uint)fVar1 & 0x7fffffff)) + 0x38U & 0x3f;
      uVar5 = uVar2 + 0x59;
      uVar3 = (uint)(uVar5 >> 3) & 0xc;
      uVar4 = (uint)uVar5 & 0x1f;
      uVar4 = (*(int *)((int)local_28 + uVar3) << uVar4 |
              *(uint *)((int)local_28 + uVar3 + 4) >> (0x20 - uVar4 & 0x3f)) ^ 0x10000 |
              (uint)((0x3f81 - uVar2 & 0xffffffff) << 0x10);
    }
  }
  else {
    uVar4 = (uint)fVar1 >> 7 & 0xffffff | 0x7fff0000;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         (uVar4 | (uint)(float)(double)CONCAT44(a,in_f1) & 0x80000000);
}

