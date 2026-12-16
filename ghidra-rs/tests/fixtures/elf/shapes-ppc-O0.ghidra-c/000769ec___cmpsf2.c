
/* WARNING: Removing unreachable block (ram,0x00076ac4) */
/* WARNING: Removing unreachable block (ram,0x00076a84) */
/* WARNING: Removing unreachable block (ram,0x00076aac) */
/* WARNING: Removing unreachable block (ram,0x00076aa8) */
/* WARNING: Unknown calling convention */

compiler_rt_comparef_Order __cmpsf2(f32 a,f32 b)

{
  float fVar1;
  float fVar2;
  compiler_rt_comparef_Order *pcVar3;
  undefined4 in_f1;
  undefined4 in_f2;
  
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  pcVar3 = &__anon_939538868;
                    /* Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u32 signBit@[???]
                       Unresolved local var: u32 absMask@[???]
                       Unresolved local var: f32 infT@[???]
                       Unresolved local var: u32 infRep@[???]
                       Unresolved local var: i32 aInt@[???]
                       Unresolved local var: i32 bInt@[???] */
  fVar2 = (float)(double)CONCAT44(b,in_f2);
  if (((uint)ABS(fVar1) < 0x7f800001) && ((uint)ABS(fVar2) < 0x7f800001)) {
    if (ABS(fVar2) != 0.0 || ABS(fVar1) != 0.0) {
      if ((int)fVar1 < (int)fVar2) {
        pcVar3 = &__anon_939538872;
        goto LAB_00076a74;
      }
      if ((int)fVar2 < (int)fVar1) {
        pcVar3 = &__anon_939538873;
        goto LAB_00076a74;
      }
    }
    pcVar3 = &__anon_939538870;
  }
  if ((pcVar3[1] & 0x1000000) == eq) {
    return gt;
  }
LAB_00076a74:
  return *pcVar3;
}

