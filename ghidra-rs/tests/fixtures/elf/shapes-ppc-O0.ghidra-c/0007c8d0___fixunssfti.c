
/* WARNING: Unknown calling convention */

u128 * __fixunssfti(f32 a)

{
  float fVar1;
  uint uVar2;
  u128 *puVar4;
  ulonglong uVar3;
  uint uVar5;
  undefined4 in_f1;
  int local_28 [10];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u128 result@[???] */
  fVar1 = (float)(double)CONCAT44(a,in_f1);
  puVar4 = (u128 *)0x0;
  if ((int)fVar1 < 0) {
    return (u128 *)0x0;
  }
  uVar5 = (uint)fVar1 >> 0x17 & 0xff;
  if (0x7e < uVar5) {
    if (uVar5 != 0xff) {
      if (uVar5 < 0x96) {
        return (u128 *)0x0;
      }
      uVar3 = (ulonglong)((uint)fVar1 >> 0x17) + 0x6a;
      uVar5 = (uint)uVar3 & 0x1f;
      uVar2 = (uint)(uVar3 >> 3) & 0xc;
      return (u128 *)(*(int *)((int)local_28 + uVar2) << uVar5 |
                     *(uint *)((int)local_28 + uVar2 + 4) >> (0x20 - uVar5 & 0x3f));
    }
    puVar4 = (u128 *)0xffffffff;
  }
  return puVar4;
}

