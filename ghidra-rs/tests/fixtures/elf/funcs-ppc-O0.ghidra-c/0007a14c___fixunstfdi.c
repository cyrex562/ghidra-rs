
u64 __fixunstfdi(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  int iVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int local_14 [5];
  
  uVar4 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
  uVar3 = 0;
  if ((-1 < (int)a) && (uVar5 = (uint)a >> 0x10 & 0x7fff, 0x3ffe < uVar5)) {
    uVar3 = 0xffffffff;
    uVar4 = 0xffffffff;
    if (0xffffffbf < uVar5 - 0x403f) {
      uVar2 = 0x6f - (ulonglong)((uint)a >> 0x10);
      iVar1 = -((uint)((uVar2 & 0xffffffff) >> 3) & 0xc);
      uVar5 = (uint)uVar2 & 0x1f;
      uVar3 = *(uint *)((int)local_14 + iVar1 + 4);
      uVar4 = uVar3 << (0x20 - uVar5 & 0x3f) | *(uint *)((int)local_14 + iVar1 + 8) >> uVar5;
      uVar3 = *(int *)((int)local_14 + iVar1) << (0x20 - uVar5 & 0x3f) | uVar3 >> uVar5;
    }
  }
  return CONCAT44(uVar3,uVar4);
}

