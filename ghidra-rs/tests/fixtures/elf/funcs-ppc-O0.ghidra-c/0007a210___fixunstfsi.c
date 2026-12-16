
u32 __fixunstfsi(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  int iVar1;
  ulonglong uVar2;
  u32 uVar3;
  uint uVar4;
  int local_10 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 result@[???] */
  uVar3 = 0;
  if (((-1 < (int)a) && (uVar4 = (uint)a >> 0x10 & 0x7fff, 0x3ffe < uVar4)) &&
     (uVar3 = 0xffffffff, 0xffffffdf < uVar4 - 0x401f)) {
    uVar2 = 0x6f - (ulonglong)((uint)a >> 0x10);
    iVar1 = -((uint)((uVar2 & 0xffffffff) >> 3) & 0xc);
    uVar4 = (uint)uVar2 & 0x1f;
    uVar3 = *(int *)((int)local_10 + iVar1) << (0x20 - uVar4 & 0x3f) |
            *(uint *)((int)local_10 + iVar1 + 4) >> uVar4;
  }
  return uVar3;
}

