
i32 __fixtfsi(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  int iVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  int local_10 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i32 result@[???] */
  uVar4 = (uint)a >> 0x10 & 0x7fff;
  uVar3 = 0;
  if (0x3ffe < uVar4) {
    if (uVar4 - 0x401e < 0xffffffe1) {
      uVar3 = 0x7fffffff - ((int)a >> 0x1f);
    }
    else {
      uVar2 = 0x6f - (ulonglong)((uint)a >> 0x10);
      iVar1 = -((uint)((uVar2 & 0xffffffff) >> 3) & 0xc);
      uVar3 = (uint)uVar2 & 0x1f;
      uVar3 = *(int *)((int)local_10 + iVar1) << (0x20 - uVar3 & 0x3f) |
              *(uint *)((int)local_10 + iVar1 + 4) >> uVar3;
      if ((int)a < 0) {
        return -uVar3;
      }
    }
  }
  return uVar3;
}

