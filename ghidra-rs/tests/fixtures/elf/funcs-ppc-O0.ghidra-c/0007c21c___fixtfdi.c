
i64 __fixtfdi(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  int iVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int local_14 [5];
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  uVar5 = (uint)a >> 0x10 & 0x7fff;
  uVar6 = 0;
  uVar4 = 0;
  if (0x3ffe < uVar5) {
    if (uVar5 - 0x403e < 0xffffffc1) {
      uVar4 = 0xffffffff;
      uVar5 = 0;
      uVar6 = 0x7fffffff;
      uVar2 = 0x80000000;
    }
    else {
      uVar3 = 0x6f - (ulonglong)((uint)a >> 0x10);
      iVar1 = -((uint)((uVar3 & 0xffffffff) >> 3) & 0xc);
      uVar5 = (uint)uVar3 & 0x1f;
      uVar4 = *(uint *)((int)local_14 + iVar1 + 4);
      uVar6 = *(int *)((int)local_14 + iVar1) << (0x20 - uVar5 & 0x3f) | uVar4 >> uVar5;
      uVar4 = uVar4 << (0x20 - uVar5 & 0x3f) | *(uint *)((int)local_14 + iVar1 + 8) >> uVar5;
      uVar5 = -uVar4;
      uVar2 = -((uVar4 != 0) + uVar6);
    }
    if ((int)a < 0) {
      uVar6 = uVar2;
      uVar4 = uVar5;
    }
  }
  return CONCAT44(uVar6,uVar4);
}

