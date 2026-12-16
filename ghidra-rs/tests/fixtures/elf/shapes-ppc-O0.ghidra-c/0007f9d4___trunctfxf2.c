
compiler_rt_f80__struct_2_Abi *
__trunctfxf2(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,
            compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  ulonglong uVar1;
  bool bVar2;
  ulonglong in_r5;
  ulonglong in_r6;
  ushort uVar4;
  ulonglong uVar3;
  ulonglong in_r7;
  ulonglong in_r8;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  bool bVar8;
  
  uVar6 = in_r8;
  if ((in_r7 & 0xffffffff) != 0) {
    uVar6 = in_r7;
  }
  uVar7 = in_r5 & 0x7fffffff ^ 0x7fff0000;
  bVar8 = in_r6 != 0;
  if (uVar7 != 0) {
    bVar8 = 0x7fff0000 < (in_r5 & 0x7fffffff);
  }
  bVar2 = uVar6 != 0;
  if (in_r6 != 0 || uVar7 != 0) {
    bVar2 = bVar8;
  }
  uVar6 = (in_r7 & 0xffffffff) >> 0x11;
  uVar7 = (in_r6 & 0x1ffff) << 0xf | uVar6;
  uVar5 = (in_r5 & 0x1ffff) << 0xf | (in_r6 & 0xffffffff) >> 0x11 | 0x80000000;
  uVar4 = 0x7fff;
  if (bVar2) goto LAB_0007faec;
                    /* Unresolved local var: u128 round_bits@[???] */
  uVar1 = in_r7 & 0x1ffff;
  bVar8 = in_r8 != 0;
  if (uVar1 != 0x10000) {
    bVar8 = 0x10000 < uVar1;
  }
  uVar3 = (in_r5 & 0xffffffff) >> 0x10 & 0x7fff;
  uVar4 = (ushort)uVar3;
  if (bVar8) {
    bVar8 = 0xfffffffffffffffe < uVar7;
    uVar7 = uVar7 + 1;
LAB_0007fab4:
    uVar6 = 0xffffffff80000000;
    if (!CARRY8(uVar5,(ulonglong)bVar8)) {
      uVar6 = 0;
    }
    uVar5 = uVar6 | uVar5 + bVar8;
  }
  else if (in_r8 == 0 && uVar1 == 0x10000) {
    uVar6 = uVar6 & 1;
    bVar8 = CARRY8(uVar7,uVar6);
    uVar7 = uVar7 + uVar6;
    goto LAB_0007fab4;
  }
  if (uVar3 == 0) {
    uVar5 = uVar5 & 0xffffffff7fffffff;
  }
LAB_0007faec:
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = (int)uVar7;
  *(int *)&__return_storage_ptr__->mantissa = (int)uVar5;
  __return_storage_ptr__->exponent = uVar4 | (ushort)(in_r5 >> 0x10) & 0x8000;
  return __return_storage_ptr__;
}

