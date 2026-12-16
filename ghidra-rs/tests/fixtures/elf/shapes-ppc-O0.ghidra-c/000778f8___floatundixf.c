
compiler_rt_f80__struct_2_Abi *
__floatundixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  ulonglong in_r5;
  u16 uVar6;
  longlong in_r6;
  uint uVar7;
  int local_24 [9];
  
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r6 == 0 && in_r5 == 0) {
    uVar6 = 0;
    uVar7 = 0;
    iVar5 = 0;
  }
  else {
    if ((in_r5 & 0xffffffff) == 0) {
      uVar4 = LZCOUNT((int)in_r6) + 0x20;
    }
    else {
      uVar4 = LZCOUNT((int)in_r5);
    }
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar3 = (uint)(uVar4 >> 3) & 0xc;
    uVar2 = (uint)uVar4 & 0x1f;
    uVar7 = *(uint *)((int)local_24 + uVar3 + 8);
    uVar1 = *(uint *)((int)local_24 + uVar3 + 4);
    iVar5 = uVar7 << uVar2;
    uVar7 = uVar1 << uVar2 | uVar7 >> (0x20 - uVar2 & 0x3f) | 0x80000000;
    uVar6 = ((ushort)(*(int *)((int)local_24 + uVar3) << uVar2) |
            (ushort)(uVar1 >> (0x20 - uVar2 & 0x3f))) + 0x3fff + ((ushort)uVar4 ^ 0x3f);
  }
  *(uint *)&__return_storage_ptr__->mantissa = uVar7;
  __return_storage_ptr__->exponent = uVar6;
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = iVar5;
  return __return_storage_ptr__;
}

