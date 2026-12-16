
compiler_rt_f80__struct_2_Abi *
__floatdixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,i64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  u16 uVar5;
  ulonglong in_r5;
  int iVar6;
  ulonglong in_r6;
  uint uVar7;
  longlong lVar8;
  int local_24 [9];
  
                    /* Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r6 == 0 && in_r5 == 0) {
    uVar5 = 0;
    uVar7 = 0;
    iVar6 = 0;
  }
  else {
    iVar6 = (int)in_r5 >> 0x1f;
    uVar4 = (ulonglong)iVar6;
    lVar8 = (in_r5 ^ uVar4) - (uVar4 + ((in_r6 ^ uVar4) < uVar4));
    if (lVar8 == 0) {
      uVar4 = LZCOUNT((int)(in_r6 ^ uVar4) - iVar6) + 0x20;
    }
    else {
      uVar4 = LZCOUNT((int)lVar8);
    }
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar3 = (uint)(uVar4 >> 3) & 0xc;
    uVar2 = (uint)uVar4 & 0x1f;
    uVar7 = *(uint *)((int)local_24 + uVar3 + 8);
    uVar1 = *(uint *)((int)local_24 + uVar3 + 4);
    iVar6 = uVar7 << uVar2;
    uVar5 = ((ushort)(*(int *)((int)local_24 + uVar3) << uVar2) |
            (ushort)(uVar1 >> (0x20 - uVar2 & 0x3f))) + ((ushort)uVar4 ^ 0x3f) + 0x3fff |
            (ushort)(in_r5 >> 0x10) & 0x8000;
    uVar7 = uVar1 << uVar2 | uVar7 >> (0x20 - uVar2 & 0x3f) | 0x80000000;
  }
  *(uint *)&__return_storage_ptr__->mantissa = uVar7;
  __return_storage_ptr__->exponent = uVar5;
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = iVar6;
  return __return_storage_ptr__;
}

