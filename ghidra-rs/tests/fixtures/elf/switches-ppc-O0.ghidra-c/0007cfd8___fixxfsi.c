
i32 __fixxfsi(compiler_rt_f80__struct_2_Abi *a)

{
  int iVar1;
  ulonglong uVar2;
  ushort in__r5;
  uint uVar3;
  int local_10 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i32 result@[???] */
  uVar3 = 0;
  if (0x3ffe < (in__r5 & 0x7fff)) {
    if ((in__r5 & 0x7fff) < 0x401e) {
      uVar2 = 0x3e - (longlong)(short)in__r5;
      iVar1 = -((uint)((uVar2 & 0xffffffff) >> 3) & 0xc);
      uVar3 = (uint)uVar2 & 0x1f;
      uVar3 = *(int *)((int)local_10 + iVar1) << (0x20 - uVar3 & 0x3f) |
              *(uint *)((int)local_10 + iVar1 + 4) >> uVar3;
      if ((short)in__r5 < 0) {
        return -uVar3;
      }
    }
    else {
      uVar3 = 0x80000000 - ((uint)(((longlong)(short)in__r5 & 0xffffffffU) >> 0xf) & 1 ^ 1);
    }
  }
  return uVar3;
}

