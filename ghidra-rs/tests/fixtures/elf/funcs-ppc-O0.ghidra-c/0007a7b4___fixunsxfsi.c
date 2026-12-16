
u32 __fixunsxfsi(compiler_rt_f80__struct_2_Abi *a)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  ushort in__r5;
  u32 uVar4;
  int local_10 [4];
  
  uVar4 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 result@[???] */
  if (((-1 < (longlong)(short)in__r5) && (0x3ffe < (in__r5 & 0x7fff))) &&
     (uVar4 = 0xffffffff, (in__r5 & 0x7fff) < 0x401f)) {
    uVar3 = 0x3e - (longlong)(short)in__r5;
    iVar2 = -((uint)((uVar3 & 0xffffffff) >> 3) & 0xc);
    uVar1 = (uint)uVar3 & 0x1f;
    uVar4 = *(int *)((int)local_10 + iVar2) << (0x20 - uVar1 & 0x3f) |
            *(uint *)((int)local_10 + iVar2 + 4) >> uVar1;
  }
  return uVar4;
}

