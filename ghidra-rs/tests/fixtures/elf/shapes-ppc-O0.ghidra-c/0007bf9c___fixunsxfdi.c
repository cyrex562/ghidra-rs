
u64 __fixunsxfdi(compiler_rt_f80__struct_2_Abi *a)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  uint in__r4;
  ulonglong in_r5;
  uint uVar6;
  compiler_rt_f80__struct_2_Abi *pcVar7;
  int local_14 [5];
  
  pcVar7 = (compiler_rt_f80__struct_2_Abi *)0x0;
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 result@[???] */
  if ((short)in_r5 < 0) {
    uVar6 = 0;
  }
  else {
    uVar4 = in_r5 & 0x7fff;
    uVar6 = 0;
    if (0x3ffe < uVar4) {
      uVar1 = uVar4 - 0x3fff & 0xffffffff;
      uVar6 = 0xffffffff;
      pcVar7 = (compiler_rt_f80__struct_2_Abi *)0xffffffff;
      if ((uVar1 < 0x40) && (uVar6 = in__r4, pcVar7 = a, uVar1 != 0x3f)) {
        iVar5 = -((uint)((0x3e - uVar4 & 0xffffffff) >> 3) & 0xc);
        uVar3 = (uint)(0x3e - uVar4) & 0x1f;
        uVar2 = *(uint *)((int)local_14 + iVar5 + 4);
        uVar6 = uVar2 << (0x20 - uVar3 & 0x3f) | *(uint *)((int)local_14 + iVar5 + 8) >> uVar3;
        pcVar7 = (compiler_rt_f80__struct_2_Abi *)
                 (*(int *)((int)local_14 + iVar5) << (0x20 - uVar3 & 0x3f) | uVar2 >> uVar3);
      }
    }
  }
  return CONCAT44(pcVar7,uVar6);
}

