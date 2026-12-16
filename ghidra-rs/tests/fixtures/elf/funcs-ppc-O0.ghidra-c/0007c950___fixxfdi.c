
i64 __fixxfdi(compiler_rt_f80__struct_2_Abi *a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort in__r5;
  int iVar4;
  int iVar5;
  int local_14 [5];
  
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  if ((in__r5 & 0x7fff) < 0x3fff) {
    uVar2 = 0;
    uVar3 = 0;
  }
  else {
    if ((in__r5 & 0x7fff) < 0x403e) {
      iVar5 = -((uint)((0x3eU - (longlong)(short)in__r5 & 0xffffffff) >> 3) & 0xc);
      uVar2 = *(uint *)((int)local_14 + iVar5 + 4);
      uVar1 = (uint)(0x3eU - (longlong)(short)in__r5) & 0x1f;
      uVar3 = uVar2 << (0x20 - uVar1 & 0x3f) | *(uint *)((int)local_14 + iVar5 + 8) >> uVar1;
      uVar2 = *(int *)((int)local_14 + iVar5) << (0x20 - uVar1 & 0x3f) | uVar2 >> uVar1;
      iVar5 = -uVar3;
      iVar4 = -((uVar3 != 0) + uVar2);
    }
    else {
      uVar3 = 0xffffffff;
      iVar5 = 0;
      uVar2 = 0x7fffffff;
      iVar4 = -0x80000000;
    }
    if ((short)in__r5 < 0) {
      return CONCAT44(iVar4,iVar5);
    }
  }
  return CONCAT44(uVar2,uVar3);
}

