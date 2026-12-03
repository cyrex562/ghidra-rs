
compiler_rt_comparef_Order __gehf2(f16 a,f16 b)

{
  f16 in_r0;
  compiler_rt_comparef_Order cVar1;
  uint uVar2;
  uint in_r3;
  compiler_rt_comparef_Order *pcVar3;
  
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[???]
                       Unresolved local var: u16 aAbs@[???] */
  uVar2 = (ushort)a & 0x7fff;
  if (uVar2 < 0x7c01) {
    uVar2 = (ushort)b & 0x7fff;
    in_r3 = uVar2;
    in_r0 = b;
  }
  if (0x7c00 < uVar2) {
    cVar1 = *(compiler_rt_comparef_Order *)(DAT_00051de4 + 0x51d24);
    if ((*(uint *)(DAT_00051de4 + 0x51d28) & 1) == 0) {
      cVar1 = lt;
    }
    return cVar1;
  }
  if (in_r3 == 0 && ABS(a) == FLOAT_UNKNOWN) {
    cVar1 = *(compiler_rt_comparef_Order *)(DAT_00051de8 + 0x51d94);
    if ((*(uint *)(DAT_00051de8 + 0x51d98) & 1) == 0) {
      cVar1 = lt;
    }
    return cVar1;
  }
  if ((short)((ushort)in_r0 & (ushort)a) < 0) {
    if ((short)in_r0 < (short)a) {
      cVar1 = *(compiler_rt_comparef_Order *)(DAT_00051df0 + 0x51db4);
      if ((*(uint *)(DAT_00051df0 + 0x51db8) & 1) == 0) {
        cVar1 = lt;
      }
      return cVar1;
    }
  }
  else if ((short)a < (short)in_r0) {
    cVar1 = *(compiler_rt_comparef_Order *)(DAT_00051dec + 0x51d7c);
    if ((*(uint *)(DAT_00051dec + 0x51d80) & 1) == 0) {
      cVar1 = lt;
    }
    return cVar1;
  }
  pcVar3 = (compiler_rt_comparef_Order *)(DAT_00051df8 + 0x51dd4);
  if (a != in_r0) {
    pcVar3 = (compiler_rt_comparef_Order *)(DAT_00051df4 + 0x51dd0);
  }
  cVar1 = *pcVar3;
  if ((pcVar3[1] & gt) == eq) {
    cVar1 = lt;
  }
  return cVar1;
}

