
/* WARNING: Removing unreachable block (ram,0x00050f20) */
/* WARNING: Removing unreachable block (ram,0x00050ee8) */
/* WARNING: Removing unreachable block (ram,0x00050f00) */

compiler_rt_comparef_Order __cmphf2(f16 a,f16 b)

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
    return gt;
  }
  if (in_r3 == 0 && ABS(a) == FLOAT_UNKNOWN) {
    return eq;
  }
  if ((short)((ushort)in_r0 & (ushort)a) < 0) {
    if ((short)in_r0 < (short)a) {
      return lt;
    }
  }
  else if ((short)a < (short)in_r0) {
    return lt;
  }
  pcVar3 = (compiler_rt_comparef_Order *)&__anon_1006648208;
  if (a != in_r0) {
    pcVar3 = (compiler_rt_comparef_Order *)&__anon_1006648211;
  }
  cVar1 = *pcVar3;
  if ((pcVar3[1] & gt) == eq) {
    cVar1 = gt;
  }
  return cVar1;
}

