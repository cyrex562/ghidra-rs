
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 ilogb__func_47(void)

{
  int in_r0;
  int iVar1;
  i32 iVar2;
  int in_r1;
  int in_r2;
  uint in_r3;
  int iVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: i32 e@[???] */
  uVar4 = in_r3 & 0x7fffffff;
  if (uVar4 >> 0x10 == 0x7fff) {
    iVar2 = 0x7fffffff;
    if (0x7ffeffff < uVar4 &&
        (uint)((uint)-in_r2 < (uint)((uint)-in_r1 < (uint)(in_r0 == 0))) <= 0x7fff0000 - uVar4) {
      iVar2 = -0x80000000;
    }
    return iVar2;
  }
  if (uVar4 >> 0x10 != 0) {
    return (uVar4 >> 0x10) - 0x3fff;
  }
  if ((in_r0 == 0 && in_r2 == 0) && (in_r1 == 0 && uVar4 == 0)) {
    return -0x80000000;
  }
  iVar3 = LZCOUNT(in_r2) + 0x20;
  if (uVar4 != 0) {
    iVar3 = LZCOUNT(uVar4);
  }
  iVar1 = LZCOUNT(in_r0) + 0x20;
  if (in_r1 != 0) {
    iVar1 = LZCOUNT(in_r1);
  }
  if (in_r2 == 0 && uVar4 == 0) {
    iVar3 = iVar1 + 0x40;
  }
  return -0x3fef - iVar3;
}

