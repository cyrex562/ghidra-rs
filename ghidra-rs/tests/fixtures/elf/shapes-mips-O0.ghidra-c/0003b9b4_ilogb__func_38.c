
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 ilogb__func_38(void)

{
  uint uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  int in_a0;
  int in_a1;
  int in_a2;
  uint in_a3;
  
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: i32 e@[???] */
  uVar1 = in_a3 & 0x7fffffff;
  uVar5 = uVar1 >> 0x10;
  if (uVar5 == 0x7fff) {
    if (in_a1 == 0) {
      in_a1 = in_a0;
    }
    bVar2 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = in_a2 != 0;
    }
    if (in_a2 == 0 && (uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = in_a1 != 0;
    }
    iVar4 = 0x7fffffff;
    if (bVar2) {
      iVar4 = -0x80000000;
    }
  }
  else if (uVar5 == 0) {
    if ((in_a0 == 0 && in_a2 == 0) && (in_a1 == 0 && uVar1 == 0)) {
      iVar4 = -0x80000000;
    }
    else {
      iVar3 = LZCOUNT(in_a2) + 0x20;
      if (uVar1 != 0) {
        iVar3 = LZCOUNT(uVar1);
      }
      iVar4 = LZCOUNT(in_a0) + 0x20;
      if (in_a1 != 0) {
        iVar4 = LZCOUNT(in_a1);
      }
      iVar4 = iVar4 + 0x40;
      if (in_a2 != 0 || uVar1 != 0) {
        iVar4 = iVar3;
      }
      iVar4 = -0x3fef - iVar4;
    }
  }
  else {
    iVar4 = uVar5 - 0x3fff;
  }
  return iVar4;
}

