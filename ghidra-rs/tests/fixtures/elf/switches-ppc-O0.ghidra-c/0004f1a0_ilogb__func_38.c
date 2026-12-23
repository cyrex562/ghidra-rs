
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

i32 ilogb__func_38(void)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong in_r3;
  longlong in_r4;
  ulonglong in_r5;
  int iVar3;
  ulonglong in_r6;
  ulonglong uVar4;
  int iVar5;
  
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: i32 e@[???] */
  uVar4 = (in_r3 & 0xffffffff) >> 0x10 & 0x7fff;
  uVar2 = in_r3 & 0x7fffffff;
  if (uVar4 == 0x7fff) {
    if ((in_r5 & 0xffffffff) != 0) {
      in_r6 = in_r5;
    }
    bVar1 = 0x7fff0000 < uVar2;
    if ((uVar2 ^ 0x7fff0000) == 0) {
      bVar1 = in_r4 != 0;
      if (in_r4 != 0) {
LAB_0004f27c:
        if (bVar1) {
          return -0x80000000;
        }
        return 0x7fffffff;
      }
    }
    else if (in_r4 != 0 || (uVar2 ^ 0x7fff0000) != 0) goto LAB_0004f27c;
    if (in_r6 == 0) {
      return 0x7fffffff;
    }
    return -0x80000000;
  }
  if (uVar4 != 0) {
    return (int)uVar4 + -0x3fff;
  }
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && uVar2 == 0)) {
    return -0x80000000;
  }
  if (uVar2 == 0) {
    iVar5 = (int)LZCOUNT((int)in_r4) + 0x20;
    if ((in_r5 & 0xffffffff) == 0) goto LAB_0004f2b8;
LAB_0004f1ec:
    iVar3 = (int)LZCOUNT((int)in_r5);
    if (in_r4 != 0 || uVar2 != 0) goto LAB_0004f2cc;
  }
  else {
    iVar5 = (int)LZCOUNT((int)uVar2);
    if ((in_r5 & 0xffffffff) != 0) goto LAB_0004f1ec;
LAB_0004f2b8:
    iVar3 = (int)LZCOUNT((int)in_r6) + 0x20;
    if (in_r4 != 0 || uVar2 != 0) goto LAB_0004f2cc;
  }
  iVar5 = iVar3 + 0x40;
LAB_0004f2cc:
  return -0x3fef - iVar5;
}

