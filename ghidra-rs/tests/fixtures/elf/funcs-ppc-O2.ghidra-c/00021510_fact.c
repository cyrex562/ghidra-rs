
int fact(void)

{
  int iVar1;
  ulonglong uVar2;
  ulonglong in_r3;
  ulonglong uVar3;
  ulonglong uVar4;
  int iVar5;
  longlong lVar6;
  int iVar7;
  
  iVar7 = 1;
  iVar5 = 1;
  if (1 < (int)in_r3) {
    if (2 < (int)in_r3) {
      uVar3 = in_r3 - 1;
      uVar2 = uVar3 & 0xfffffffe;
      lVar6 = ((uVar2 - 2 & 0xffffffff) >> 1) + 1;
      iVar5 = 1;
      uVar4 = in_r3 - uVar2;
      iVar7 = 1;
      do {
        iVar1 = (int)in_r3;
        iVar5 = iVar1 * iVar5;
        in_r3 = in_r3 - 2;
        iVar7 = (iVar1 + -1) * iVar7;
        lVar6 = lVar6 + -1;
      } while (lVar6 != 0);
      iVar7 = iVar7 * iVar5;
      in_r3 = uVar4;
      if ((uVar3 & 0xffffffff) == uVar2) {
        return iVar7;
      }
    }
    lVar6 = 0;
    if (1 < in_r3) {
      lVar6 = in_r3 - 2;
    }
    lVar6 = lVar6 + 1;
    iVar5 = iVar7;
    do {
      iVar5 = (int)in_r3 * iVar5;
      lVar6 = lVar6 + -1;
      in_r3 = in_r3 - 1;
    } while (lVar6 != 0);
  }
  return iVar5;
}

