
void FUN_140014bb0(longlong param_1)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  longlong lVar4;
  
  if (param_1 == 0) {
    return;
  }
  uVar3 = (uint)*(undefined8 *)(param_1 + -8);
  if (1 < (int)uVar3) {
    lVar4 = 0;
    do {
      lVar1 = *(longlong *)(param_1 + lVar4 * 8);
      if (lVar1 != 0) {
        if (DAT_14011ca28 != 0) {
          iVar2 = (*DAT_14011ca60)(lVar1);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(lVar1);
      }
      lVar4 = lVar4 + 1;
    } while ((ulonglong)(uVar3 & 0x7fffffff) - 1 != lVar4);
  }
  if (DAT_14011ca28 != 0) {
    iVar2 = (*DAT_14011ca60)(param_1 + -8);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140014c64. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1 + -8);
  return;
}

