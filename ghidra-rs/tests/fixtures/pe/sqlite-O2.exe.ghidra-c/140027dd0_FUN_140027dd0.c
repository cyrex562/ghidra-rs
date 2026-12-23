
void FUN_140027dd0(longlong param_1)

{
  int iVar1;
  longlong lVar2;
  
  if (param_1 == 0) {
    return;
  }
  if (*(int *)(param_1 + 8) != 0) {
    lVar2 = 2;
    do {
      FUN_140027dd0(*(longlong *)(param_1 + lVar2 * 8));
      lVar2 = lVar2 + 1;
    } while (lVar2 != 0x40);
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140027e30. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

