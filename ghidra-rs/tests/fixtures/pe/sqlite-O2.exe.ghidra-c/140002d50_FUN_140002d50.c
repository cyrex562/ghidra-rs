
void FUN_140002d50(longlong param_1)

{
  int iVar1;
  
  if (param_1 == 0) {
    return;
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)();
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x000140002d8c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

