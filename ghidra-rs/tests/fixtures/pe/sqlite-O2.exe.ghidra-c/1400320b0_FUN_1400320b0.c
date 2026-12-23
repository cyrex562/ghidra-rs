
void FUN_1400320b0(longlong *param_1)

{
  int iVar1;
  
  if (*param_1 != 0) {
    (**(code **)(*param_1 + 8))(param_1);
    *param_1 = 0;
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)(param_1);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400320ff. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(param_1);
  return;
}

