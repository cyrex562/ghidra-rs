
void FUN_14001c370(longlong param_1)

{
  int iVar1;
  char *pcVar2;
  
  if (param_1 == 0) {
    return;
  }
  for (pcVar2 = (char *)(param_1 + -4);
      (((pcVar2[3] != '\0' || (pcVar2[2] != '\0')) || (pcVar2[1] != '\0')) || (*pcVar2 != '\0'));
      pcVar2 = pcVar2 + -1) {
  }
  if (DAT_14011ca28 != 0) {
    iVar1 = (*DAT_14011ca60)();
    DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014001c3d7. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_14011ca50)(pcVar2);
  return;
}

