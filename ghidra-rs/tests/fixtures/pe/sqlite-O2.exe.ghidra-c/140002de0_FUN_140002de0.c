
longlong FUN_140002de0(longlong param_1,ulonglong param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  longlong lVar4;
  
  if (param_1 == 0) {
    lVar4 = FUN_140002c10(param_2);
    return lVar4;
  }
  if (param_2 == 0) {
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)();
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(param_1);
    return 0;
  }
  if (param_2 < 0x7fffff00) {
    iVar1 = (*DAT_14011ca60)();
    iVar2 = (*DAT_14011ca68)(param_2 & 0xffffffff);
    if (iVar2 == iVar1) goto LAB_140002e68;
    if (DAT_14011ca28 == 0) {
                    /* WARNING: Could not recover jumptable at 0x000140002f03. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      lVar4 = (*DAT_14011ca58)(param_1,iVar2);
      return lVar4;
    }
    if ((longlong)DAT_14011e818 < (longlong)param_2) {
      DAT_14011e818 = param_2;
    }
    uVar3 = iVar2 - iVar1;
    if (((((!(uVar3 != 0 && iVar1 <= iVar2)) ||
          (DAT_14011e7a0 < (longlong)(DAT_14011ea58 - (ulonglong)uVar3))) || (DAT_14011ea60 < 1)) ||
        (DAT_14011e7a0 < (longlong)(DAT_14011ea60 - (ulonglong)uVar3))) &&
       (param_1 = (*DAT_14011ca58)(param_1), param_1 != 0)) {
      iVar2 = (*DAT_14011ca60)(param_1);
      DAT_14011e7a0 = (iVar2 - iVar1) + DAT_14011e7a0;
      if (DAT_14011e7f0 < DAT_14011e7a0) {
        DAT_14011e7f0 = DAT_14011e7a0;
      }
      goto LAB_140002e68;
    }
  }
  param_1 = 0;
LAB_140002e68:
  return param_1;
}

