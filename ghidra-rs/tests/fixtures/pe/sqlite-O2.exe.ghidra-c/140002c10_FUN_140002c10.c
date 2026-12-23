
longlong FUN_140002c10(longlong param_1)

{
  int iVar1;
  longlong lVar2;
  
  if (0xffffffff80000100 < param_1 - 0x7fffff00U) {
    if (DAT_14011ca28 == 0) {
                    /* WARNING: Could not recover jumptable at 0x000140002c83. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      lVar2 = (*DAT_14011ca48)();
      return lVar2;
    }
    iVar1 = (*DAT_14011ca68)();
    if (DAT_14011e818 < param_1) {
      DAT_14011e818 = param_1;
    }
    if (0 < DAT_14011ea58) {
      if (DAT_14011e7a0 < DAT_14011ea58 - iVar1) {
        DAT_14011ea68 = 0;
      }
      else {
        DAT_14011ea68 = 1;
        if (DAT_14011ea60 - iVar1 <= DAT_14011e7a0 && DAT_14011ea60 != 0) {
          DAT_14011ea68 = 1;
          return 0;
        }
      }
    }
    lVar2 = (*DAT_14011ca48)(iVar1);
    if (lVar2 != 0) {
      iVar1 = (*DAT_14011ca60)(lVar2);
      DAT_14011e7a0 = iVar1 + DAT_14011e7a0;
      if (DAT_14011e7f0 < DAT_14011e7a0) {
        DAT_14011e7f0 = DAT_14011e7a0;
      }
      if (DAT_14011e838 <= DAT_14011e7e8) {
        DAT_14011e838 = DAT_14011e7e8 + 1;
      }
      DAT_14011e7e8 = DAT_14011e7e8 + 1;
      return lVar2;
    }
  }
  return 0;
}

