
undefined8 FUN_140054430(longlong param_1)

{
  int iVar1;
  
  if (param_1 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)();
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(param_1);
  }
  return 0;
}

