
undefined8 * FUN_140005b30(longlong *param_1)

{
  int iVar1;
  undefined8 *puVar2;
  
  if (param_1 == (longlong *)&DAT_14011cbd0 || param_1 == (longlong *)0x0) {
    puVar2 = (undefined8 *)0x0;
  }
  else {
    if (((param_1[1] == 0) ||
        (*(undefined1 *)(param_1[1] + (ulonglong)*(uint *)(param_1 + 3)) = 0,
        *(int *)((longlong)param_1 + 0x14) == 0)) ||
       ((*(byte *)((longlong)param_1 + 0x1d) & 4) != 0)) {
      puVar2 = (undefined8 *)param_1[1];
    }
    else {
      puVar2 = FUN_14001d270(param_1);
    }
    if (DAT_14011ca28 != 0) {
      iVar1 = (*DAT_14011ca60)(param_1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(param_1);
  }
  return puVar2;
}

