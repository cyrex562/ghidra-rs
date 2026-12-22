
undefined1 sqlite3_column_type(long *param_1,uint param_2)

{
  long lVar1;
  undefined4 uVar2;
  undefined1 uVar3;
  
  if (param_1 == (long *)0x0) {
    return 5;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar1 = *param_1;
    *(undefined4 *)(lVar1 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar1,0x19);
    uVar3 = 5;
  }
  else {
    uVar3 = aType_70[*(ushort *)(param_1[0x15] + 8 + (long)(int)param_2 * 0x38) & 0x3f];
  }
  if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[7] == 0)) {
    *(undefined4 *)(param_1 + 7) = 0;
    return uVar3;
  }
  uVar2 = apiHandleError();
  *(undefined4 *)(param_1 + 7) = uVar2;
  return uVar3;
}

