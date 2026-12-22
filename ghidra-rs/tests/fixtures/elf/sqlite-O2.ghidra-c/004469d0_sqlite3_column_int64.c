
undefined8 sqlite3_column_int64(long *param_1,uint param_2)

{
  long lVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  
  if (param_1 == (long *)0x0) {
    uVar3 = sqlite3VdbeIntValue(nullMem_16);
    return uVar3;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar1 = *param_1;
    *(undefined4 *)(lVar1 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar1,0x19);
    uVar3 = sqlite3VdbeIntValue(nullMem_16);
  }
  else {
    uVar3 = sqlite3VdbeIntValue(param_1[0x15] + (long)(int)param_2 * 0x38);
  }
  if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[7] == 0)) {
    *(undefined4 *)(param_1 + 7) = 0;
    return uVar3;
  }
  uVar2 = apiHandleError();
  *(undefined4 *)(param_1 + 7) = uVar2;
  return uVar3;
}

