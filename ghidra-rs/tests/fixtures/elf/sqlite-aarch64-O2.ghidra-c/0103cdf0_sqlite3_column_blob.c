
undefined8 sqlite3_column_blob(long *param_1,uint param_2)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 uVar4;
  
  if (param_1 == (long *)0x0) {
    uVar4 = sqlite3_value_blob(&columnNullValue_nullMem);
    return uVar4;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar3 = *param_1;
    *(undefined4 *)(lVar3 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar3,0x19);
    puVar2 = &columnNullValue_nullMem;
  }
  else {
    puVar2 = (undefined8 *)(param_1[0x15] + (ulong)param_2 * 0x38);
  }
  uVar4 = sqlite3_value_blob(puVar2);
  if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
    uVar1 = 0;
  }
  else {
    uVar1 = apiHandleError(*param_1);
  }
  *(undefined4 *)(param_1 + 7) = uVar1;
  return uVar4;
}

