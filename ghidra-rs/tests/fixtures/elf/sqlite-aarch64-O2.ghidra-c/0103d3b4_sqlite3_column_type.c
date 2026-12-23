
undefined1 sqlite3_column_type(long *param_1,uint param_2)

{
  undefined1 uVar1;
  undefined4 uVar2;
  long lVar3;
  undefined8 *puVar4;
  
  if (param_1 == (long *)0x0) {
    return 5;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar3 = *param_1;
    *(undefined4 *)(lVar3 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar3,0x19);
    puVar4 = &columnNullValue_nullMem;
  }
  else {
    puVar4 = (undefined8 *)(param_1[0x15] + (ulong)param_2 * 0x38);
  }
  uVar1 = sqlite3_value_type_aType[(ulong)*(ushort *)(puVar4 + 1) & 0x3f];
  if (((int)param_1[7] == 0) && (*(char *)(*param_1 + 99) == '\0')) {
    uVar2 = 0;
  }
  else {
    uVar2 = apiHandleError(*param_1);
  }
  *(undefined4 *)(param_1 + 7) = uVar2;
  return uVar1;
}

