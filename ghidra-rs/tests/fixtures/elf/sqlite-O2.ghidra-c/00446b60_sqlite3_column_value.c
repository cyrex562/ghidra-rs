
undefined1 * sqlite3_column_value(long *param_1,uint param_2)

{
  long lVar1;
  undefined4 uVar2;
  undefined1 *puVar3;
  
  if (param_1 == (long *)0x0) {
    return nullMem_16;
  }
  if ((param_1[0x15] == 0) || (*(ushort *)(param_1 + 0x19) <= param_2)) {
    lVar1 = *param_1;
    *(undefined4 *)(lVar1 + 0x50) = 0x19;
    sqlite3ErrorFinish(lVar1,0x19);
    puVar3 = nullMem_16;
  }
  else {
    puVar3 = (undefined1 *)(param_1[0x15] + (long)(int)param_2 * 0x38);
    if ((*(ushort *)(puVar3 + 8) & 0x800) != 0) {
      *(ushort *)(puVar3 + 8) = *(ushort *)(puVar3 + 8) & 0xf7ff | 0x1000;
    }
  }
  if ((*(char *)(*param_1 + 99) == '\0') && ((int)param_1[7] == 0)) {
    *(undefined4 *)(param_1 + 7) = 0;
    return puVar3;
  }
  uVar2 = apiHandleError();
  *(undefined4 *)(param_1 + 7) = uVar2;
  return puVar3;
}

