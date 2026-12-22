
undefined8 invalidateTempStorage(long *param_1)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *param_1;
  lVar2 = *(long *)(*(long *)(lVar1 + 0x20) + 0x28);
  if (lVar2 == 0) {
    return 0;
  }
  if ((*(char *)(lVar1 + 0x61) == '\0') || (*(char *)(lVar2 + 0x10) != '\0')) {
    sqlite3ErrorMsg(param_1,"temporary storage cannot be changed from within a transaction");
    return 1;
  }
  sqlite3BtreeClose_isra_0(lVar2);
  *(undefined8 *)(*(long *)(lVar1 + 0x20) + 0x28) = 0;
  sqlite3ResetAllSchemasOfConnection(lVar1);
  return 0;
}

