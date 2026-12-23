
void invalidateTempStorage(long *param_1)

{
  long lVar1;
  long lVar2;
  
  lVar2 = *param_1;
  lVar1 = *(long *)(*(long *)(lVar2 + 0x20) + 0x28);
  if (lVar1 == 0) {
    return;
  }
  if ((*(char *)(lVar2 + 0x61) == '\0') || (*(char *)(lVar1 + 0x10) != '\0')) {
    sqlite3ErrorMsg(param_1,"temporary storage cannot be changed from within a transaction");
    return;
  }
  sqlite3BtreeClose(lVar1);
  *(undefined8 *)(*(long *)(lVar2 + 0x20) + 0x28) = 0;
  sqlite3ResetAllSchemasOfConnection(lVar2);
  return;
}

