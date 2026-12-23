
undefined8 pragmaVtabClose(long param_1)

{
  int iVar1;
  long lVar2;
  
  sqlite3_finalize(*(undefined8 *)(param_1 + 8));
  lVar2 = *(long *)(param_1 + 0x18);
  *(undefined8 *)(param_1 + 8) = 0;
  if (lVar2 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar2);
  }
  lVar2 = *(long *)(param_1 + 0x20);
  *(undefined8 *)(param_1 + 0x18) = 0;
  if (lVar2 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar2);
  }
  iVar1 = sqlite3Config;
  *(undefined8 *)(param_1 + 0x20) = 0;
  if (iVar1 != 0) {
    iVar1 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(param_1);
  return 0;
}

