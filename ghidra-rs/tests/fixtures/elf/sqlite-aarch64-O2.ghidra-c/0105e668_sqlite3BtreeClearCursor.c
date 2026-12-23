
void sqlite3BtreeClearCursor(undefined1 *param_1)

{
  int iVar1;
  long lVar2;
  
  lVar2 = *(long *)(param_1 + 0x18);
  if (lVar2 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(lVar2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar2);
  }
  *(undefined8 *)(param_1 + 0x18) = 0;
  *param_1 = 1;
  return;
}

