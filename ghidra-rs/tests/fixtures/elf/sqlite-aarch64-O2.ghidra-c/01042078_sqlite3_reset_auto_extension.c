
void sqlite3_reset_auto_extension(void)

{
  long lVar1;
  int iVar2;
  
  iVar2 = sqlite3_initialize();
  lVar1 = sqlite3Autoext_1;
  if (iVar2 == 0) {
    if (sqlite3Autoext_1 != 0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(sqlite3Autoext_1);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar1);
    }
    sqlite3Autoext_1 = 0;
    sqlite3Autoext_0 = 0;
  }
  return;
}

