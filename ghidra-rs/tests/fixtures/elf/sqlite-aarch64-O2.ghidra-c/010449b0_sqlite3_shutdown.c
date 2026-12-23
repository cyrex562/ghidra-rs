
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 sqlite3_shutdown(void)

{
  long lVar1;
  int iVar2;
  
  if (DAT_0111869c != 0) {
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
    DAT_0111869c = 0;
  }
  if (DAT_011186ac != 0) {
    if (DAT_01118608 != (code *)0x0) {
      (*DAT_01118608)(DAT_011185f8);
    }
    DAT_011186ac = 0;
  }
  if (DAT_011186a8 != 0) {
    if (DAT_01118598 != (code *)0x0) {
      (*DAT_01118598)(DAT_011185a0);
    }
    DAT_011186a8 = 0;
    sqlite3_data_directory = 0;
    DAT_0111a780 = 0;
    mem0 = 0;
    _DAT_0111a790 = 0;
    DAT_0111a788 = 0;
    sqlite3_temp_directory = 0;
  }
  if (DAT_011186a4 != 0) {
    DAT_011186a4 = 0;
  }
  return 0;
}

