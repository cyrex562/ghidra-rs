
void sqlite3_reset_auto_extension(void)

{
  int iVar1;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    sqlite3_free(DAT_004db548);
    DAT_004db548 = 0;
    sqlite3Autoext = 0;
    return;
  }
  return;
}

