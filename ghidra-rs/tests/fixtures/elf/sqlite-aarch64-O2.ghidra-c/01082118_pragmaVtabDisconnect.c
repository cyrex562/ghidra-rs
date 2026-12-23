
undefined8 pragmaVtabDisconnect(long param_1)

{
  int iVar1;
  
  if (param_1 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)();
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_1);
  }
  return 0;
}

