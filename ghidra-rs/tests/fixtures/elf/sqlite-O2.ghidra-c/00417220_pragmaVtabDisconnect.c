
undefined8 pragmaVtabDisconnect(long param_1)

{
  int iVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  if (sqlite3Config == 0) {
    (*DAT_004d9188)();
    return 0;
  }
  iVar1 = (*DAT_004d9198)();
  DAT_004db8e8 = DAT_004db8e8 + -1;
  sqlite3Stat = sqlite3Stat - iVar1;
  (*DAT_004d9188)(param_1);
  return 0;
}

