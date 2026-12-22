
undefined8 sqlite3WalDefaultHook(int param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  if (param_4 < param_1) {
    return 0;
  }
  if (sqlite3Hooks != (code *)0x0) {
    (*sqlite3Hooks)(param_2);
  }
  sqlite3_wal_checkpoint_v2(param_2,param_3,0,0,0);
  if (DAT_004db888 != (code *)0x0) {
    (*DAT_004db888)();
  }
  return 0;
}

