
undefined8 sqlite3WalDefaultHook(int param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  if (param_1 <= param_4) {
    if (sqlite3Hooks_0 != (code *)0x0) {
      (*sqlite3Hooks_0)();
    }
    sqlite3_wal_checkpoint_v2(param_2,param_3,0,0,0);
    if (sqlite3Hooks_1 != (code *)0x0) {
      (*sqlite3Hooks_1)();
    }
  }
  return 0;
}

