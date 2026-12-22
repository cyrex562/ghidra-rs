
undefined8 sqlite3_wal_autocheckpoint(long param_1,int param_2)

{
  code *pcVar1;
  long lVar2;
  
  if (param_2 < 1) {
    pcVar1 = (code *)0x0;
    lVar2 = 0;
  }
  else {
    lVar2 = (long)param_2;
    pcVar1 = sqlite3WalDefaultHook;
  }
  *(code **)(param_1 + 0x160) = pcVar1;
  *(long *)(param_1 + 0x168) = lVar2;
  return 0;
}

