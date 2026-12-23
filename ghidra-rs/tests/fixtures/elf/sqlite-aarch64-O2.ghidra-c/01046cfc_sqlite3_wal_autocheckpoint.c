
undefined8 sqlite3_wal_autocheckpoint(long param_1,uint param_2)

{
  code *pcVar1;
  ulong uVar2;
  
  uVar2 = (ulong)param_2;
  pcVar1 = sqlite3WalDefaultHook;
  if ((int)param_2 < 1) {
    pcVar1 = (code *)0x0;
    uVar2 = 0;
  }
  *(code **)(param_1 + 0x160) = pcVar1;
  *(ulong *)(param_1 + 0x168) = uVar2;
  return 0;
}

