
undefined8 sqlite3_busy_timeout(long param_1,int param_2)

{
  long lVar1;
  code *pcVar2;
  
  if (param_2 < 1) {
    pcVar2 = (code *)0x0;
    lVar1 = 0;
    param_2 = 0;
  }
  else {
    pcVar2 = sqliteDefaultBusyCallback;
    lVar1 = param_1;
  }
  *(long *)(param_1 + 0x280) = lVar1;
  *(code **)(param_1 + 0x278) = pcVar2;
  *(undefined4 *)(param_1 + 0x288) = 0;
  *(int *)(param_1 + 0x2dc) = param_2;
  return 0;
}

