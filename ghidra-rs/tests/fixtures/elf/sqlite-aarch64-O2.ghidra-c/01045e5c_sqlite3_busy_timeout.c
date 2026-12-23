
undefined8 sqlite3_busy_timeout(long param_1,uint param_2)

{
  code *pcVar1;
  long lVar2;
  
  pcVar1 = sqliteDefaultBusyCallback;
  lVar2 = param_1;
  if ((int)param_2 < 1) {
    pcVar1 = (code *)0x0;
    lVar2 = 0;
  }
  *(undefined4 *)(param_1 + 0x288) = 0;
  *(code **)(param_1 + 0x278) = pcVar1;
  *(long *)(param_1 + 0x280) = lVar2;
  *(uint *)(param_1 + 0x2dc) = param_2 & ((int)param_2 >> 0x1f ^ 0xffffffffU);
  return 0;
}

