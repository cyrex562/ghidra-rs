
undefined8 sqlite3_wal_hook(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x168);
  *(undefined8 *)(param_1 + 0x160) = param_2;
  *(undefined8 *)(param_1 + 0x168) = param_3;
  return uVar1;
}

