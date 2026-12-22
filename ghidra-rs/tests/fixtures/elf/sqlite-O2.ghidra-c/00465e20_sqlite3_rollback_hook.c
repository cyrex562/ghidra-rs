
undefined8 sqlite3_rollback_hook(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x120);
  *(undefined8 *)(param_1 + 0x128) = param_2;
  *(undefined8 *)(param_1 + 0x120) = param_3;
  return uVar1;
}

