
undefined8 sqlite3_update_hook(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x130);
  *(undefined8 *)(param_1 + 0x138) = param_2;
  *(undefined8 *)(param_1 + 0x130) = param_3;
  return uVar1;
}

