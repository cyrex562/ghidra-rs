
undefined8 sqlite3_commit_hook(long param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  
  uVar1 = *(undefined8 *)(param_1 + 0x110);
  *(undefined8 *)(param_1 + 0x110) = param_3;
  *(undefined8 *)(param_1 + 0x118) = param_2;
  return uVar1;
}

