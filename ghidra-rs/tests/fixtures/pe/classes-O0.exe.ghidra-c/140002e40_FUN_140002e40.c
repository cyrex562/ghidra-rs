
void FUN_140002e40(undefined8 *param_1,undefined8 param_2,int param_3)

{
  FUN_140002ef0(param_1,param_2);
  FUN_140002f30(param_1 + 2);
  *param_1 = &PTR_FUN_1400581f8;
  param_1[2] = &PTR_FUN_140058228;
  *(int *)((longlong)param_1 + 0x1c) = param_3;
  *(int *)(param_1 + 4) = param_3 * 7;
  return;
}

