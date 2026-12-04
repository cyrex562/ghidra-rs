
void FUN_1400022a0(undefined8 *param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4)

{
  FUN_140002360(param_1,param_2);
  *param_1 = &PTR_FUN_140058060;
  *(undefined4 *)((longlong)param_1 + 0xc) = param_3;
  *(undefined4 *)(param_1 + 2) = param_4;
  return;
}

