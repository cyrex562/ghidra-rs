
undefined8 * FUN_1400036a0(undefined8 *param_1,undefined8 param_2,int param_3)

{
  FUN_1400034f0(param_1,param_2);
  FUN_140003490(param_1 + 2);
  *param_1 = Widget::vftable;
  param_1[2] = Widget::vftable;
  *(int *)(param_1 + 4) = param_3;
  *(int *)((longlong)param_1 + 0x24) = param_3 * 7;
  return param_1;
}

