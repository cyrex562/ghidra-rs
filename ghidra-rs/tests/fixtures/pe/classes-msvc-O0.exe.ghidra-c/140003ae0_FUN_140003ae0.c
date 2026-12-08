
void FUN_140003ae0(undefined8 *param_1)

{
  *param_1 = Widget::vftable;
  param_1[2] = Widget::vftable;
  *(undefined4 *)(param_1 + 4) = 0xffffffff;
  FUN_140003a20(param_1 + 2);
  FUN_140003a40(param_1);
  return;
}

