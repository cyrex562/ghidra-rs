
void FUN_140003530(longlong *param_1,longlong param_2,longlong param_3)

{
  *param_1 = param_2;
  param_1[1] = *(longlong *)(param_2 + 8);
  param_1[2] = *(longlong *)(param_2 + 8) + param_3 * 4;
  FUN_140003630((longlong *)*param_1);
  return;
}

