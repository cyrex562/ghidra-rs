
void apply_small(int param_1,undefined4 param_2)

{
  (*(code *)(&small_ops)[param_1 % 3])(param_2);
  return;
}

