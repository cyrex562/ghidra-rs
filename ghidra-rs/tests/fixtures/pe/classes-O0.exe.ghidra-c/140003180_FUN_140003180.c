
undefined4 FUN_140003180(longlong param_1,int param_2)

{
  *(int *)(param_1 + 8) = param_2 + *(int *)(param_1 + 8);
  return *(undefined4 *)(param_1 + 8);
}

