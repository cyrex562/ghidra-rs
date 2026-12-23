
void FUN_140034420(longlong *param_1,longlong param_2)

{
  if ((*(byte *)((longlong)param_1 + 9) & 0x24) != 0) {
    FUN_140032c20(param_1);
  }
  *param_1 = param_2;
  *(undefined2 *)(param_1 + 1) = 4;
  return;
}

