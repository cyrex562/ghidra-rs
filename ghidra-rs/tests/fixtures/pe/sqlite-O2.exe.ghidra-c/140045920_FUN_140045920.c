
longlong * FUN_140045920(longlong *param_1)

{
  if ((*(byte *)((longlong)param_1 + 9) & 0x24) != 0) {
    FUN_140032c20(param_1);
  }
  *(undefined2 *)(param_1 + 1) = 4;
  return param_1;
}

