
void FUN_140073ba0(longlong *param_1)

{
  if (param_1[2] != 0) {
    return;
  }
  if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
    *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    FUN_1400119b0(param_1);
    return;
  }
  FUN_1400119b0(param_1);
  return;
}

