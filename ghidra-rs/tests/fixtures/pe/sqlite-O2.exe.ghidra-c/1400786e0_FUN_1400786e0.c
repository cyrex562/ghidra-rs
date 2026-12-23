
void FUN_1400786e0(longlong *param_1,longlong param_2,longlong param_3)

{
  if (((*(byte *)(param_2 + 7) & 0x40) != 0) &&
     (((*(byte *)(param_3 + 6) & 8) != 0 || ((*(byte *)(*param_1 + 0x30) & 0x80) == 0)))) {
    FUN_1400117e0(param_1);
  }
  return;
}

