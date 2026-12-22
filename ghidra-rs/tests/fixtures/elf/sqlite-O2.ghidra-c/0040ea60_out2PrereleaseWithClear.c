
long out2PrereleaseWithClear(long param_1)

{
  if ((*(byte *)(param_1 + 9) & 0x24) == 0) {
    *(undefined2 *)(param_1 + 8) = 4;
    return param_1;
  }
  vdbeMemClearExternAndSetNull();
  *(undefined2 *)(param_1 + 8) = 4;
  return param_1;
}

