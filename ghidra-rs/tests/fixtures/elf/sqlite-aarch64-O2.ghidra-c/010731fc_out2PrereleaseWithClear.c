
long out2PrereleaseWithClear(long param_1)

{
  if ((*(ushort *)(param_1 + 8) & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(param_1);
  }
  *(undefined2 *)(param_1 + 8) = 4;
  return param_1;
}

