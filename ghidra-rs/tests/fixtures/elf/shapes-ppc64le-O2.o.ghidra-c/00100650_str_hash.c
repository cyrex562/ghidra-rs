
ulong str_hash(byte *param_1)

{
  ulong uVar1;
  ulong uVar2;
  
  if ((ulong)*param_1 == 0) {
    return 0x1505;
  }
  uVar1 = 0x1505;
  uVar2 = (ulong)*param_1;
  do {
    param_1 = param_1 + 1;
    uVar1 = uVar1 + (uVar1 & 0x7ffffff) * 0x20 + uVar2;
    uVar2 = (ulong)*param_1;
  } while ((ulong)*param_1 != 0);
  return uVar1 & 0x7fffffff;
}

