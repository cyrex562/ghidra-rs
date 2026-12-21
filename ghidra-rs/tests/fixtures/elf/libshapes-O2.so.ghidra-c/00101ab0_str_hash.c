
uint str_hash(byte *param_1)

{
  byte bVar1;
  uint uVar2;
  
  bVar1 = *param_1;
  uVar2 = 0x1505;
  if (bVar1 == 0) {
    return uVar2;
  }
  do {
    param_1 = param_1 + 1;
    uVar2 = uVar2 * 0x21 + (uint)bVar1;
    bVar1 = *param_1;
  } while (bVar1 != 0);
  return uVar2 & 0x7fffffff;
}

