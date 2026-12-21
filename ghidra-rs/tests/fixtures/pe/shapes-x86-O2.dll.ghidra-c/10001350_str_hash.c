
uint __cdecl str_hash(byte *param_1)

{
  uint uVar1;
  byte bVar2;
  
                    /* 0x1350  34  str_hash */
  bVar2 = *param_1;
  if (bVar2 == 0) {
    uVar1 = 0x1505;
  }
  else {
    uVar1 = 0x1505;
    do {
      param_1 = param_1 + 1;
      uVar1 = (uint)bVar2 + uVar1 * 0x21;
      bVar2 = *param_1;
    } while (bVar2 != 0);
    uVar1 = uVar1 & 0x7fffffff;
  }
  return uVar1;
}

