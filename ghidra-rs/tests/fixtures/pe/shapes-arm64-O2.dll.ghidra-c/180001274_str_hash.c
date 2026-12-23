
uint str_hash(byte *param_1)

{
  uint uVar1;
  uint uVar2;
  
                    /* 0x1274  34  str_hash */
  uVar1 = (uint)*param_1;
  if (*param_1 == 0) {
    return 0x1505;
  }
  uVar2 = 0x1505;
  do {
    param_1 = param_1 + 1;
    uVar2 = uVar2 * 0x21 + uVar1;
    uVar1 = (uint)*param_1;
  } while (uVar1 != 0);
  return uVar2 & 0x7fffffff;
}

