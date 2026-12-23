
uint str_hash(byte *param_1)

{
  uint uVar1;
  uint uVar2;
  
                    /* 0x11a5  34  str_hash */
  if (*param_1 == 0) {
    uVar2 = 0x1505;
  }
  else {
    uVar2 = 0x1505;
    uVar1 = (uint)*param_1;
    do {
      param_1 = param_1 + 1;
      uVar2 = uVar2 * 0x21 + uVar1;
      uVar1 = (uint)*param_1;
    } while (*param_1 != 0);
    uVar2 = uVar2 & 0x7fffffff;
  }
  return uVar2;
}

