
uint str_hash(byte *param_1)

{
  uint uVar1;
  uint uVar2;
  
  if (*param_1 == 0) {
    uVar1 = 0x1505;
  }
  else {
    uVar1 = 0x1505;
    uVar2 = (uint)*param_1;
    do {
      param_1 = param_1 + 1;
      uVar1 = uVar1 * 0x21 + uVar2;
      uVar2 = (uint)*param_1;
    } while (*param_1 != 0);
    uVar1 = uVar1 & 0x7fffffff;
  }
  return uVar1;
}

