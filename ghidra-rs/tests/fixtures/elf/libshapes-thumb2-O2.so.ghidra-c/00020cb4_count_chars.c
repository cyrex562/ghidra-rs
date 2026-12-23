
int count_chars(byte *param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  
  if (*param_1 == 0) {
    return 0;
  }
  iVar1 = 0;
  uVar2 = (uint)*param_1;
  do {
    param_1 = param_1 + 1;
    if (uVar2 == param_2) {
      iVar1 = iVar1 + 1;
    }
    uVar2 = (uint)*param_1;
  } while (*param_1 != 0);
  return iVar1;
}

