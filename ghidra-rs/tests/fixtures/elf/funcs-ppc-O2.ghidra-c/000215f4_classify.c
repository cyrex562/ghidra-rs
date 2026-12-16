
int classify(uint param_1)

{
  int iVar1;
  
  if (param_1 < 7) {
    iVar1 = param_1 * 0xb + 10;
  }
  else {
    iVar1 = -1;
  }
  return iVar1;
}

