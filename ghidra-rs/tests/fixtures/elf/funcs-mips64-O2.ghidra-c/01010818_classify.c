
int classify(ulong param_1)

{
  int iVar1;
  
  iVar1 = -1;
  if (param_1 < 7) {
    iVar1 = (int)param_1 * 0xb + 10;
  }
  return iVar1;
}

