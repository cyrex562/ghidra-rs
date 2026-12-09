
int __cdecl FUN_004010a0(int param_1)

{
  int iVar1;
  
  if (param_1 < 2) {
    return 1;
  }
  iVar1 = FUN_004010a0(param_1 + -1);
  return iVar1 * param_1;
}

