
int FUN_140001920(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar2 = 0;
  for (iVar3 = param_1; iVar3 < param_1 + 6; iVar3 = iVar3 + 1) {
    iVar1 = FUN_140001c90(iVar3);
    iVar2 = iVar2 + iVar1;
  }
  iVar3 = FUN_140001990(param_1 * 200 + 0x68);
  return iVar2 + iVar3;
}

