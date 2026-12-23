
int __cdecl __mulsi3(int param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  
  if (param_1 == 0) {
    return 0;
  }
  iVar1 = 0;
  do {
    uVar2 = (uint)param_1 >> 1;
    uVar3 = -(param_1 & 1U) & param_2;
    param_2 = param_2 * 2;
    iVar1 = iVar1 + uVar3;
    param_1 = uVar2;
  } while (uVar2 != 0);
  return iVar1;
}

