
int __cdecl __divmodsi4(int param_1,int param_2,int *param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (param_2 ^ param_1) >> 0x1f;
  uVar1 = -param_1;
  if (-param_1 < 0) {
    uVar1 = param_1;
  }
  uVar4 = -param_2;
  if (-param_2 < 0) {
    uVar4 = param_2;
  }
  iVar2 = (uVar1 / uVar4 ^ uVar3) - uVar3;
  *param_3 = param_1 - param_2 * iVar2;
  return iVar2;
}

