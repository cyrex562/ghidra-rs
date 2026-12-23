
int FUN_140023a40(uint param_1,uint param_2,int *param_3)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  
  uVar1 = -param_1;
  if (-1 < (int)param_1) {
    uVar1 = param_1;
  }
  uVar2 = -param_2;
  if (-1 < (int)param_2) {
    uVar2 = param_2;
  }
  uVar4 = 0;
  if (uVar2 != 0) {
    uVar4 = uVar1 / uVar2;
  }
  uVar1 = (int)(param_2 ^ param_1) >> 0x1f;
  iVar3 = (uVar4 ^ uVar1) - uVar1;
  *param_3 = param_1 - iVar3 * param_2;
  return iVar3;
}

