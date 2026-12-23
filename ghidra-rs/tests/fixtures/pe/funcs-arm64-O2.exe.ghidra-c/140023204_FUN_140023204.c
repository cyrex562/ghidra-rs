
int FUN_140023204(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar1 = -param_1;
  if (-1 < (int)param_1) {
    uVar1 = param_1;
  }
  uVar2 = -param_2;
  if (-1 < (int)param_2) {
    uVar2 = param_2;
  }
  uVar3 = 0;
  if (uVar2 != 0) {
    uVar3 = uVar1 / uVar2;
  }
  uVar1 = (int)(param_2 ^ param_1) >> 0x1f;
  return param_1 + (uVar1 - (uVar3 ^ uVar1)) * param_2;
}

