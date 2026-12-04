
int FUN_140034c70(uint param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = (int)(param_2 ^ param_1) >> 0x1f;
  uVar1 = -param_1;
  if ((int)-param_1 < 0) {
    uVar1 = param_1;
  }
  uVar3 = -param_2;
  if ((int)-param_2 < 0) {
    uVar3 = param_2;
  }
  return (uVar2 - (uVar1 / uVar3 ^ uVar2)) * param_2 + param_1;
}

