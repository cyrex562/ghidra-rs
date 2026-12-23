
int FUN_14009ba00(undefined8 param_1,int param_2,longlong param_3,int param_4,longlong param_5)

{
  int iVar1;
  int iVar2;
  
  iVar2 = param_2 - param_4;
  if (param_2 < param_4) {
    param_4 = param_2;
  }
  iVar1 = FUN_1400d1db0(param_3,param_5,(longlong)param_4);
  if (iVar1 == 0) {
    iVar1 = iVar2;
  }
  return iVar1;
}

