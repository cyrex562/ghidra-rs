
int * FUN_1400693f0(longlong *param_1,int *param_2,undefined8 *param_3,int param_4,int param_5)

{
  int *piVar1;
  int iVar2;
  
  if (param_2 == (int *)0x0) {
    param_2 = (int *)FUN_1400b0080(*param_1,(char *)0x0);
  }
  else {
    iVar2 = *param_2;
    if (iVar2 < param_2[1]) {
      *param_2 = iVar2 + 1;
      piVar1 = param_2 + (longlong)iVar2 * 8 + 6;
      piVar1[0] = 0;
      piVar1[1] = 0;
      piVar1[2] = 0;
      piVar1[3] = 0;
      piVar1 = param_2 + (longlong)iVar2 * 8 + 2;
      piVar1[0] = 0;
      piVar1[1] = 0;
      piVar1[2] = 0;
      piVar1[3] = 0;
    }
    else {
      param_2 = FUN_1400b0150(*param_1,param_2,(char *)0x0);
    }
  }
  if ((param_4 != 0 || param_5 != -1) && (*(char *)(*param_1 + 0xc5) == '\0')) {
    FUN_1400117e0(param_1);
  }
  FUN_140062220(param_1,param_2,param_3,1);
  return param_2;
}

