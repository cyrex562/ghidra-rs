
int binCollFunc(undefined8 param_1,int param_2,void *param_3,int param_4,void *param_5)

{
  int iVar1;
  
  iVar1 = param_2;
  if (param_4 <= param_2) {
    iVar1 = param_4;
  }
  iVar1 = memcmp(param_3,param_5,(long)iVar1);
  if (iVar1 == 0) {
    iVar1 = param_2 - param_4;
  }
  return iVar1;
}

