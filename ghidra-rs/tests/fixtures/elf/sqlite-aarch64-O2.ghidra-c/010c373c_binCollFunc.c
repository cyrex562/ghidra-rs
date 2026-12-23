
int binCollFunc(undefined8 param_1,int param_2,u8 *param_3,int param_4,u8 *param_5)

{
  int iVar1;
  c_int cVar2;
  
  iVar1 = param_2;
  if (param_4 <= param_2) {
    iVar1 = param_4;
  }
  cVar2 = memcmp(param_3,param_5,(long)iVar1);
  iVar1 = param_2 - param_4;
  if (cVar2 != 0) {
    iVar1 = cVar2;
  }
  return iVar1;
}

