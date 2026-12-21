
undefined8 _rect_grow(undefined8 *param_1,int param_2)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (int)*param_1;
  iVar2 = (int)((ulong)*param_1 >> 0x20);
  param_1[1] = CONCAT44((int)((ulong)param_1[1] >> 0x20) + param_2,(int)param_1[1] + param_2);
  *param_1 = CONCAT44(iVar2 - param_2,iVar1 - param_2);
  return CONCAT44(iVar2 + param_2,iVar1 + param_2);
}

