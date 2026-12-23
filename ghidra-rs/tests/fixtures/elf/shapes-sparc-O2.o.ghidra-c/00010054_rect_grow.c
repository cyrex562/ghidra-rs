
/* WARNING: Removing unreachable block (ram,0x00010054) */
/* WARNING: Removing unreachable block (ram,0x00010088) */

undefined8 rect_grow(int *param_1,int param_2)

{
  int iVar1;
  
  *param_1 = *param_1 - param_2;
  param_1[1] = param_1[1] - param_2;
  param_1[2] = param_1[2] + param_2;
  iVar1 = param_1[3];
  param_1[3] = iVar1 + param_2;
  return CONCAT44(iVar1 + param_2,param_1);
}

