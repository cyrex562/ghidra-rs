
/* WARNING: Removing unreachable block (ram,0x00010000) */
/* WARNING: Removing unreachable block (ram,0x00010024) */

undefined8 point_dist2(int *param_1,int *param_2)

{
  int iVar1;
  
  iVar1 = (*param_1 - *param_2) * (*param_1 - *param_2);
  return CONCAT44(iVar1,(param_1[1] - param_2[1]) * (param_1[1] - param_2[1]) + iVar1);
}

