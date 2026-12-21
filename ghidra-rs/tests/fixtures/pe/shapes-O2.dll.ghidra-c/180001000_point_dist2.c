
int point_dist2(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  int iVar2;
  
                    /* 0x1000  28  point_dist2 */
  iVar1 = (int)param_1 - (int)param_2;
  iVar2 = (int)((ulonglong)param_1 >> 0x20) - (int)((ulonglong)param_2 >> 0x20);
  return iVar1 * iVar1 + iVar2 * iVar2;
}

