
undefined8
sqlite3BtreeSetPageSize_isra_0
          (undefined8 param_1,undefined8 *param_2,uint param_3,uint param_4,int param_5)

{
  undefined8 uVar1;
  uint uVar2;
  
  param_2[1] = param_1;
  *(char *)((long)param_2 + 0x26) = (char)param_4;
  if ((*(byte *)(param_2 + 5) & 2) != 0) {
    return 8;
  }
  uVar2 = *(int *)((long)param_2 + 0x34) - *(int *)(param_2 + 7);
  if ((int)uVar2 < (int)param_4) {
    uVar2 = param_4;
  }
  if ((param_3 - 0x200 < 0xfe01) && ((param_3 - 1 & param_3) == 0)) {
    if ((0x20 < (int)uVar2) && (param_3 == 0x200)) {
      param_3 = 0x400;
    }
    *(uint *)((long)param_2 + 0x34) = param_3;
    if (param_2[0x11] != 0) {
      param_2[0x11] = param_2[0x11] + -4;
      pcache1Free();
      param_2[0x11] = 0;
    }
  }
  uVar1 = sqlite3PagerSetPagesize(*param_2,(long)param_2 + 0x34,uVar2);
  *(uint *)(param_2 + 7) = *(int *)((long)param_2 + 0x34) - (uVar2 & 0xffff);
  if (param_5 != 0) {
    *(ushort *)(param_2 + 5) = *(ushort *)(param_2 + 5) | 2;
  }
  return uVar1;
}

