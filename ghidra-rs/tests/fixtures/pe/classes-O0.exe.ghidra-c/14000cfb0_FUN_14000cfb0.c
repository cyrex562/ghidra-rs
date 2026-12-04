
ulonglong FUN_14000cfb0(byte *param_1,short *param_2,ulonglong param_3,longlong param_4)

{
  byte *pbVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte *pbVar5;
  byte *pbVar6;
  byte *pbVar7;
  bool bVar8;
  
  bVar8 = (*param_1 & 1) != 0;
  pbVar7 = param_1 + 2;
  if (bVar8) {
    pbVar7 = *(byte **)(param_1 + 0x10);
  }
  uVar3 = (ulonglong)(*param_1 >> 1);
  if (bVar8) {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  uVar2 = 0xffffffffffffffff;
  if (param_3 <= uVar3) {
    if (param_4 == 0) {
      uVar2 = param_3;
    }
    else {
      pbVar1 = pbVar7 + uVar3 * 2;
      lVar4 = (longlong)(uVar3 * 2 + param_3 * -2) >> 1;
      pbVar5 = pbVar1;
      if (param_4 <= lVar4) {
        pbVar5 = pbVar7 + param_3 * 2;
        do {
          pbVar6 = pbVar7 + ((uVar3 * 2 + -2) - (longlong)pbVar5);
          lVar4 = lVar4 + 1;
          while (*(short *)pbVar5 != *param_2) {
            pbVar5 = pbVar5 + 2;
            pbVar6 = pbVar6 + -2;
            lVar4 = lVar4 + -1;
            if (param_4 == lVar4) goto LAB_14000d064;
          }
          lVar4 = 0;
          while (*(short *)(pbVar5 + lVar4 * 2) == param_2[lVar4]) {
            lVar4 = lVar4 + 1;
            if (param_4 == lVar4) goto LAB_14000d067;
          }
          pbVar5 = pbVar5 + 2;
          lVar4 = (longlong)pbVar6 >> 1;
        } while (param_4 <= lVar4);
LAB_14000d064:
        pbVar5 = pbVar1;
      }
LAB_14000d067:
      uVar2 = 0xffffffffffffffff;
      if (pbVar5 != pbVar1) {
        uVar2 = (longlong)pbVar5 - (longlong)pbVar7 >> 1;
      }
    }
  }
  return uVar2;
}

