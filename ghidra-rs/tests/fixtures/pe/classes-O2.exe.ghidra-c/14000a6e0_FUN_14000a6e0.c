
longlong FUN_14000a6e0(byte *param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  byte *pbVar1;
  byte *pbVar2;
  short *psVar3;
  byte *pbVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  byte *pbVar9;
  byte *pbVar10;
  bool bVar11;
  
  bVar11 = (*param_1 & 1) != 0;
  pbVar4 = param_1 + 2;
  if (bVar11) {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar8 = (ulonglong)(*param_1 >> 1);
  if (bVar11) {
    uVar8 = *(ulonglong *)(param_1 + 8);
  }
  if (uVar8 < param_3) {
    param_3 = uVar8;
  }
  uVar7 = param_3 + param_4;
  if (uVar8 - param_3 <= param_4) {
    uVar7 = uVar8;
  }
  pbVar2 = pbVar4 + uVar7 * 2;
  pbVar10 = pbVar2;
  if (param_4 - 1 < uVar7) {
    lVar5 = param_2 + param_4 * 2;
    pbVar9 = pbVar2;
    while (pbVar9 != pbVar4 + param_4 * 2 + -2) {
      pbVar1 = pbVar9 + -2;
      pbVar9 = pbVar9 + -2;
      if (*(short *)pbVar1 == *(short *)(lVar5 + -2)) {
        lVar6 = -2;
        do {
          if (param_4 * -2 == lVar6) {
            pbVar10 = pbVar9 + param_4 * -2 + 2;
            goto LAB_14000a793;
          }
          pbVar1 = pbVar9 + lVar6;
          psVar3 = (short *)(lVar5 + -2 + lVar6);
          lVar6 = lVar6 + -2;
        } while (*(short *)pbVar1 == *psVar3);
      }
    }
  }
LAB_14000a793:
  lVar6 = (longlong)pbVar10 - (longlong)pbVar4 >> 1;
  lVar5 = -1;
  if (pbVar10 != pbVar2) {
    lVar5 = lVar6;
  }
  if (param_4 == 0) {
    lVar5 = lVar6;
  }
  return lVar5;
}

