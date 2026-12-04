
longlong FUN_140007fd0(byte *param_1,longlong param_2,ulonglong param_3,ulonglong param_4)

{
  byte *pbVar1;
  byte *pbVar2;
  byte *pbVar3;
  byte *pbVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  byte *pbVar8;
  byte *pbVar9;
  bool bVar10;
  
  bVar10 = (*param_1 & 1) != 0;
  pbVar4 = param_1 + 1;
  if (bVar10) {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar7 = (ulonglong)(*param_1 >> 1);
  if (bVar10) {
    uVar7 = *(ulonglong *)(param_1 + 8);
  }
  if (uVar7 < param_3) {
    param_3 = uVar7;
  }
  uVar6 = param_3 + param_4;
  if (uVar7 - param_3 <= param_4) {
    uVar6 = uVar7;
  }
  pbVar2 = pbVar4 + uVar6;
  pbVar9 = pbVar2;
  if ((param_4 != 0) && ((longlong)param_4 <= (longlong)uVar6)) {
    pbVar8 = pbVar2;
    while (pbVar8 != pbVar4 + (param_4 - 1)) {
      pbVar1 = pbVar8 + -1;
      pbVar8 = pbVar8 + -1;
      if (*pbVar1 == *(byte *)(param_2 + param_4 + -1)) {
        lVar5 = -1;
        do {
          if (-lVar5 == param_4) {
            pbVar9 = pbVar8 + (1 - param_4);
            goto LAB_140008082;
          }
          pbVar1 = pbVar8 + lVar5;
          pbVar3 = (byte *)(param_2 + param_4 + -1 + lVar5);
          lVar5 = lVar5 + -1;
        } while (*pbVar1 == *pbVar3);
      }
    }
  }
LAB_140008082:
  lVar5 = -1;
  if (pbVar9 != pbVar2) {
    lVar5 = (longlong)pbVar9 - (longlong)pbVar4;
  }
  if (param_4 == 0) {
    lVar5 = (longlong)pbVar9 - (longlong)pbVar4;
  }
  return lVar5;
}

