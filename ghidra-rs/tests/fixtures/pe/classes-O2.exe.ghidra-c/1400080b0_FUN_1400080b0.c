
longlong FUN_1400080b0(byte *param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  longlong lVar1;
  byte *pbVar2;
  ulonglong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  bool bVar6;
  
  bVar6 = (*param_1 & 1) != 0;
  pbVar5 = param_1 + 1;
  if (bVar6) {
    pbVar5 = *(byte **)(param_1 + 0x10);
  }
  uVar3 = (ulonglong)(*param_1 >> 1);
  if (bVar6) {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  lVar1 = -1;
  if ((param_4 != 0) && (param_3 < uVar3)) {
    pbVar4 = pbVar5 + uVar3;
    pbVar2 = pbVar5 + param_3;
    do {
      lVar1 = 0;
      do {
        if (*pbVar2 == *(byte *)(param_2 + lVar1)) goto LAB_14000810a;
        lVar1 = lVar1 + 1;
      } while (param_4 != lVar1);
      pbVar2 = pbVar2 + 1;
    } while (pbVar2 != pbVar4);
    pbVar2 = pbVar4;
LAB_14000810a:
    lVar1 = -1;
    if (pbVar2 != pbVar4) {
      lVar1 = (longlong)pbVar2 - (longlong)pbVar5;
    }
  }
  return lVar1;
}

