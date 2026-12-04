
longlong FUN_14000a7c0(byte *param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  byte *pbVar1;
  byte *pbVar2;
  byte *pbVar3;
  ulonglong uVar4;
  longlong lVar5;
  bool bVar6;
  
  bVar6 = (*param_1 & 1) != 0;
  pbVar3 = param_1 + 2;
  if (bVar6) {
    pbVar3 = *(byte **)(param_1 + 0x10);
  }
  uVar4 = (ulonglong)(*param_1 >> 1);
  if (bVar6) {
    uVar4 = *(ulonglong *)(param_1 + 8);
  }
  lVar5 = -1;
  if ((param_4 != 0) && (param_3 < uVar4)) {
    pbVar1 = pbVar3 + uVar4 * 2;
    pbVar2 = pbVar3 + param_3 * 2;
    do {
      lVar5 = 0;
      do {
        if (*(short *)pbVar2 == *(short *)(param_2 + lVar5)) goto LAB_14000a82c;
        lVar5 = lVar5 + 2;
      } while (param_4 * 2 != lVar5);
      pbVar2 = pbVar2 + 2;
    } while (pbVar2 != pbVar1);
    pbVar2 = pbVar1;
LAB_14000a82c:
    lVar5 = -1;
    if (pbVar2 != pbVar1) {
      lVar5 = (longlong)pbVar2 - (longlong)pbVar3 >> 1;
    }
  }
  return lVar5;
}

