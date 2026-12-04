
longlong FUN_14000d090(byte *param_1,short param_2,ulonglong param_3)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong lVar4;
  byte *pbVar5;
  ulonglong uVar6;
  bool bVar7;
  
  bVar7 = (*param_1 & 1) != 0;
  pbVar5 = param_1 + 2;
  if (bVar7) {
    pbVar5 = *(byte **)(param_1 + 0x10);
  }
  uVar6 = (ulonglong)(*param_1 >> 1);
  if (bVar7) {
    uVar6 = *(ulonglong *)(param_1 + 8);
  }
  lVar2 = -1;
  if (uVar6 != 0) {
    uVar3 = param_3 + 1;
    if (uVar6 <= param_3) {
      uVar3 = uVar6;
    }
    lVar4 = uVar3 * 2;
    do {
      if (lVar4 == 0) {
        return -1;
      }
      lVar2 = lVar4 + -2;
      lVar1 = lVar4 + -2;
      lVar4 = lVar2;
    } while (*(short *)(pbVar5 + lVar1) != param_2);
    lVar2 = lVar2 >> 1;
  }
  return lVar2;
}

