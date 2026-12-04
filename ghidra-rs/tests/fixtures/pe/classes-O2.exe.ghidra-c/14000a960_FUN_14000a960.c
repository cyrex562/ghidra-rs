
longlong FUN_14000a960(byte *param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  byte *pbVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  longlong lVar6;
  bool bVar7;
  
  bVar7 = (*param_1 & 1) != 0;
  pbVar5 = param_1 + 2;
  if (bVar7) {
    pbVar5 = *(byte **)(param_1 + 0x10);
  }
  uVar2 = (ulonglong)(*param_1 >> 1);
  if (bVar7) {
    uVar2 = *(ulonglong *)(param_1 + 8);
  }
  uVar3 = param_3 + 1;
  if (uVar2 <= param_3) {
    uVar3 = uVar2;
  }
  if (uVar3 != 0) {
    pbVar4 = pbVar5 + uVar3 * 2;
    do {
      pbVar1 = pbVar4 + -2;
      if (param_4 == 0) {
LAB_14000a9da:
        return (longlong)pbVar1 - (longlong)pbVar5 >> 1;
      }
      lVar6 = 0;
      while (*(short *)(param_2 + lVar6 * 2) != *(short *)(pbVar4 + -2)) {
        lVar6 = lVar6 + 1;
        if (param_4 == lVar6) goto LAB_14000a9da;
      }
      pbVar4 = pbVar1;
    } while (pbVar1 != pbVar5);
  }
  return -1;
}

