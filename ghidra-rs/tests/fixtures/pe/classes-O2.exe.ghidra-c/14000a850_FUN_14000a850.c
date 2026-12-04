
longlong FUN_14000a850(byte *param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  byte *pbVar1;
  byte bVar2;
  ulonglong uVar3;
  byte *pbVar4;
  byte *pbVar5;
  ulonglong uVar6;
  longlong lVar7;
  
  bVar2 = *param_1;
  if ((bVar2 & 1) == 0) {
    pbVar5 = param_1 + 2;
  }
  else {
    pbVar5 = *(byte **)(param_1 + 0x10);
  }
  if (param_4 != 0) {
    if ((bVar2 & 1) == 0) {
      uVar6 = (ulonglong)(bVar2 >> 1);
    }
    else {
      uVar6 = *(ulonglong *)(param_1 + 8);
    }
    uVar3 = param_3 + 1;
    if (uVar6 <= param_3) {
      uVar3 = uVar6;
    }
    if (uVar3 != 0) {
      pbVar4 = pbVar5 + uVar3 * 2;
      do {
        pbVar1 = pbVar4 + -2;
        pbVar4 = pbVar4 + -2;
        lVar7 = 0;
        do {
          if (*(short *)(param_2 + lVar7 * 2) == *(short *)pbVar1) {
            return (longlong)pbVar4 - (longlong)pbVar5 >> 1;
          }
          lVar7 = lVar7 + 1;
        } while (param_4 != lVar7);
      } while (pbVar4 != pbVar5);
    }
  }
  return -1;
}

