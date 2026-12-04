
ulonglong FUN_14000d2f0(byte *param_1,longlong param_2,ulonglong param_3,longlong param_4)

{
  ulonglong uVar1;
  byte *pbVar2;
  longlong lVar3;
  byte *pbVar4;
  ulonglong uVar5;
  bool bVar6;
  
  bVar6 = (*param_1 & 1) != 0;
  pbVar4 = param_1 + 2;
  if (bVar6) {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar5 = (ulonglong)(*param_1 >> 1);
  if (bVar6) {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  uVar1 = 0xffffffffffffffff;
  if (param_3 < uVar5) {
    if (param_4 == 0) {
      uVar1 = param_3;
    }
    else {
      pbVar2 = pbVar4 + param_3 * 2;
      do {
        lVar3 = 0;
        while (*(short *)(param_2 + lVar3 * 2) != *(short *)pbVar2) {
          lVar3 = lVar3 + 1;
          if (param_4 == lVar3) {
            return (longlong)pbVar2 - (longlong)pbVar4 >> 1;
          }
        }
        pbVar2 = pbVar2 + 2;
      } while (pbVar2 != pbVar4 + uVar5 * 2);
    }
  }
  return uVar1;
}

