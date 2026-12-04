
ulonglong FUN_14000cf40(byte *param_1,short param_2,ulonglong param_3)

{
  ulonglong uVar1;
  byte *pbVar2;
  byte *pbVar3;
  longlong lVar4;
  ulonglong uVar5;
  bool bVar6;
  
  bVar6 = (*param_1 & 1) != 0;
  pbVar3 = param_1 + 2;
  if (bVar6) {
    pbVar3 = *(byte **)(param_1 + 0x10);
  }
  uVar5 = (ulonglong)(*param_1 >> 1);
  if (bVar6) {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  uVar1 = 0xffffffffffffffff;
  lVar4 = param_3 - uVar5;
  if (param_3 < uVar5 || lVar4 == 0) {
    if (lVar4 != 0) {
      pbVar2 = pbVar3 + param_3 * 2;
      do {
        if (*(short *)pbVar2 == param_2) goto LAB_14000cf90;
        pbVar2 = pbVar2 + 2;
        lVar4 = lVar4 + 1;
      } while (lVar4 != 0);
    }
    pbVar2 = (byte *)0x0;
LAB_14000cf90:
    uVar1 = -(ulonglong)(pbVar2 == (byte *)0x0) | (longlong)pbVar2 - (longlong)pbVar3 >> 1;
  }
  return uVar1;
}

