
ulonglong FUN_140007f80(byte *param_1,byte param_2,ulonglong param_3)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  byte *pbVar4;
  bool bVar5;
  
  bVar5 = (*param_1 & 1) != 0;
  pbVar4 = param_1 + 1;
  if (bVar5) {
    pbVar4 = *(byte **)(param_1 + 0x10);
  }
  uVar2 = (ulonglong)(*param_1 >> 1);
  if (bVar5) {
    uVar2 = *(ulonglong *)(param_1 + 8);
  }
  if (uVar2 != 0) {
    uVar3 = param_3 + 1;
    if (uVar2 <= param_3) {
      uVar3 = uVar2;
    }
    while (uVar3 != 0) {
      uVar2 = uVar3 - 1;
      lVar1 = uVar3 - 1;
      uVar3 = uVar2;
      if (pbVar4[lVar1] == param_2) {
        return uVar2;
      }
    }
  }
  return 0xffffffffffffffff;
}

