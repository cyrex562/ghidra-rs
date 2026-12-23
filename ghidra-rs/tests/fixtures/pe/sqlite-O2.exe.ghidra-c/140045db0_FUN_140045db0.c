
ulonglong FUN_140045db0(longlong param_1)

{
  byte *pbVar1;
  ulonglong uVar2;
  byte bVar3;
  
  pbVar1 = *(byte **)(param_1 + 0x38);
  bVar3 = *pbVar1;
  if (2 < bVar3) {
    uVar2 = FUN_140045e00(pbVar1);
    if ((int)uVar2 != 0) {
      *(undefined4 *)(param_1 + 0x28) = 0;
      goto LAB_140045df0;
    }
    bVar3 = *pbVar1;
  }
  uVar2 = 0;
  *(undefined4 *)(param_1 + 0x28) = 0;
  if (bVar3 == 0) {
    return 0;
  }
LAB_140045df0:
  *(undefined1 *)(param_1 + 2) = 1;
  return uVar2;
}

