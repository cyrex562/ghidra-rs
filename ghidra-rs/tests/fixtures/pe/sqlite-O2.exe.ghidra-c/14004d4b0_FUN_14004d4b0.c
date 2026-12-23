
undefined8 FUN_14004d4b0(ulonglong *param_1,ulonglong *param_2)

{
  byte bVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  byte *pbVar4;
  uint uVar5;
  byte local_48 [24];
  byte *local_30;
  
  uVar2 = *param_1;
  if (param_1[8] == 0) {
    uVar5 = (uint)param_1[7];
    if ((uVar2 | (longlong)(int)uVar5) >> 0x20 == 0) {
      uVar2 = (uVar2 & 0xffffffff) % (ulonglong)uVar5;
    }
    else {
      uVar2 = (longlong)uVar2 % (longlong)(int)uVar5;
    }
    if ((uVar2 == 0) || ((int)(uVar5 - (int)uVar2) < 9)) {
      uVar5 = 0;
      do {
        uVar3 = FUN_14004da80(param_1,1,(ulonglong *)&local_30);
        if ((int)uVar3 != 0) {
          return uVar3;
        }
        bVar1 = *local_30;
        local_48[uVar5 & 0xf] = bVar1;
        uVar5 = uVar5 + 1;
      } while ((char)bVar1 < '\0');
      FUN_140029720(local_48,param_2);
      return 0;
    }
    pbVar4 = (byte *)(uVar2 + param_1[6]);
  }
  else {
    pbVar4 = (byte *)(param_1[8] + uVar2);
  }
  uVar2 = FUN_140029720(pbVar4,param_2);
  *param_1 = *param_1 + (uVar2 & 0xff);
  return 0;
}

