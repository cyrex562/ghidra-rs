
int FUN_14000d5d0(byte *param_1,ulonglong param_2,ulonglong param_3,wchar_t *param_4)

{
  byte bVar1;
  size_t sVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  size_t sVar5;
  wchar_t *pwVar6;
  byte *pbVar7;
  bool bVar8;
  
  uVar4 = param_3;
  pwVar6 = param_4;
  sVar2 = wcslen(param_4);
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  if ((sVar2 == 0xffffffffffffffff) || (bVar8 = uVar3 < param_2, uVar3 = uVar3 - param_2, bVar8)) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(uVar3,(ulonglong)bVar1,uVar4,pwVar6);
  }
  if (uVar3 < param_3) {
    param_3 = uVar3;
  }
  uVar4 = param_3;
  if (sVar2 < param_3) {
    uVar4 = sVar2;
  }
  if (uVar4 != 0) {
    if ((bVar1 & 1) == 0) {
      pbVar7 = param_1 + 2;
    }
    else {
      pbVar7 = *(byte **)(param_1 + 0x10);
    }
    sVar5 = 0;
    do {
      if ((ushort)param_4[sVar5] < (ushort)*(wchar_t *)(pbVar7 + sVar5 * 2 + param_2 * 2)) {
        return 1;
      }
      if ((ushort)*(wchar_t *)(pbVar7 + sVar5 * 2 + param_2 * 2) < (ushort)param_4[sVar5]) {
        return -1;
      }
      sVar5 = sVar5 + 1;
    } while (uVar4 != sVar5);
  }
  return (int)(char)((sVar2 < param_3) - (param_3 < sVar2));
}

