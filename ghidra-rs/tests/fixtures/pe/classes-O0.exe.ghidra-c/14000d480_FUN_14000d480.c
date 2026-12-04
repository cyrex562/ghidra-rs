
int FUN_14000d480(byte *param_1,wchar_t *param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  size_t sVar2;
  ulonglong uVar3;
  wchar_t *pwVar4;
  ulonglong uVar5;
  byte *pbVar6;
  size_t sVar7;
  
  pwVar4 = param_2;
  sVar2 = wcslen(param_2);
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  if (sVar2 == 0xffffffffffffffff) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(uVar3,pwVar4,(ulonglong)bVar1,param_4);
  }
  uVar5 = uVar3;
  if (sVar2 < uVar3) {
    uVar5 = sVar2;
  }
  if (uVar5 != 0) {
    if ((bVar1 & 1) == 0) {
      pbVar6 = param_1 + 2;
    }
    else {
      pbVar6 = *(byte **)(param_1 + 0x10);
    }
    sVar7 = 0;
    do {
      if ((ushort)param_2[sVar7] < (ushort)*(wchar_t *)(pbVar6 + sVar7 * 2)) {
        return 1;
      }
      if ((ushort)*(wchar_t *)(pbVar6 + sVar7 * 2) < (ushort)param_2[sVar7]) {
        return -1;
      }
      sVar7 = sVar7 + 1;
    } while (uVar5 != sVar7);
  }
  return (int)(char)((sVar2 < uVar3) - (uVar3 < sVar2));
}

