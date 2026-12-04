
int FUN_14000ab20(byte *param_1,ulonglong param_2,ulonglong param_3,longlong param_4,
                 ulonglong param_5)

{
  byte bVar1;
  ushort uVar2;
  byte *pbVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar5 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar5 = *(ulonglong *)(param_1 + 8);
  }
  if ((param_5 == 0xffffffffffffffff) || (uVar5 < param_2)) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90(param_1,param_2,param_3,param_4);
  }
  if (uVar5 - param_2 < param_3) {
    param_3 = uVar5 - param_2;
  }
  uVar5 = param_3;
  if (param_5 < param_3) {
    uVar5 = param_5;
  }
  if (uVar5 != 0) {
    if ((bVar1 & 1) == 0) {
      pbVar3 = param_1 + 2;
    }
    else {
      pbVar3 = *(byte **)(param_1 + 0x10);
    }
    uVar4 = 0;
    do {
      uVar2 = *(ushort *)(param_4 + uVar4 * 2);
      if (uVar2 < *(ushort *)(pbVar3 + uVar4 * 2 + param_2 * 2)) {
        return 1;
      }
      if (*(ushort *)(pbVar3 + uVar4 * 2 + param_2 * 2) < uVar2) {
        return -1;
      }
      uVar4 = uVar4 + 1;
    } while (uVar5 != uVar4);
  }
  return (int)(char)((param_5 < param_3) - (param_3 < param_5));
}

