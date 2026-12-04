
ulonglong FUN_140007dd0(byte *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  uVar4 = uVar3 - param_4;
  if (uVar3 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140006930((ulonglong)bVar1,param_2,uVar4,param_4);
  }
  if (uVar4 < param_3) {
    param_3 = uVar4;
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_1 + 1;
  }
  else {
    pbVar2 = *(byte **)(param_1 + 0x10);
  }
  FUN_14000ff70(param_2,(undefined8 *)(pbVar2 + param_4),param_3);
  return param_3;
}

