
ulonglong FUN_14000cee0(byte *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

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
    FUN_14000b9a0(param_1,param_2,uVar4,param_4);
  }
  if (uVar4 < param_3) {
    param_3 = uVar4;
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_1 + 2;
  }
  else {
    pbVar2 = *(byte **)(param_1 + 0x10);
  }
  FUN_140012980(param_2,(undefined8 *)(pbVar2 + param_4 * 2),param_3 * 2);
  return param_3;
}

