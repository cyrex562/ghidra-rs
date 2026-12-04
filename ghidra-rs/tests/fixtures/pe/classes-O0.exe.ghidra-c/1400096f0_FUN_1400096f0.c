
void FUN_1400096f0(ulonglong *param_1,byte *param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  
  bVar1 = *param_2;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_2 + 8);
  }
  if (uVar3 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140009340(param_1,param_2,param_3,param_4);
  }
  if (uVar3 - param_3 < param_4) {
    param_4 = uVar3 - param_3;
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_2 + 1;
  }
  else {
    pbVar2 = *(byte **)(param_2 + 0x10);
  }
  FUN_14000b140(param_1,(undefined8 *)(pbVar2 + param_3),param_4,param_4);
  return;
}

