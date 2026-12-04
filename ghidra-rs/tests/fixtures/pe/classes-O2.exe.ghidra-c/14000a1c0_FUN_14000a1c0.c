
void FUN_14000a1c0(ulonglong *param_1,ulonglong param_2,ulonglong param_3,byte *param_4,
                  ulonglong param_5,ulonglong param_6)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  
  bVar1 = *param_4;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_4 + 8);
  }
  if (uVar3 < param_5) {
                    /* WARNING: Subroutine does not return */
    FUN_140008f90(param_1,param_2,param_3,param_4);
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_4 + 2;
  }
  else {
    pbVar2 = *(byte **)(param_4 + 0x10);
  }
  if (uVar3 - param_5 < param_6) {
    param_6 = uVar3 - param_5;
  }
  FUN_140009e20(param_1,param_2,param_3,(undefined8 *)(pbVar2 + param_5 * 2),param_6);
  return;
}

