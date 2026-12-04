
void FUN_14000c670(ulonglong *param_1,ulonglong param_2,byte *param_3,ulonglong param_4,
                  ulonglong param_5)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  
  bVar1 = *param_3;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_3 + 8);
  }
  if (uVar3 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(param_1,param_2,param_3,param_4);
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_3 + 2;
  }
  else {
    pbVar2 = *(byte **)(param_3 + 0x10);
  }
  if (uVar3 - param_4 < param_5) {
    param_5 = uVar3 - param_4;
  }
  FUN_14000c380(param_1,param_2,(undefined8 *)(pbVar2 + param_4 * 2),param_5);
  return;
}

