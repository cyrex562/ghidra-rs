
byte * FUN_14000d440(byte *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  byte bVar1;
  byte *pbVar2;
  ulonglong uVar3;
  
  bVar1 = *param_1;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_1 + 8);
  }
  if (uVar3 <= param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(param_1,param_2,uVar3,param_4);
  }
  if ((bVar1 & 1) == 0) {
    pbVar2 = param_1 + 2;
  }
  else {
    pbVar2 = *(byte **)(param_1 + 0x10);
  }
  return pbVar2 + param_2 * 2;
}

