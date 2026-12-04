
byte * FUN_14000dc50(byte *param_1,ulonglong param_2,ulonglong param_3,undefined8 param_4)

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
  if (uVar3 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(uVar3,param_2,param_3,param_4);
  }
  if (param_3 == 0xffffffffffffffff) {
    if ((bVar1 & 1) == 0) {
      pbVar2 = param_1 + 2;
      *param_1 = (char)param_2 * '\x02';
    }
    else {
      pbVar2 = *(byte **)(param_1 + 0x10);
      *(ulonglong *)(param_1 + 8) = param_2;
    }
    (pbVar2 + param_2 * 2)[0] = 0;
    (pbVar2 + param_2 * 2)[1] = 0;
  }
  else {
    FUN_14000dcc0(param_1,param_2,param_3);
  }
  return param_1;
}

