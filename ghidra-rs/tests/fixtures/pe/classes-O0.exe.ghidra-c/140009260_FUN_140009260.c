
void FUN_140009260(ulonglong *param_1,byte *param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  byte *pbVar6;
  
  bVar1 = *param_2;
  if ((bVar1 & 1) == 0) {
    uVar2 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar2 = *(ulonglong *)(param_2 + 8);
  }
  if (uVar2 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_140009340(param_1,param_2,param_3,param_4);
  }
  uVar4 = param_4;
  if (uVar2 - param_3 < param_4) {
    uVar4 = uVar2 - param_3;
  }
  if (0xfffffffffffffff6 < uVar4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a7c0(param_1,param_2,param_3,param_4);
  }
  pbVar6 = *(byte **)(param_2 + 0x10);
  if (uVar4 < 0x17) {
    *(char *)param_1 = (char)uVar4 * '\x02';
    puVar5 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar3 = (uVar4 & 0xfffffffffffffff8) + 8;
    uVar2 = 0x1a;
    if (uVar3 != 0x18) {
      uVar2 = uVar3;
    }
    puVar5 = (undefined8 *)FUN_140007640(uVar2,param_2,param_3,param_4);
    *param_1 = uVar2 | 1;
    param_1[1] = uVar4;
    param_1[2] = (ulonglong)puVar5;
  }
  if ((bVar1 & 1) == 0) {
    pbVar6 = param_2 + 1;
  }
  FUN_140012980(puVar5,(undefined8 *)(pbVar6 + param_3),uVar4);
  *(undefined1 *)((longlong)puVar5 + uVar4) = 0;
  return;
}

