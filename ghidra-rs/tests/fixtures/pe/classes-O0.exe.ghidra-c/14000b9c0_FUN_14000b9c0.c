
void FUN_14000b9c0(ulonglong *param_1,byte *param_2,ulonglong param_3,ulonglong param_4)

{
  byte bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  byte *pbVar6;
  
  bVar1 = *param_2;
  if ((bVar1 & 1) == 0) {
    uVar3 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar3 = *(ulonglong *)(param_2 + 8);
  }
  uVar4 = uVar3 - param_3;
  if (uVar3 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_14000b9a0(uVar4,param_2,param_3,param_4);
  }
  uVar3 = param_4;
  if (uVar4 < param_4) {
    uVar3 = uVar4;
  }
  if (0x7ffffffffffffff5 < uVar3) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(uVar4,param_2,param_3,param_4);
  }
  pbVar6 = *(byte **)(param_2 + 0x10);
  if (uVar3 < 0xb) {
    *(char *)param_1 = (char)uVar3 * '\x02';
    puVar5 = (undefined8 *)((longlong)param_1 + 2);
  }
  else {
    uVar2 = (uVar3 & 0x7ffffffffffffffc) + 4;
    uVar4 = 0xe;
    if (uVar2 != 0xc) {
      uVar4 = uVar2;
    }
    puVar5 = (undefined8 *)FUN_140007640(uVar4 * 2,param_2,param_3,param_4);
    *param_1 = uVar4 | 1;
    param_1[1] = uVar3;
    param_1[2] = (ulonglong)puVar5;
  }
  if ((bVar1 & 1) == 0) {
    pbVar6 = param_2 + 2;
  }
  FUN_140012980(puVar5,(undefined8 *)(pbVar6 + param_3 * 2),uVar3 * 2);
  *(undefined2 *)((longlong)puVar5 + uVar3 * 2) = 0;
  return;
}

