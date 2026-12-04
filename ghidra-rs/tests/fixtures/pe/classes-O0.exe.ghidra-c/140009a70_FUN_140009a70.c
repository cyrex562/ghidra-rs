
void FUN_140009a70(ulonglong *param_1,longlong param_2,longlong param_3,longlong param_4,
                  ulonglong param_5,longlong param_6,ulonglong param_7,undefined8 *param_8)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  
  uVar4 = param_2 + param_3;
  if (0xfffffffffffffff6 < uVar4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a7c0(param_1,uVar4,param_3,param_4);
  }
  uVar3 = 0x16;
  if ((*param_1 & 1) != 0) {
    uVar3 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  uVar5 = uVar3 * 2;
  if (uVar3 * 2 < uVar4) {
    uVar5 = uVar4;
  }
  uVar4 = 0xfffffffffffffff8;
  if (uVar3 < 0x7ffffffffffffff4) {
    uVar4 = (uVar5 & 0xfffffffffffffff8) + 8;
  }
  uVar3 = 0x1a;
  if (uVar4 != 0x18) {
    uVar3 = uVar4;
  }
  puVar2 = (undefined8 *)FUN_140007640(uVar3,0x7ffffffffffffff3,param_3,param_4);
  uVar4 = *param_1;
  puVar1 = (undefined8 *)param_1[2];
  puVar6 = (undefined8 *)((longlong)param_1 + 1);
  if ((uVar4 & 1) != 0) {
    puVar6 = puVar1;
  }
  if (param_5 != 0) {
    FUN_140012980(puVar2,puVar6,param_5);
  }
  if (param_7 != 0) {
    FUN_140012c40((undefined8 *)((longlong)puVar2 + param_5),param_8,param_7);
  }
  uVar5 = param_4 - (param_6 + param_5);
  if (uVar5 != 0) {
    FUN_140012980((undefined8 *)((longlong)puVar2 + param_7 + param_5),
                  (undefined8 *)((longlong)puVar6 + param_6 + param_5),uVar5);
  }
  uVar5 = param_7 + param_5 + uVar5;
  *(undefined1 *)((longlong)puVar2 + uVar5) = 0;
  if ((uVar4 & 1) != 0) {
    FUN_140007720(puVar1);
  }
  *param_1 = uVar3 | 1;
  param_1[1] = uVar5;
  param_1[2] = (ulonglong)puVar2;
  return;
}

