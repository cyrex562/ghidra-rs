
void FUN_14000c040(ulonglong *param_1,longlong param_2,longlong param_3,longlong param_4,
                  longlong param_5,longlong param_6,longlong param_7,undefined8 *param_8)

{
  undefined8 *puVar1;
  code *pcVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  
  uVar4 = param_2 + param_3;
  if (0x7ffffffffffffff5 < uVar4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(param_1,uVar4,param_3,param_4);
  }
  uVar8 = 10;
  if ((*param_1 & 1) != 0) {
    uVar8 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  uVar5 = uVar8 * 2;
  if (uVar8 * 2 < uVar4) {
    uVar5 = uVar4;
  }
  uVar5 = (uVar5 & 0x7ffffffffffffffc) + 4;
  uVar4 = 0x7ffffffffffffff8;
  if (uVar8 < 0x3ffffffffffffff3) {
    uVar4 = uVar5;
  }
  uVar7 = 0xe;
  if (uVar4 != 0xc) {
    uVar7 = uVar4;
  }
  if ((longlong)uVar7 < 0) {
    FUN_140004220(0x3ffffffffffffff2,uVar5,uVar8,param_4);
    pcVar2 = (code *)swi(3);
    (*pcVar2)();
    return;
  }
  puVar3 = (undefined8 *)FUN_140007640(uVar7 * 2,uVar5,uVar8,param_4);
  uVar4 = *param_1;
  puVar1 = (undefined8 *)param_1[2];
  puVar9 = (undefined8 *)((longlong)param_1 + 2);
  if ((uVar4 & 1) != 0) {
    puVar9 = puVar1;
  }
  if (param_5 != 0) {
    FUN_140012980(puVar3,puVar9,param_5 * 2);
  }
  if (param_7 != 0) {
    FUN_140012c40((undefined8 *)((longlong)puVar3 + param_5 * 2),param_8,param_7 * 2);
  }
  lVar6 = param_4 - (param_6 + param_5);
  if (lVar6 != 0) {
    FUN_140012980((undefined8 *)((longlong)puVar3 + param_7 * 2 + param_5 * 2),
                  (undefined8 *)((longlong)puVar9 + param_6 * 2 + param_5 * 2),lVar6 * 2);
  }
  uVar8 = param_7 + param_5 + lVar6;
  *(undefined2 *)((longlong)puVar3 + uVar8 * 2) = 0;
  if ((uVar4 & 1) != 0) {
    FUN_140007720(puVar1);
  }
  *param_1 = uVar7 | 1;
  param_1[1] = uVar8;
  param_1[2] = (ulonglong)puVar3;
  return;
}

