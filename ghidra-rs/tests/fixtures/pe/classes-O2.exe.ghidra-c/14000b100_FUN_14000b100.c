
void FUN_14000b100(ulonglong *param_1,longlong param_2,longlong param_3,longlong param_4,
                  longlong param_5,longlong param_6,longlong param_7)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  
  uVar3 = param_2 + param_3;
  if (0x7ffffffffffffff5 < uVar3) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a4b0(param_1,uVar3,param_3,param_4);
  }
  uVar6 = 10;
  if ((*param_1 & 1) != 0) {
    uVar6 = (*param_1 & 0xfffffffffffffffe) - 1;
  }
  uVar4 = uVar6 * 2;
  if (uVar6 * 2 < uVar3) {
    uVar4 = uVar3;
  }
  uVar4 = (uVar4 & 0x7ffffffffffffffc) + 4;
  uVar3 = 0x7ffffffffffffff8;
  if (uVar6 < 0x3ffffffffffffff3) {
    uVar3 = uVar4;
  }
  uVar7 = 0xe;
  if (uVar3 != 0xc) {
    uVar7 = uVar3;
  }
  if ((longlong)uVar7 < 0) {
                    /* WARNING: Subroutine does not return */
    FUN_140001c40(0x3ffffffffffffff2,uVar4,uVar6,param_4);
  }
  puVar2 = (undefined8 *)FUN_140004c30(uVar7 * 2,uVar4,uVar6,param_4);
  uVar3 = *param_1;
  puVar1 = (undefined8 *)param_1[2];
  puVar8 = (undefined8 *)((longlong)param_1 + 2);
  if ((uVar3 & 1) != 0) {
    puVar8 = puVar1;
  }
  if (param_5 != 0) {
    FUN_14000ff70(puVar2,puVar8,param_5 * 2);
  }
  lVar5 = param_4 - (param_6 + param_5);
  if (lVar5 != 0) {
    FUN_14000ff70((undefined8 *)((longlong)puVar2 + param_7 * 2 + param_5 * 2),
                  (undefined8 *)((longlong)puVar8 + param_6 * 2 + param_5 * 2),lVar5 * 2);
  }
  if ((uVar3 & 1) != 0) {
    FUN_140004d10(puVar1);
  }
  *param_1 = uVar7 | 1;
  param_1[1] = 0xffffffffffffffff;
  param_1[2] = (ulonglong)puVar2;
  return;
}

