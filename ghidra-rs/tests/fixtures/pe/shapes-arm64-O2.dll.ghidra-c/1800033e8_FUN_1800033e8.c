
void FUN_1800033e8(undefined8 *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined4 uVar1;
  undefined1 uVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  undefined8 *puVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  
  if (0xf < param_3) {
    if (param_3 < 0x40) {
      uVar7 = *param_2;
      lVar5 = param_3 - 0x10;
      uVar9 = ((undefined8 *)((longlong)param_2 + lVar5))[1];
      uVar8 = *(undefined8 *)((longlong)param_2 + lVar5);
      uVar3 = param_3 >> 1 & 0x10;
      param_1[1] = param_2[1];
      *param_1 = uVar7;
      uVar7 = *(undefined8 *)((longlong)param_2 + uVar3);
      ((undefined8 *)((longlong)param_1 + uVar3))[1] =
           ((undefined8 *)((longlong)param_2 + uVar3))[1];
      *(undefined8 *)((longlong)param_1 + uVar3) = uVar7;
      puVar4 = (undefined8 *)((longlong)param_2 + (lVar5 - uVar3));
      uVar7 = *puVar4;
      puVar6 = (undefined8 *)((longlong)param_1 + (lVar5 - uVar3));
      puVar6[1] = puVar4[1];
      *puVar6 = uVar7;
      ((undefined8 *)((longlong)param_1 + lVar5))[1] = uVar9;
      *(undefined8 *)((longlong)param_1 + lVar5) = uVar8;
      return;
    }
    uVar7 = *param_2;
    lVar5 = 0x10 - ((ulonglong)param_2 & 0xf);
    uVar3 = param_3 - lVar5 >> 4;
    param_1[1] = param_2[1];
    *param_1 = uVar7;
    puVar4 = (undefined8 *)((longlong)param_1 + lVar5);
    puVar6 = (undefined8 *)((longlong)param_2 + lVar5);
    do {
      uVar7 = *puVar6;
      uVar3 = uVar3 - 1;
      puVar4[1] = puVar6[1];
      *puVar4 = uVar7;
      puVar4 = puVar4 + 2;
      puVar6 = puVar6 + 2;
    } while (uVar3 != 0);
    puVar4 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
    uVar7 = *puVar4;
    puVar6 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
    puVar6[1] = puVar4[1];
    *puVar6 = uVar7;
    return;
  }
  if (3 < param_3) {
    lVar5 = param_3 - 4;
    uVar3 = param_3 >> 1 & 4;
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined4 *)((longlong)param_1 + uVar3) = *(undefined4 *)((longlong)param_2 + uVar3);
    uVar1 = *(undefined4 *)((longlong)param_2 + lVar5);
    *(undefined4 *)((longlong)param_1 + (lVar5 - uVar3)) =
         *(undefined4 *)((longlong)param_2 + (lVar5 - uVar3));
    *(undefined4 *)((longlong)param_1 + lVar5) = uVar1;
    return;
  }
  if (param_3 != 0) {
    uVar2 = *(undefined1 *)((longlong)param_2 + (param_3 - 1));
    *(undefined1 *)param_1 = *(undefined1 *)param_2;
    *(undefined1 *)((longlong)param_1 + (param_3 >> 1)) =
         *(undefined1 *)((longlong)param_2 + (param_3 >> 1));
    *(undefined1 *)((longlong)param_1 + (param_3 - 1)) = uVar2;
  }
  return;
}

