
void FUN_14000288c(undefined8 *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  undefined4 uVar1;
  undefined1 uVar2;
  code *pcVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  longlong lVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x14000299c);
    (*pcVar3)();
  }
  if (param_3 < 0x10) {
    if (3 < param_3) {
      lVar6 = param_3 - 4;
      uVar4 = param_3 >> 1 & 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((longlong)param_1 + uVar4) = *(undefined4 *)((longlong)param_2 + uVar4);
      uVar1 = *(undefined4 *)((longlong)param_2 + lVar6);
      *(undefined4 *)((longlong)param_1 + (lVar6 - uVar4)) =
           *(undefined4 *)((longlong)param_2 + (lVar6 - uVar4));
      *(undefined4 *)((longlong)param_1 + lVar6) = uVar1;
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
  if (param_3 < 0x40) {
    uVar8 = *param_2;
    lVar6 = param_3 - 0x10;
    uVar10 = ((undefined8 *)((longlong)param_2 + lVar6))[1];
    uVar9 = *(undefined8 *)((longlong)param_2 + lVar6);
    uVar4 = param_3 >> 1 & 0x10;
    param_1[1] = param_2[1];
    *param_1 = uVar8;
    uVar8 = *(undefined8 *)((longlong)param_2 + uVar4);
    ((undefined8 *)((longlong)param_1 + uVar4))[1] = ((undefined8 *)((longlong)param_2 + uVar4))[1];
    *(undefined8 *)((longlong)param_1 + uVar4) = uVar8;
    puVar5 = (undefined8 *)((longlong)param_2 + (lVar6 - uVar4));
    uVar8 = *puVar5;
    puVar7 = (undefined8 *)((longlong)param_1 + (lVar6 - uVar4));
    puVar7[1] = puVar5[1];
    *puVar7 = uVar8;
    ((undefined8 *)((longlong)param_1 + lVar6))[1] = uVar10;
    *(undefined8 *)((longlong)param_1 + lVar6) = uVar9;
    return;
  }
  uVar8 = *param_2;
  lVar6 = 0x10 - ((ulonglong)param_2 & 0xf);
  uVar4 = param_3 - lVar6 >> 4;
  param_1[1] = param_2[1];
  *param_1 = uVar8;
  puVar5 = (undefined8 *)((longlong)param_1 + lVar6);
  puVar7 = (undefined8 *)((longlong)param_2 + lVar6);
  do {
    uVar8 = *puVar7;
    uVar4 = uVar4 - 1;
    puVar5[1] = puVar7[1];
    *puVar5 = uVar8;
    puVar5 = puVar5 + 2;
    puVar7 = puVar7 + 2;
  } while (uVar4 != 0);
  puVar5 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
  uVar8 = *puVar5;
  puVar7 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
  puVar7[1] = puVar5[1];
  *puVar7 = uVar8;
  return;
}

