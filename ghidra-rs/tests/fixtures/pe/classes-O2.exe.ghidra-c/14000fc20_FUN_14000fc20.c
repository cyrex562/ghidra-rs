
undefined8 *
FUN_14000fc20(undefined8 *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  code *pcVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar3 = (code *)invalidInstructionException();
    (*pcVar3)();
  }
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar9 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar6 = (param_3 - 4) - uVar9;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((longlong)param_1 + uVar9) = *(undefined4 *)((longlong)param_2 + uVar9);
      *(undefined4 *)((longlong)param_1 + lVar6) = *(undefined4 *)((longlong)param_2 + lVar6);
      *(undefined4 *)((longlong)param_1 + (param_3 - 4)) =
           *(undefined4 *)((longlong)param_2 + (param_3 - 4));
      return param_1;
    }
    if (param_3 != 0) {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      *(undefined1 *)((longlong)param_1 + (param_3 >> 1)) =
           *(undefined1 *)((longlong)param_2 + (param_3 >> 1));
      *(undefined1 *)((longlong)param_1 + (param_3 - 1)) =
           *(undefined1 *)((longlong)param_2 + (param_3 - 1));
    }
    return param_1;
  }
  if (param_3 < 0x40) {
    uVar9 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar6 = (param_3 - 0x10) - uVar9;
    uVar4 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar4;
    uVar4 = ((undefined8 *)((longlong)param_2 + uVar9))[1];
    *(undefined8 *)((longlong)param_1 + uVar9) = *(undefined8 *)((longlong)param_2 + uVar9);
    ((undefined8 *)((longlong)param_1 + uVar9))[1] = uVar4;
    puVar1 = (undefined8 *)((longlong)param_2 + lVar6);
    uVar4 = puVar1[1];
    puVar2 = (undefined8 *)((longlong)param_1 + lVar6);
    *puVar2 = *puVar1;
    puVar2[1] = uVar4;
  }
  else {
    uVar4 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar4;
    uVar9 = (ulonglong)((uint)param_2 & 0xf);
    uVar7 = (uVar9 + param_3) - 0x10 >> 4;
    if (uVar7 - 1 < 3) {
      uVar8 = 0;
    }
    else {
      uVar8 = 0;
      lVar6 = -uVar9;
      do {
        lVar5 = lVar6 + 0x40;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar6 + 0x10);
        uVar4 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar6 + 0x10);
        *puVar2 = *puVar1;
        puVar2[1] = uVar4;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar6 + 0x20);
        uVar4 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar6 + 0x20);
        *puVar2 = *puVar1;
        puVar2[1] = uVar4;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar6 + 0x30);
        uVar4 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar6 + 0x30);
        *puVar2 = *puVar1;
        puVar2[1] = uVar4;
        uVar4 = ((undefined8 *)((longlong)param_2 + lVar5))[1];
        *(undefined8 *)((longlong)param_1 + lVar5) = *(undefined8 *)((longlong)param_2 + lVar5);
        ((undefined8 *)((longlong)param_1 + lVar5))[1] = uVar4;
        uVar8 = uVar8 + 4;
        lVar6 = lVar5;
      } while ((uVar7 & 0xfffffffffffffffc) != uVar8);
      if ((uVar7 & 3) == 0) goto LAB_14000fd83;
    }
    lVar6 = uVar8 * 0x10 - uVar9;
    uVar9 = 0;
    do {
      puVar1 = (undefined8 *)((longlong)param_2 + uVar9 + lVar6 + 0x10);
      uVar4 = puVar1[1];
      puVar2 = (undefined8 *)((longlong)param_1 + uVar9 + lVar6 + 0x10);
      *puVar2 = *puVar1;
      puVar2[1] = uVar4;
      uVar9 = uVar9 + 0x10;
    } while (((uint)uVar7 & 3) << 4 != uVar9);
  }
LAB_14000fd83:
  puVar1 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
  uVar4 = puVar1[1];
  puVar2 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
  *puVar2 = *puVar1;
  puVar2[1] = uVar4;
  return param_1;
}

