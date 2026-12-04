
void FUN_140012c40(undefined8 *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar8 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar5 = (param_3 - 4) - uVar8;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)((longlong)param_1 + uVar8) = *(undefined4 *)((longlong)param_2 + uVar8);
      *(undefined4 *)((longlong)param_1 + lVar5) = *(undefined4 *)((longlong)param_2 + lVar5);
      *(undefined4 *)((longlong)param_1 + (param_3 - 4)) =
           *(undefined4 *)((longlong)param_2 + (param_3 - 4));
      return;
    }
    if (param_3 != 0) {
      *(undefined1 *)param_1 = *(undefined1 *)param_2;
      *(undefined1 *)((longlong)param_1 + (param_3 >> 1)) =
           *(undefined1 *)((longlong)param_2 + (param_3 >> 1));
      *(undefined1 *)((longlong)param_1 + (param_3 - 1)) =
           *(undefined1 *)((longlong)param_2 + (param_3 - 1));
    }
    return;
  }
  if (param_3 < 0x40) {
    uVar8 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar5 = (param_3 - 0x10) - uVar8;
    uVar3 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar3;
    uVar3 = ((undefined8 *)((longlong)param_2 + uVar8))[1];
    *(undefined8 *)((longlong)param_1 + uVar8) = *(undefined8 *)((longlong)param_2 + uVar8);
    ((undefined8 *)((longlong)param_1 + uVar8))[1] = uVar3;
    puVar1 = (undefined8 *)((longlong)param_2 + lVar5);
    uVar3 = puVar1[1];
    puVar2 = (undefined8 *)((longlong)param_1 + lVar5);
    *puVar2 = *puVar1;
    puVar2[1] = uVar3;
  }
  else {
    uVar3 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar3;
    uVar8 = (ulonglong)((uint)param_2 & 0xf);
    uVar6 = (uVar8 + param_3) - 0x10 >> 4;
    if (uVar6 - 1 < 3) {
      uVar7 = 0;
    }
    else {
      uVar7 = 0;
      lVar5 = -uVar8;
      do {
        lVar4 = lVar5 + 0x40;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar5 + 0x10);
        uVar3 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar5 + 0x10);
        *puVar2 = *puVar1;
        puVar2[1] = uVar3;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar5 + 0x20);
        uVar3 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar5 + 0x20);
        *puVar2 = *puVar1;
        puVar2[1] = uVar3;
        puVar1 = (undefined8 *)((longlong)param_2 + lVar5 + 0x30);
        uVar3 = puVar1[1];
        puVar2 = (undefined8 *)((longlong)param_1 + lVar5 + 0x30);
        *puVar2 = *puVar1;
        puVar2[1] = uVar3;
        uVar3 = ((undefined8 *)((longlong)param_2 + lVar4))[1];
        *(undefined8 *)((longlong)param_1 + lVar4) = *(undefined8 *)((longlong)param_2 + lVar4);
        ((undefined8 *)((longlong)param_1 + lVar4))[1] = uVar3;
        uVar7 = uVar7 + 4;
        lVar5 = lVar4;
      } while ((uVar6 & 0xfffffffffffffffc) != uVar7);
      if ((uVar6 & 3) == 0) goto LAB_140012d93;
    }
    lVar5 = uVar7 * 0x10 - uVar8;
    uVar8 = 0;
    do {
      puVar1 = (undefined8 *)((longlong)param_2 + uVar8 + lVar5 + 0x10);
      uVar3 = puVar1[1];
      puVar2 = (undefined8 *)((longlong)param_1 + uVar8 + lVar5 + 0x10);
      *puVar2 = *puVar1;
      puVar2[1] = uVar3;
      uVar8 = uVar8 + 0x10;
    } while (((uint)uVar6 & 3) << 4 != uVar8);
  }
LAB_140012d93:
  puVar1 = (undefined8 *)((longlong)param_2 + (param_3 - 0x10));
  uVar3 = puVar1[1];
  puVar2 = (undefined8 *)((longlong)param_1 + (param_3 - 0x10));
  *puVar2 = *puVar1;
  puVar2[1] = uVar3;
  return;
}

