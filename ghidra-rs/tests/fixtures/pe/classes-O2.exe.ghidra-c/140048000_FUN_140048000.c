
void FUN_140048000(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  void *pvVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  longlong lVar9;
  char *pcVar10;
  
  lVar9 = *(longlong *)(param_1 + 0x18);
  (**(code **)(*param_2 + 0x10))(param_2,lVar9);
  if ((*(byte *)(lVar9 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar9);
  }
  lVar9 = param_2[2];
  if ((ulonglong)param_2[3] < lVar9 + 2U) {
    uVar8 = param_2[3] * 2;
    if (uVar8 <= lVar9 + 0x3e2U) {
      uVar8 = lVar9 + 0x3e2U;
    }
    param_2[3] = uVar8;
    pvVar3 = realloc((void *)param_2[1],uVar8);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
    lVar9 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined2 *)((longlong)pvVar3 + lVar9) = 0x3c2e;
  param_2[2] = param_2[2] + 2;
  lVar9 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar9);
  if ((*(byte *)(lVar9 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar9);
  }
  lVar9 = param_2[2];
  if ((ulonglong)param_2[3] < lVar9 + 0xbU) {
    uVar8 = param_2[3] * 2;
    if (uVar8 <= lVar9 + 0x3ebU) {
      uVar8 = lVar9 + 0x3ebU;
    }
    param_2[3] = uVar8;
    pvVar3 = realloc((void *)param_2[1],uVar8);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
    lVar9 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar3 + lVar9) = 0x7366666f20746120;
  *(undefined4 *)((longlong)pvVar3 + lVar9 + 7) = 0x20746573;
  lVar1 = param_2[2];
  lVar9 = lVar1 + 0xb;
  param_2[2] = lVar9;
  uVar8 = *(ulonglong *)(param_1 + 0x28);
  if (uVar8 == 0) {
    if ((ulonglong)param_2[3] < lVar1 + 0xcU) {
      uVar8 = param_2[3] * 2;
      if (uVar8 <= lVar1 + 0x3ecU) {
        uVar8 = lVar1 + 0x3ecU;
      }
      param_2[3] = uVar8;
      pvVar3 = realloc((void *)param_2[1],uVar8);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
      lVar9 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar9) = 0x30;
    uVar8 = 1;
LAB_140048280:
    lVar9 = uVar8 + param_2[2];
    param_2[2] = lVar9;
  }
  else {
    pcVar10 = *(char **)(param_1 + 0x20);
    uVar5 = param_2[3];
    if (*pcVar10 != 'n') {
      if (uVar5 < lVar9 + uVar8) {
        uVar4 = lVar9 + uVar8 + 0x3e0;
        uVar7 = uVar5 * 2;
        if (uVar5 * 2 <= uVar4) {
          uVar7 = uVar4;
        }
        param_2[3] = uVar7;
        pvVar3 = realloc((void *)param_2[1],uVar7);
        param_2[1] = (longlong)pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
        lVar9 = param_2[2];
      }
      else {
        pvVar3 = (void *)param_2[1];
      }
      puVar6 = (undefined8 *)(lVar9 + (longlong)pvVar3);
LAB_140048278:
      FUN_140010230(puVar6,(undefined8 *)pcVar10,uVar8);
      goto LAB_140048280;
    }
    if (uVar5 < lVar1 + 0xcU) {
      uVar8 = uVar5 * 2;
      if (uVar5 * 2 <= lVar1 + 0x3ecU) {
        uVar8 = lVar1 + 0x3ecU;
      }
      param_2[3] = uVar8;
      pvVar3 = realloc((void *)param_2[1],uVar8);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
      lVar9 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar9) = 0x2d;
    lVar1 = param_2[2];
    lVar9 = lVar1 + 1;
    param_2[2] = lVar9;
    uVar8 = *(longlong *)(param_1 + 0x28) - 1;
    if (uVar8 != 0) {
      lVar2 = *(longlong *)(param_1 + 0x20);
      uVar5 = lVar1 + *(longlong *)(param_1 + 0x28);
      if ((ulonglong)param_2[3] < uVar5) {
        uVar5 = uVar5 + 0x3e0;
        uVar7 = param_2[3] * 2;
        if (uVar7 <= uVar5) {
          uVar7 = uVar5;
        }
        param_2[3] = uVar7;
        pvVar3 = realloc((void *)param_2[1],uVar7);
        param_2[1] = (longlong)pvVar3;
        if (pvVar3 == (void *)0x0) goto LAB_1400482dd;
        lVar9 = param_2[2];
      }
      else {
        pvVar3 = (void *)param_2[1];
      }
      puVar6 = (undefined8 *)(lVar9 + (longlong)pvVar3);
      pcVar10 = (char *)(lVar2 + 1);
      goto LAB_140048278;
    }
  }
  if ((ulonglong)param_2[3] < lVar9 + 1U) {
    uVar8 = param_2[3] * 2;
    if (uVar8 <= lVar9 + 0x3e1U) {
      uVar8 = lVar9 + 0x3e1U;
    }
    param_2[3] = uVar8;
    pvVar3 = realloc((void *)param_2[1],uVar8);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_1400482dd:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar9 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar3 + lVar9) = 0x3e;
  param_2[2] = param_2[2] + 1;
  return;
}

