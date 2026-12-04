
void FUN_140051710(longlong param_1,longlong *param_2)

{
  undefined8 *puVar1;
  char cVar2;
  byte bVar3;
  void *pvVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  longlong *plVar7;
  longlong lVar8;
  longlong lVar9;
  ulonglong _NewSize;
  
  lVar8 = *(longlong *)(param_1 + 0x10);
  if ((((*(char *)(lVar8 + 8) == '\v') &&
       (lVar9 = *(longlong *)(lVar8 + 0x10), *(char *)(lVar9 + 8) == '\b')) &&
      (*(longlong *)(lVar9 + 0x18) == 0xb)) &&
     (*(longlong *)((longlong)*(longlong **)(lVar9 + 0x10) + 3) == 0x7463656a626f5f63 &&
      **(longlong **)(lVar9 + 0x10) == 0x6a626f5f636a626f)) {
    lVar9 = param_2[2];
    if ((ulonglong)param_2[3] < lVar9 + 3U) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar9 + 0x3e3U) {
        uVar5 = lVar9 + 0x3e3U;
      }
      param_2[3] = uVar5;
      pvVar4 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400519d9;
      lVar9 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar9 + 2) = 0x3c;
    *(undefined2 *)((longlong)pvVar4 + lVar9) = 0x6469;
    lVar9 = param_2[2] + 3;
    param_2[2] = lVar9;
    uVar5 = *(ulonglong *)(lVar8 + 0x20);
    if (uVar5 != 0) {
      puVar1 = *(undefined8 **)(lVar8 + 0x18);
      if ((ulonglong)param_2[3] < lVar9 + uVar5) {
        uVar6 = lVar9 + uVar5 + 0x3e0;
        _NewSize = param_2[3] * 2;
        if (_NewSize <= uVar6) {
          _NewSize = uVar6;
        }
        param_2[3] = _NewSize;
        pvVar4 = realloc((void *)param_2[1],_NewSize);
        param_2[1] = (longlong)pvVar4;
        if (pvVar4 == (void *)0x0) goto LAB_1400519d9;
        lVar9 = param_2[2];
      }
      else {
        pvVar4 = (void *)param_2[1];
      }
      FUN_140012c40((undefined8 *)(lVar9 + (longlong)pvVar4),puVar1,uVar5);
      lVar9 = uVar5 + param_2[2];
      param_2[2] = lVar9;
    }
    if ((ulonglong)param_2[3] < lVar9 + 1U) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar9 + 0x3e1U) {
        uVar5 = lVar9 + 0x3e1U;
      }
      param_2[3] = uVar5;
      pvVar4 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400519d9;
      lVar9 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar9) = 0x3e;
    goto LAB_1400518bb;
  }
  (**(code **)(*param_2 + 0x10))(param_2);
  plVar7 = *(longlong **)(param_1 + 0x10);
  if ((*(byte *)((longlong)plVar7 + 10) & 3) == 0) {
LAB_14005178e:
    lVar8 = param_2[2];
    if ((ulonglong)param_2[3] < lVar8 + 1U) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar8 + 0x3e1U) {
        uVar5 = lVar8 + 0x3e1U;
      }
      param_2[3] = uVar5;
      pvVar4 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400519d9;
      lVar8 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar8) = 0x20;
    param_2[2] = param_2[2] + 1;
  }
  else if ((*(byte *)((longlong)plVar7 + 10) & 3) == 2) {
    cVar2 = (**(code **)(*plVar7 + 8))(plVar7,param_2);
    if (cVar2 != '\0') goto LAB_14005178e;
  }
  plVar7 = *(longlong **)(param_1 + 0x10);
  bVar3 = *(byte *)((longlong)plVar7 + 10);
  if ((bVar3 & 3) == 0) {
LAB_140051822:
    lVar8 = param_2[2];
    if ((ulonglong)param_2[3] < lVar8 + 1U) {
      uVar5 = param_2[3] * 2;
      if (uVar5 <= lVar8 + 0x3e1U) {
        uVar5 = lVar8 + 0x3e1U;
      }
      param_2[3] = uVar5;
      pvVar4 = realloc((void *)param_2[1],uVar5);
      param_2[1] = (longlong)pvVar4;
      if (pvVar4 == (void *)0x0) goto LAB_1400519d9;
      lVar8 = param_2[2];
    }
    else {
      pvVar4 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar4 + lVar8) = 0x28;
    param_2[2] = param_2[2] + 1;
  }
  else {
    if ((bVar3 & 3) == 2) {
      cVar2 = (**(code **)(*plVar7 + 8))(plVar7,param_2);
      if (cVar2 != '\0') goto LAB_140051822;
      plVar7 = *(longlong **)(param_1 + 0x10);
      bVar3 = *(byte *)((longlong)plVar7 + 10);
    }
    bVar3 = bVar3 >> 2 & 3;
    if (bVar3 == 0) goto LAB_140051822;
    if (bVar3 == 2) {
      cVar2 = (**(code **)(*plVar7 + 0x10))(plVar7,param_2);
      if (cVar2 != '\0') goto LAB_140051822;
    }
  }
  lVar8 = param_2[2];
  if ((ulonglong)param_2[3] < lVar8 + 1U) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar8 + 0x3e1U) {
      uVar5 = lVar8 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar4 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar4;
    if (pvVar4 == (void *)0x0) {
LAB_1400519d9:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar8 = param_2[2];
  }
  else {
    pvVar4 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar4 + lVar8) = 0x2a;
LAB_1400518bb:
  param_2[2] = param_2[2] + 1;
  return;
}

