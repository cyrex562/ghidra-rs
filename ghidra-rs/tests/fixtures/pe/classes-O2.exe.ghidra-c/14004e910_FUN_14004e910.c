
void FUN_14004e910(longlong param_1,longlong *param_2)

{
  char cVar1;
  byte bVar2;
  void *pvVar3;
  longlong *plVar4;
  longlong lVar5;
  ulonglong uVar6;
  
  (**(code **)(*param_2 + 0x10))(param_2,*(undefined8 *)(param_1 + 0x18));
  plVar4 = *(longlong **)(param_1 + 0x18);
  bVar2 = *(byte *)((longlong)plVar4 + 10);
  if ((bVar2 & 3) == 0) {
LAB_14004e974:
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + 1U) {
      uVar6 = param_2[3] * 2;
      if (uVar6 <= lVar5 + 0x3e1U) {
        uVar6 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar6;
      pvVar3 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004ea93;
      *(undefined1 *)((longlong)pvVar3 + param_2[2]) = 0x28;
    }
    else {
      *(undefined1 *)(param_2[1] + lVar5) = 0x28;
    }
  }
  else {
    if ((bVar2 & 3) == 2) {
      cVar1 = (**(code **)(*plVar4 + 8))(plVar4,param_2);
      if (cVar1 != '\0') goto LAB_14004e974;
      plVar4 = *(longlong **)(param_1 + 0x18);
      bVar2 = *(byte *)((longlong)plVar4 + 10);
    }
    bVar2 = bVar2 >> 2 & 3;
    if (bVar2 == 0) goto LAB_14004e974;
    if (bVar2 == 2) {
      cVar1 = (**(code **)(*plVar4 + 0x10))(plVar4,param_2);
      if (cVar1 != '\0') goto LAB_14004e974;
    }
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + 1U) {
      uVar6 = param_2[3] * 2;
      if (uVar6 <= lVar5 + 0x3e1U) {
        uVar6 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar6;
      pvVar3 = realloc((void *)param_2[1],uVar6);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004ea93;
      lVar5 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x20;
  }
  param_2[2] = param_2[2] + 1;
  lVar5 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar5);
  if ((*(byte *)(lVar5 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar5);
  }
  lVar5 = param_2[2];
  if ((ulonglong)param_2[3] < lVar5 + 3U) {
    uVar6 = param_2[3] * 2;
    if (uVar6 <= lVar5 + 0x3e3U) {
      uVar6 = lVar5 + 0x3e3U;
    }
    param_2[3] = uVar6;
    pvVar3 = realloc((void *)param_2[1],uVar6);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_14004ea93:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar5 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar3 + lVar5 + 2) = 0x2a;
  *(undefined2 *)((longlong)pvVar3 + lVar5) = 0x3a3a;
  param_2[2] = param_2[2] + 3;
  return;
}

