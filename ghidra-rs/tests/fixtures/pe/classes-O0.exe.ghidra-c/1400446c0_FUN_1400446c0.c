
void FUN_1400446c0(longlong param_1,longlong *param_2)

{
  bool bVar1;
  void *pvVar2;
  ulonglong uVar3;
  ulonglong _NewSize;
  ulonglong uVar4;
  longlong lVar5;
  uint uVar6;
  byte bVar7;
  char *pcVar8;
  
  if ((int)param_2[5] == 0) {
    if (*(longlong *)(param_1 + 0x20) == 2) {
      if (**(short **)(param_1 + 0x18) == 0x3e3e) goto LAB_1400448f5;
      goto LAB_1400446e3;
    }
    if ((*(longlong *)(param_1 + 0x20) != 1) || ((char)**(short **)(param_1 + 0x18) != '>'))
    goto LAB_1400446e3;
LAB_1400448f5:
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(undefined4 *)(param_2 + 5) = 1;
    }
    lVar5 = param_2[2];
    uVar4 = lVar5 + 1;
    if ((ulonglong)param_2[3] < uVar4) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar5 + 0x3e1U) {
        uVar4 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140044958;
      lVar5 = param_2[2];
      uVar4 = lVar5 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar5) = 0x28;
    bVar1 = true;
  }
  else {
LAB_1400446e3:
    bVar1 = false;
  }
  bVar7 = *(byte *)(param_1 + 9) & 0x3f;
  uVar6 = 0xf;
  if (bVar7 != 0x11) {
    uVar6 = (uint)bVar7;
  }
  FUN_140044960(*(longlong *)(param_1 + 0x10),param_2,uVar6,bVar7 != 0x11);
  if (*(longlong *)(param_1 + 0x20) == 1) {
    pcVar8 = *(char **)(param_1 + 0x18);
    uVar4 = 1;
    if (*pcVar8 != ',') goto LAB_14004472b;
LAB_1400447b1:
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + uVar4) {
      uVar3 = lVar5 + uVar4 + 0x3e0;
      _NewSize = param_2[3] * 2;
      if (_NewSize <= uVar3) {
        _NewSize = uVar3;
      }
      param_2[3] = _NewSize;
      pvVar2 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140044958;
      lVar5 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    FUN_140012c40((undefined8 *)(lVar5 + (longlong)pvVar2),(undefined8 *)pcVar8,uVar4);
    lVar5 = uVar4 + param_2[2];
    param_2[2] = lVar5;
  }
  else {
LAB_14004472b:
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + 1U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar5 + 0x3e1U) {
        uVar4 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140044958;
      lVar5 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar2 + lVar5) = 0x20;
    param_2[2] = param_2[2] + 1;
    uVar4 = *(ulonglong *)(param_1 + 0x20);
    if (uVar4 != 0) {
      pcVar8 = *(char **)(param_1 + 0x18);
      goto LAB_1400447b1;
    }
    lVar5 = param_2[2];
  }
  if ((ulonglong)param_2[3] < lVar5 + 1U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar5 + 0x3e1U) {
      uVar4 = lVar5 + 0x3e1U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_140044958;
    lVar5 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar2 + lVar5) = 0x20;
  param_2[2] = param_2[2] + 1;
  FUN_140044960(*(longlong *)(param_1 + 0x28),param_2,(uint)(*(byte *)(param_1 + 9) & 0x3f),
                bVar7 == 0x11);
  if (bVar1) {
    if (*(char *)((longlong)param_2 + 0x2c) == '\x01') {
      *(int *)(param_2 + 5) = (int)param_2[5] + -1;
    }
    lVar5 = param_2[2];
    uVar4 = lVar5 + 1;
    if ((ulonglong)param_2[3] < uVar4) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar5 + 0x3e1U) {
        uVar4 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_140044958:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar5 = param_2[2];
      uVar4 = lVar5 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar5) = 0x29;
  }
  return;
}

