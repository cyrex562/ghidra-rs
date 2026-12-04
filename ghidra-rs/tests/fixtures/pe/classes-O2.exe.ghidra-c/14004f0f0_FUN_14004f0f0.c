
void FUN_14004f0f0(longlong param_1,longlong *param_2)

{
  char cVar1;
  byte bVar2;
  void *pvVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong _NewSize;
  ulonglong uVar7;
  undefined8 *puVar8;
  int local_38 [2];
  longlong *local_30;
  
  if (*(char *)(param_1 + 0x1c) != '\0') {
    return;
  }
  *(undefined1 *)(param_1 + 0x1c) = 1;
  FUN_14004f3e0(local_38,param_1,param_2);
  if (local_30 == (longlong *)0x0) goto LAB_14004f2b0;
  (**(code **)(*param_2 + 0x10))(param_2,local_30);
  if (((*(byte *)((longlong)local_30 + 10) & 3) == 0) ||
     (((*(byte *)((longlong)local_30 + 10) & 3) == 2 &&
      (cVar1 = (**(code **)(*local_30 + 8))(local_30,param_2), cVar1 != '\0')))) {
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + 1U) {
      uVar7 = param_2[3] * 2;
      if (uVar7 <= lVar5 + 0x3e1U) {
        uVar7 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar7;
      pvVar3 = realloc((void *)param_2[1],uVar7);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004f2bf;
      lVar5 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x20;
    param_2[2] = param_2[2] + 1;
  }
  bVar2 = *(byte *)((longlong)local_30 + 10);
  if ((bVar2 & 3) == 0) {
LAB_14004f1eb:
    lVar5 = param_2[2];
    if ((ulonglong)param_2[3] < lVar5 + 1U) {
      uVar7 = param_2[3] * 2;
      if (uVar7 <= lVar5 + 0x3e1U) {
        uVar7 = lVar5 + 0x3e1U;
      }
      param_2[3] = uVar7;
      pvVar3 = realloc((void *)param_2[1],uVar7);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) goto LAB_14004f2bf;
      lVar5 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x28;
    param_2[2] = param_2[2] + 1;
  }
  else {
    if ((bVar2 & 3) == 2) {
      cVar1 = (**(code **)(*local_30 + 8))(local_30,param_2);
      if (cVar1 != '\0') goto LAB_14004f1eb;
      bVar2 = *(byte *)((longlong)local_30 + 10);
    }
    bVar2 = bVar2 >> 2 & 3;
    if ((bVar2 == 0) ||
       ((bVar2 == 2 && (cVar1 = (**(code **)(*local_30 + 0x10))(local_30,param_2), cVar1 != '\0'))))
    goto LAB_14004f1eb;
  }
  puVar8 = (undefined8 *)&DAT_140065524;
  if (local_38[0] == 0) {
    puVar8 = (undefined8 *)&DAT_140065522;
  }
  uVar7 = (ulonglong)(local_38[0] != 0);
  lVar6 = param_2[2];
  lVar5 = uVar7 + lVar6;
  if ((ulonglong)param_2[3] < lVar5 + 1U) {
    uVar4 = lVar5 + 0x3e1;
    _NewSize = param_2[3] * 2;
    if (_NewSize <= uVar4) {
      _NewSize = uVar4;
    }
    param_2[3] = _NewSize;
    pvVar3 = realloc((void *)param_2[1],_NewSize);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_14004f2bf:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar6 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  uVar7 = uVar7 + 1;
  FUN_140010230((undefined8 *)(lVar6 + (longlong)pvVar3),puVar8,uVar7);
  param_2[2] = param_2[2] + uVar7;
LAB_14004f2b0:
  *(undefined1 *)(param_1 + 0x1c) = 0;
  return;
}

