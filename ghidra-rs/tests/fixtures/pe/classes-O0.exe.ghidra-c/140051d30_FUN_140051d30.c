
void FUN_140051d30(longlong param_1,longlong *param_2)

{
  char cVar1;
  byte bVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong _NewSize;
  int local_30 [2];
  longlong *local_28;
  
  if (*(char *)(param_1 + 0x1c) != '\0') {
    return;
  }
  *(undefined1 *)(param_1 + 0x1c) = 1;
  FUN_140051e30(local_30,param_1,param_2);
  if (local_28 == (longlong *)0x0) goto LAB_140051e07;
  bVar2 = *(byte *)((longlong)local_28 + 10);
  if ((bVar2 & 3) == 0) {
LAB_140051db0:
    lVar4 = param_2[2];
    if ((ulonglong)param_2[3] < lVar4 + 1U) {
      _NewSize = param_2[3] * 2;
      if (_NewSize <= lVar4 + 0x3e1U) {
        _NewSize = lVar4 + 0x3e1U;
      }
      param_2[3] = _NewSize;
      pvVar3 = realloc((void *)param_2[1],_NewSize);
      param_2[1] = (longlong)pvVar3;
      if (pvVar3 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar4 = param_2[2];
    }
    else {
      pvVar3 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x29;
    param_2[2] = param_2[2] + 1;
  }
  else {
    if ((bVar2 & 3) == 2) {
      cVar1 = (**(code **)(*local_28 + 8))(local_28,param_2);
      if (cVar1 != '\0') goto LAB_140051db0;
      bVar2 = *(byte *)((longlong)local_28 + 10);
    }
    bVar2 = bVar2 >> 2 & 3;
    if ((bVar2 == 0) ||
       ((bVar2 == 2 && (cVar1 = (**(code **)(*local_28 + 0x10))(local_28,param_2), cVar1 != '\0'))))
    goto LAB_140051db0;
  }
  (**(code **)(*param_2 + 0x18))(param_2,local_28);
LAB_140051e07:
  *(undefined1 *)(param_1 + 0x1c) = 0;
  return;
}

