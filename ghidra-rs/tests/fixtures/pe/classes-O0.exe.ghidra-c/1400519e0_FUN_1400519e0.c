
void FUN_1400519e0(longlong param_1,longlong *param_2)

{
  char cVar1;
  byte bVar2;
  void *pvVar3;
  longlong *plVar4;
  longlong lVar5;
  ulonglong _NewSize;
  
  plVar4 = *(longlong **)(param_1 + 0x10);
  if (((((char)plVar4[1] == '\v') && (lVar5 = plVar4[2], *(char *)(lVar5 + 8) == '\b')) &&
      (*(longlong *)(lVar5 + 0x18) == 0xb)) &&
     (*(longlong *)((longlong)*(longlong **)(lVar5 + 0x10) + 3) == 0x7463656a626f5f63 &&
      **(longlong **)(lVar5 + 0x10) == 0x6a626f5f636a626f)) {
    return;
  }
  bVar2 = *(byte *)((longlong)plVar4 + 10);
  if ((bVar2 & 3) != 0) {
    if ((bVar2 & 3) == 2) {
      cVar1 = (**(code **)(*plVar4 + 8))(plVar4,param_2);
      if (cVar1 != '\0') goto LAB_140051a76;
      plVar4 = *(longlong **)(param_1 + 0x10);
      bVar2 = *(byte *)((longlong)plVar4 + 10);
    }
    bVar2 = bVar2 >> 2 & 3;
    if (bVar2 != 0) {
      if (bVar2 != 2) goto LAB_140051ac1;
      cVar1 = (**(code **)(*plVar4 + 0x10))(plVar4,param_2);
      if (cVar1 == '\0') goto LAB_140051ac1;
    }
  }
LAB_140051a76:
  lVar5 = param_2[2];
  if ((ulonglong)param_2[3] < lVar5 + 1U) {
    _NewSize = param_2[3] * 2;
    if (_NewSize <= lVar5 + 0x3e1U) {
      _NewSize = lVar5 + 0x3e1U;
    }
    param_2[3] = _NewSize;
    pvVar3 = realloc((void *)param_2[1],_NewSize);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar5 = param_2[2];
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x29;
  param_2[2] = param_2[2] + 1;
LAB_140051ac1:
                    /* WARNING: Could not recover jumptable at 0x000140051ad6. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,*(undefined8 *)(param_1 + 0x10));
  return;
}

