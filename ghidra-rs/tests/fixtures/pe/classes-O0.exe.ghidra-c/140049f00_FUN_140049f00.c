
void FUN_140049f00(longlong param_1,longlong *param_2)

{
  longlong *plVar1;
  char cVar2;
  void *pvVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  plVar1 = *(longlong **)(param_1 + 0x10);
  if (plVar1 != (longlong *)0x0) {
    cVar2 = (**(code **)(*plVar1 + 0x20))(plVar1,param_2,param_1 + 0x18);
    if (cVar2 != '\0') {
      return;
    }
    lVar4 = *(longlong *)(param_1 + 0x10);
    (**(code **)(*param_2 + 0x10))(param_2,lVar4);
    if ((*(byte *)(lVar4 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,lVar4);
    }
  }
  lVar4 = param_2[2];
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_14004a00b;
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x7b;
  FUN_140045220((longlong *)(param_1 + 0x18),param_2,uVar5);
  lVar4 = param_2[2];
  uVar5 = lVar4 + 1;
  if ((ulonglong)param_2[3] < uVar5) {
    uVar5 = param_2[3] * 2;
    if (uVar5 <= lVar4 + 0x3e1U) {
      uVar5 = lVar4 + 0x3e1U;
    }
    param_2[3] = uVar5;
    pvVar3 = realloc((void *)param_2[1],uVar5);
    param_2[1] = (longlong)pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_14004a00b:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar4 = param_2[2];
    uVar5 = lVar4 + 1;
  }
  else {
    pvVar3 = (void *)param_2[1];
  }
  param_2[2] = uVar5;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x7d;
  return;
}

