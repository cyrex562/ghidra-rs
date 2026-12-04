
void FUN_140049ae0(longlong param_1,longlong *param_2)

{
  ulonglong uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  lVar3 = param_2[2];
  uVar1 = param_2[3];
  uVar4 = lVar3 + 1;
  if (*(char *)(param_1 + 0x20) == '\x01') {
    if (uVar1 < uVar4) {
      uVar4 = uVar1 * 2;
      if (uVar1 * 2 <= lVar3 + 0x3e1U) {
        uVar4 = lVar3 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140049cd0;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x5b;
    lVar3 = *(longlong *)(param_1 + 0x10);
    (**(code **)(*param_2 + 0x10))(param_2,lVar3);
    if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
    }
    lVar3 = param_2[2];
    uVar4 = lVar3 + 1;
    if ((ulonglong)param_2[3] < uVar4) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e1U) {
        uVar4 = lVar3 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140049cd0;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x5d;
  }
  else {
    if (uVar1 < uVar4) {
      uVar4 = uVar1 * 2;
      if (uVar1 * 2 <= lVar3 + 0x3e1U) {
        uVar4 = lVar3 + 0x3e1U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_140049cd0;
      lVar3 = param_2[2];
      uVar4 = lVar3 + 1;
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    param_2[2] = uVar4;
    *(undefined1 *)((longlong)pvVar2 + lVar3) = 0x2e;
    lVar3 = *(longlong *)(param_1 + 0x10);
    (**(code **)(*param_2 + 0x10))(param_2,lVar3);
    if ((*(byte *)(lVar3 + 9) & 0xc0) != 0x40) {
      (**(code **)(*param_2 + 0x18))(param_2,lVar3);
    }
  }
  lVar3 = *(longlong *)(param_1 + 0x18);
  if (1 < (byte)(*(char *)(lVar3 + 8) + 0xafU)) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 3U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e3U) {
        uVar4 = lVar3 + 0x3e3U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_140049cd0:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 2) = 0x20;
    *(undefined2 *)((longlong)pvVar2 + lVar3) = 0x3d20;
    param_2[2] = param_2[2] + 3;
    lVar3 = *(longlong *)(param_1 + 0x18);
  }
  (**(code **)(*param_2 + 0x10))(param_2,lVar3);
  if ((*(byte *)(lVar3 + 9) & 0xc0) == 0x40) {
    return;
  }
                    /* WARNING: Could not recover jumptable at 0x000140049ccd. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,lVar3);
  return;
}

