
void FUN_14004d420(longlong param_1,longlong *param_2)

{
  uint uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  (**(code **)(*param_2 + 0x10))(param_2,*(undefined8 *)(param_1 + 0x10));
  uVar1 = *(uint *)(param_1 + 0xc);
  if ((uVar1 & 1) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 6U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e6U) {
        uVar4 = lVar3 + 0x3e6U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004d56d;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined2 *)((longlong)pvVar2 + lVar3 + 4) = 0x7473;
    *(undefined4 *)((longlong)pvVar2 + lVar3) = 0x6e6f6320;
    param_2[2] = param_2[2] + 6;
    uVar1 = *(uint *)(param_1 + 0xc);
  }
  if ((uVar1 & 2) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 9U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e9U) {
        uVar4 = lVar3 + 0x3e9U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) goto LAB_14004d56d;
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6c6974616c6f7620;
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x65;
    param_2[2] = param_2[2] + 9;
    uVar1 = *(uint *)(param_1 + 0xc);
  }
  if ((uVar1 & 4) != 0) {
    lVar3 = param_2[2];
    if ((ulonglong)param_2[3] < lVar3 + 9U) {
      uVar4 = param_2[3] * 2;
      if (uVar4 <= lVar3 + 0x3e9U) {
        uVar4 = lVar3 + 0x3e9U;
      }
      param_2[3] = uVar4;
      pvVar2 = realloc((void *)param_2[1],uVar4);
      param_2[1] = (longlong)pvVar2;
      if (pvVar2 == (void *)0x0) {
LAB_14004d56d:
                    /* WARNING: Subroutine does not return */
        abort();
      }
      lVar3 = param_2[2];
    }
    else {
      pvVar2 = (void *)param_2[1];
    }
    *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6369727473657220;
    *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x74;
    param_2[2] = param_2[2] + 9;
  }
  return;
}

