
void FUN_140045db0(longlong param_1,longlong *param_2)

{
  undefined1 uVar1;
  void *pvVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  uVar1 = *(undefined1 *)((longlong)param_2 + 0x2c);
  *(undefined1 *)((longlong)param_2 + 0x2c) = 1;
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 9U) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3e9U) {
      uVar4 = lVar3 + 0x3e9U;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) goto LAB_140045ea2;
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x6574616c706d6574;
  *(undefined1 *)((longlong)pvVar2 + lVar3 + 8) = 0x3c;
  param_2[2] = param_2[2] + 9;
  FUN_1400427d0((longlong *)(param_1 + 0x18),param_2,lVar3);
  lVar3 = param_2[2];
  if ((ulonglong)param_2[3] < lVar3 + 0xbU) {
    uVar4 = param_2[3] * 2;
    if (uVar4 <= lVar3 + 0x3ebU) {
      uVar4 = lVar3 + 0x3ebU;
    }
    param_2[3] = uVar4;
    pvVar2 = realloc((void *)param_2[1],uVar4);
    param_2[1] = (longlong)pvVar2;
    if (pvVar2 == (void *)0x0) {
LAB_140045ea2:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar3 = param_2[2];
  }
  else {
    pvVar2 = (void *)param_2[1];
  }
  *(undefined8 *)((longlong)pvVar2 + lVar3) = 0x616e65707974203e;
  *(undefined4 *)((longlong)pvVar2 + lVar3 + 7) = 0x20656d61;
  param_2[2] = param_2[2] + 0xb;
  *(undefined1 *)((longlong)param_2 + 0x2c) = uVar1;
  return;
}

