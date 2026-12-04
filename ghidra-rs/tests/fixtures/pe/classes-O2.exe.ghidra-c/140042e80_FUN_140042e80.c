
void FUN_140042e80(longlong param_1,longlong *param_2)

{
  void *pvVar1;
  longlong lVar2;
  ulonglong uVar3;
  undefined8 uVar4;
  
  uVar4 = 0;
  FUN_140041f10(*(longlong *)(param_1 + 0x10),param_2,(uint)(*(byte *)(param_1 + 9) & 0x3f),0);
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 3U) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e3U) {
      uVar3 = lVar2 + 0x3e3U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) goto LAB_140042f7a;
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar1 + lVar2 + 2) = 0x20;
  *(undefined2 *)((longlong)pvVar1 + lVar2) = 0x3f20;
  param_2[2] = param_2[2] + 3;
  uVar4 = CONCAT71((int7)((ulonglong)uVar4 >> 8),0x13);
  FUN_140041f10(*(longlong *)(param_1 + 0x18),param_2,(uint)uVar4,0);
  lVar2 = param_2[2];
  if ((ulonglong)param_2[3] < lVar2 + 3U) {
    uVar3 = param_2[3] * 2;
    if (uVar3 <= lVar2 + 0x3e3U) {
      uVar3 = lVar2 + 0x3e3U;
    }
    param_2[3] = uVar3;
    pvVar1 = realloc((void *)param_2[1],uVar3);
    param_2[1] = (longlong)pvVar1;
    if (pvVar1 == (void *)0x0) {
LAB_140042f7a:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar2 = param_2[2];
  }
  else {
    pvVar1 = (void *)param_2[1];
  }
  *(undefined1 *)((longlong)pvVar1 + lVar2 + 2) = 0x20;
  *(undefined2 *)((longlong)pvVar1 + lVar2) = 0x3a20;
  param_2[2] = param_2[2] + 3;
  FUN_140041f10(*(longlong *)(param_1 + 0x20),param_2,
                (uint)CONCAT71((int7)((ulonglong)uVar4 >> 8),0x11),1);
  return;
}

