
void FUN_140046d80(longlong *param_1)

{
  longlong lVar1;
  longlong *plVar2;
  void *pvVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  undefined **local_38;
  undefined2 local_30;
  undefined1 local_2e;
  undefined8 local_28;
  
  lVar1 = *param_1;
  lVar5 = param_1[1];
  if (*(char *)(lVar1 + 0x2c) == '\x01') {
    *(int *)(lVar1 + 0x28) = *(int *)(lVar1 + 0x28) + 1;
  }
  lVar4 = *(longlong *)(lVar1 + 0x10);
  uVar6 = lVar4 + 1;
  if (*(ulonglong *)(lVar1 + 0x18) < uVar6) {
    uVar6 = *(ulonglong *)(lVar1 + 0x18) * 2;
    if (uVar6 <= lVar4 + 0x3e1U) {
      uVar6 = lVar4 + 0x3e1U;
    }
    *(ulonglong *)(lVar1 + 0x18) = uVar6;
    pvVar3 = realloc(*(void **)(lVar1 + 8),uVar6);
    *(void **)(lVar1 + 8) = pvVar3;
    if (pvVar3 == (void *)0x0) goto LAB_140046e9b;
    lVar4 = *(longlong *)(lVar1 + 0x10);
    uVar6 = lVar4 + 1;
  }
  else {
    pvVar3 = *(void **)(lVar1 + 8);
  }
  *(ulonglong *)(lVar1 + 0x10) = uVar6;
  *(undefined1 *)((longlong)pvVar3 + lVar4) = 0x28;
  local_28 = *(undefined8 *)(lVar5 + 0x10);
  local_30 = 0x402a;
  local_2e = 5;
  local_38 = &PTR_FUN_140062c48;
  plVar2 = (longlong *)*param_1;
  (**(code **)(*plVar2 + 0x10))(plVar2,&local_38);
  if ((local_30._1_1_ & 0xc0) != 0x40) {
    (**(code **)(*plVar2 + 0x18))(plVar2,&local_38);
  }
  lVar1 = *param_1;
  if (*(char *)(lVar1 + 0x2c) == '\x01') {
    *(int *)(lVar1 + 0x28) = *(int *)(lVar1 + 0x28) + -1;
  }
  lVar5 = *(longlong *)(lVar1 + 0x10);
  uVar6 = lVar5 + 1;
  if (*(ulonglong *)(lVar1 + 0x18) < uVar6) {
    uVar6 = *(ulonglong *)(lVar1 + 0x18) * 2;
    if (uVar6 <= lVar5 + 0x3e1U) {
      uVar6 = lVar5 + 0x3e1U;
    }
    *(ulonglong *)(lVar1 + 0x18) = uVar6;
    pvVar3 = realloc(*(void **)(lVar1 + 8),uVar6);
    *(void **)(lVar1 + 8) = pvVar3;
    if (pvVar3 == (void *)0x0) {
LAB_140046e9b:
                    /* WARNING: Subroutine does not return */
      abort();
    }
    lVar5 = *(longlong *)(lVar1 + 0x10);
    uVar6 = lVar5 + 1;
  }
  else {
    pvVar3 = *(void **)(lVar1 + 8);
  }
  *(ulonglong *)(lVar1 + 0x10) = uVar6;
  *(undefined1 *)((longlong)pvVar3 + lVar5) = 0x29;
  return;
}

