
undefined8 FUN_140053640(longlong param_1)

{
  longlong *plVar1;
  ulonglong uVar2;
  uint uVar3;
  longlong lVar4;
  undefined8 *puVar5;
  longlong lVar6;
  
  lVar4 = 0x2a;
  if ((longlong)*(int *)(param_1 + 0x9c) != 0) {
    lVar4 = (longlong)*(int *)(param_1 + 0x9c) * 2;
  }
  plVar1 = *(longlong **)(param_1 + 0x18);
  lVar6 = *plVar1;
  if (*(int *)(lVar6 + 0x9c) < lVar4) {
    if (*(char *)(lVar6 + 99) != '\0') {
      return 7;
    }
    if (*(char *)(lVar6 + 100) != '\0') {
      return 7;
    }
    *(undefined1 *)(lVar6 + 99) = 1;
    if (0 < *(int *)(lVar6 + 0xe4)) {
      *(undefined4 *)(lVar6 + 0x198) = 1;
    }
    *(int *)(lVar6 + 0x1a0) = *(int *)(lVar6 + 0x1a0) + 1;
    *(undefined2 *)(lVar6 + 0x1a4) = 0;
    if (*(longlong *)(lVar6 + 0x160) == 0) {
      return 7;
    }
    *(undefined4 *)(*(longlong *)(lVar6 + 0x160) + 0x18) = 7;
    return 7;
  }
  puVar5 = *(undefined8 **)(param_1 + 0x90);
  uVar2 = lVar4 * 0x18;
  if (puVar5 == (undefined8 *)0x0) {
    puVar5 = FUN_14001cfd0(lVar6,uVar2);
LAB_14005372e:
    if (puVar5 == (undefined8 *)0x0) {
      return 7;
    }
    lVar6 = *plVar1;
    if (lVar6 != 0) goto LAB_14005373e;
  }
  else {
    if (*(undefined8 **)(lVar6 + 0x1f0) <= puVar5) {
LAB_140053726:
      puVar5 = FUN_14001d080(lVar6,puVar5,uVar2);
      goto LAB_14005372e;
    }
    if (puVar5 < *(undefined8 **)(lVar6 + 0x1e0)) {
      if ((puVar5 < *(undefined8 **)(lVar6 + 0x1e8)) || (*(ushort *)(lVar6 + 0x1a6) < uVar2))
      goto LAB_140053726;
    }
    else if (0x80 < uVar2) goto LAB_140053726;
LAB_14005373e:
    if (puVar5 < *(undefined8 **)(lVar6 + 0x1f0)) {
      uVar3 = 0x80;
      if (*(undefined8 **)(lVar6 + 0x1e0) <= puVar5) goto LAB_140053767;
      if (*(undefined8 **)(lVar6 + 0x1e8) <= puVar5) {
        uVar3 = (uint)*(ushort *)(lVar6 + 0x1a6);
        goto LAB_140053767;
      }
    }
  }
  uVar3 = (*DAT_14011ca60)(puVar5);
LAB_140053767:
  *(uint *)((longlong)plVar1 + 0x3c) = uVar3;
  *(int *)(param_1 + 0x9c) = (int)((ulonglong)(longlong)(int)uVar3 / 0x18);
  *(undefined8 **)(param_1 + 0x90) = puVar5;
  return 0;
}

