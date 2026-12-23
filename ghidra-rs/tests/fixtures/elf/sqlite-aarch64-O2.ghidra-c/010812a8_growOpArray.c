
undefined8 growOpArray(long param_1)

{
  long lVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  ulong uVar5;
  long *plVar6;
  
  plVar6 = *(long **)(param_1 + 0x18);
  lVar3 = *plVar6;
  lVar1 = 0x2a;
  if (*(int *)(param_1 + 0x9c) != 0) {
    lVar1 = (long)*(int *)(param_1 + 0x9c) << 1;
  }
  if (*(int *)(lVar3 + 0x9c) < lVar1) {
    if (*(char *)(lVar3 + 99) != '\0') {
      return 7;
    }
    if (*(char *)(lVar3 + 100) != '\0') {
      return 7;
    }
    *(undefined1 *)(lVar3 + 99) = 1;
    if (0 < *(int *)(lVar3 + 0xdc)) {
      *(undefined4 *)(lVar3 + 400) = 1;
    }
    *(undefined2 *)(lVar3 + 0x19c) = 0;
    *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
    if (*(long *)(lVar3 + 0x158) == 0) {
      return 7;
    }
    *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
    return 7;
  }
  uVar5 = *(ulong *)(param_1 + 0x90);
  uVar4 = lVar1 * 0x18;
  if (uVar5 == 0) {
    uVar5 = sqlite3DbMallocRawNN(lVar3,uVar4);
joined_r0x01081380:
    if (uVar5 == 0) {
      return 7;
    }
    lVar3 = *plVar6;
    if (lVar3 != 0) goto LAB_010813ac;
  }
  else {
    if (*(ulong *)(lVar3 + 0x1e8) <= uVar5) {
LAB_01081394:
      uVar5 = dbReallocFinish(lVar3,uVar5);
      goto joined_r0x01081380;
    }
    if (uVar5 < *(ulong *)(lVar3 + 0x1d8)) {
      if ((uVar5 < *(ulong *)(lVar3 + 0x1e0)) || (*(ushort *)(lVar3 + 0x19e) < uVar4))
      goto LAB_01081394;
    }
    else if (0x80 < uVar4) goto LAB_01081394;
LAB_010813ac:
    if (uVar5 < *(ulong *)(lVar3 + 0x1e8)) {
      if (*(ulong *)(lVar3 + 0x1d8) <= uVar5) {
        uVar2 = 0x80;
        goto LAB_010813e4;
      }
      if (*(ulong *)(lVar3 + 0x1e0) <= uVar5) {
        uVar2 = (uint)*(ushort *)(lVar3 + 0x19e);
        goto LAB_010813e4;
      }
    }
  }
  uVar2 = (*DAT_01118580)(uVar5);
LAB_010813e4:
  *(uint *)((long)plVar6 + 0x3c) = uVar2;
  *(ulong *)(param_1 + 0x90) = uVar5;
  *(int *)(param_1 + 0x9c) = (int)((ulong)(long)(int)uVar2 / 0x18);
  return 0;
}

