
undefined8 growOpArray_isra_0(long param_1)

{
  long *plVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  uint uVar5;
  
  plVar1 = *(long **)(param_1 + 0x18);
  lVar3 = (long)*(int *)(param_1 + 0x9c) * 2;
  if (*(int *)(param_1 + 0x9c) == 0) {
    lVar3 = 0x2a;
  }
  if (*(int *)(*plVar1 + 0x9c) < lVar3) {
    sqlite3OomFault();
    return 7;
  }
  uVar4 = sqlite3DbRealloc(*plVar1,*(undefined8 *)(param_1 + 0x90),lVar3 * 0x18);
  if (uVar4 == 0) {
    return 7;
  }
  lVar3 = *plVar1;
  if ((lVar3 != 0) && (uVar4 < *(ulong *)(lVar3 + 0x1e8))) {
    if (*(ulong *)(lVar3 + 0x1d8) <= uVar4) {
      uVar5 = 5;
      uVar2 = 0x80;
      goto LAB_00410cab;
    }
    if (*(ulong *)(lVar3 + 0x1e0) <= uVar4) {
      uVar2 = (uint)*(ushort *)(lVar3 + 0x19e);
      uVar5 = *(ushort *)(lVar3 + 0x19e) / 0x18;
      goto LAB_00410cab;
    }
  }
  uVar2 = (*DAT_004d9198)(uVar4);
  uVar5 = (uint)((ulong)(long)(int)uVar2 / 0x18);
LAB_00410cab:
  *(uint *)((long)plVar1 + 0x3c) = uVar2;
  *(uint *)(param_1 + 0x9c) = uVar5;
  *(ulong *)(param_1 + 0x90) = uVar4;
  return 0;
}

