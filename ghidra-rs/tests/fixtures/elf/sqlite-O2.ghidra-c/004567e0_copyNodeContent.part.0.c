
void copyNodeContent_part_0(long param_1,undefined1 *param_2,undefined4 *param_3)

{
  long lVar1;
  long lVar2;
  void *pvVar3;
  uint uVar4;
  int iVar5;
  undefined4 uVar6;
  void *__dest;
  ulong uVar7;
  
  lVar1 = *(long *)(param_1 + 0x50);
  uVar7 = (ulong)*(byte *)(param_1 + 9);
  lVar2 = *(long *)(param_1 + 0x48);
  pvVar3 = *(void **)(param_2 + 0x50);
  __dest = (void *)((long)pvVar3 + 100);
  if (*(int *)(param_2 + 4) != 1) {
    __dest = pvVar3;
  }
  uVar4 = (uint)CONCAT11(*(undefined1 *)(lVar1 + 5 + uVar7),*(undefined1 *)(lVar1 + 6 + uVar7));
  memcpy((void *)((long)pvVar3 + (long)(int)uVar4),(void *)((int)uVar4 + lVar1),
         (ulong)(*(int *)(lVar2 + 0x38) - uVar4));
  memcpy(__dest,(void *)(lVar1 + uVar7),
         (long)(int)((uint)*(ushort *)(param_1 + 0x12) + (uint)*(ushort *)(param_1 + 0x18) * 2));
  *param_2 = 0;
  iVar5 = btreeInitPage(param_2);
  if ((iVar5 != 0) || (iVar5 = btreeComputeFreeSpace(param_2), iVar5 != 0)) {
    *param_3 = 0xb;
    return;
  }
  if (*(char *)(lVar2 + 0x21) == '\0') {
    return;
  }
  uVar6 = setChildPtrmaps(param_2);
  *param_3 = uVar6;
  return;
}

