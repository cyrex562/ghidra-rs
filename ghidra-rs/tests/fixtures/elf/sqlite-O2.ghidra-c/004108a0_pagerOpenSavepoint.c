
undefined8 pagerOpenSavepoint(long param_1,int param_2)

{
  undefined4 uVar1;
  long lVar2;
  undefined8 *puVar3;
  ulong uVar4;
  ulong *__s;
  undefined8 *puVar5;
  int iVar6;
  byte bVar7;
  
  bVar7 = 0;
  iVar6 = *(int *)(param_1 + 0x80);
  lVar2 = sqlite3Realloc(*(undefined8 *)(param_1 + 0x78));
  if (lVar2 == 0) {
    return 7;
  }
  __s = (ulong *)((long)iVar6 * 0x38 + lVar2);
  memset(__s,0,(long)(param_2 - iVar6) * 0x38);
  *(long *)(param_1 + 0x78) = lVar2;
  if (iVar6 < param_2) {
    do {
      *(undefined4 *)(__s + 3) = *(undefined4 *)(param_1 + 0x20);
      if ((**(long **)(param_1 + 0x50) == 0) ||
         (uVar4 = *(ulong *)(param_1 + 0x60), (long)uVar4 < 1)) {
        uVar4 = (ulong)*(uint *)(param_1 + 0xb8);
      }
      *__s = uVar4;
      *(undefined4 *)((long)__s + 0x1c) = *(undefined4 *)(param_1 + 0x3c);
      uVar1 = *(undefined4 *)(param_1 + 0x20);
      puVar3 = (undefined8 *)sqlite3Malloc(0x200);
      if (puVar3 == (undefined8 *)0x0) {
        __s[2] = 0;
        *(undefined4 *)(__s + 4) = 1;
        return 7;
      }
      *puVar3 = 0;
      puVar3[0x3f] = 0;
      puVar5 = (undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8);
      for (uVar4 = (ulong)(((int)puVar3 -
                           (int)(undefined8 *)((ulong)(puVar3 + 1) & 0xfffffffffffffff8)) + 0x200U
                          >> 3); uVar4 != 0; uVar4 = uVar4 - 1) {
        *puVar5 = 0;
        puVar5 = puVar5 + (ulong)bVar7 * -2 + 1;
      }
      *(undefined4 *)puVar3 = uVar1;
      __s[2] = (ulong)puVar3;
      lVar2 = *(long *)(param_1 + 0x120);
      *(undefined4 *)(__s + 4) = 1;
      if (lVar2 != 0) {
        *(undefined4 *)((long)__s + 0x24) = *(undefined4 *)(lVar2 + 0x58);
        *(undefined4 *)(__s + 5) = *(undefined4 *)(lVar2 + 0x60);
        *(undefined4 *)((long)__s + 0x2c) = *(undefined4 *)(lVar2 + 100);
        *(undefined4 *)(__s + 6) = *(undefined4 *)(lVar2 + 0x88);
      }
      iVar6 = iVar6 + 1;
      __s = __s + 7;
      *(int *)(param_1 + 0x80) = iVar6;
    } while (iVar6 != param_2);
  }
  return 0;
}

