
undefined8 rebuildPage(long param_1,int param_2,int param_3,long param_4)

{
  undefined1 *puVar1;
  undefined1 *puVar2;
  void *pvVar3;
  void *pvVar4;
  undefined1 uVar5;
  uint uVar6;
  ulong uVar7;
  long lVar8;
  void *pvVar9;
  undefined8 uVar10;
  uint uVar11;
  ulong __n;
  void *pvVar12;
  undefined1 *puVar13;
  void *__src;
  int iVar14;
  undefined1 *__dest;
  long lVar15;
  undefined1 uVar16;
  int local_98;
  void *local_88;
  void *local_80;
  undefined2 local_44;
  
  iVar14 = param_2 + param_3;
  pvVar3 = *(void **)(param_4 + 0x50);
  puVar13 = *(undefined1 **)(param_4 + 0x60);
  uVar11 = *(uint *)(*(long **)(param_4 + 0x48) + 7);
  pvVar4 = *(void **)(**(long **)(param_4 + 0x48) + 0x110);
  uVar7 = (ulong)*(byte *)(param_4 + 9);
  pvVar12 = (void *)((long)(int)uVar11 + (long)pvVar3);
  puVar1 = (undefined1 *)((long)pvVar3 + uVar7 + 5);
  puVar2 = (undefined1 *)((long)pvVar3 + uVar7 + 6);
  uVar6 = (uint)CONCAT11(*puVar1,*puVar2);
  if (uVar11 < uVar6) {
    pvVar9 = pvVar4;
    local_80 = pvVar3;
  }
  else {
    uVar11 = uVar11 - uVar6;
    pvVar9 = (void *)((long)pvVar4 + (long)(int)uVar6);
    local_80 = (void *)((long)pvVar3 + (long)(int)uVar6);
  }
  memcpy(pvVar9,local_80,(ulong)uVar11);
  if (param_2 < *(int *)(param_1 + 0x50)) {
    lVar8 = 0;
  }
  else {
    lVar8 = 1;
    do {
      if (param_2 < *(int *)(param_1 + 0x50 + lVar8 * 4)) goto LAB_0042b83b;
      lVar8 = lVar8 + 1;
    } while (lVar8 != 7);
    lVar8 = 6;
  }
LAB_0042b83b:
  local_98 = (int)lVar8;
  lVar15 = (long)local_98;
  local_88 = *(void **)(param_1 + 0x20 + lVar15 * 8);
  lVar8 = (long)param_2 * 2;
  pvVar9 = pvVar12;
  while( true ) {
    __src = *(void **)(*(long *)(param_1 + 0x10) + lVar8 * 4);
    __n = (ulong)*(ushort *)(*(long *)(param_1 + 0x18) + lVar8);
    if ((__src < local_80) || (pvVar12 <= __src)) {
      if ((local_88 < (void *)((long)__src + __n)) && (__src < local_88)) {
        uVar10 = 0x11bff;
        goto LAB_0042b94c;
      }
    }
    else {
      if (pvVar12 < (void *)((long)__src + __n)) {
        uVar10 = 0x11bfa;
        goto LAB_0042b94c;
      }
      __src = (void *)(((long)__src - (long)pvVar3) + (long)pvVar4);
    }
    __dest = (undefined1 *)((long)pvVar9 - __n);
    uVar16 = (undefined1)((long)__dest - (long)pvVar3);
    puVar13[1] = uVar16;
    uVar5 = (undefined1)((ulong)((long)__dest - (long)pvVar3) >> 8);
    *puVar13 = uVar5;
    if (__dest < puVar13 + 2) break;
    pvVar9 = memmove(__dest,__src,__n);
    param_2 = param_2 + 1;
    if (iVar14 <= param_2) {
      local_44 = (undefined2)param_3;
      *(undefined2 *)(param_4 + 0x18) = local_44;
      *(undefined1 *)(param_4 + 0xc) = 0;
      *(undefined2 *)((long)pvVar3 + uVar7 + 1) = 0;
      *(undefined1 *)((long)pvVar3 + uVar7 + 3) = *(undefined1 *)(param_4 + 0x19);
      *(char *)((long)pvVar3 + uVar7 + 4) = (char)*(undefined2 *)(param_4 + 0x18);
      *puVar1 = uVar5;
      *puVar2 = uVar16;
      *(undefined1 *)((long)pvVar3 + uVar7 + 7) = 0;
      return 0;
    }
    if (*(int *)(param_1 + 0x50 + lVar15 * 4) <= param_2) {
      local_98 = local_98 + 1;
      lVar15 = (long)local_98;
      local_88 = *(void **)(param_1 + 0x20 + lVar15 * 8);
    }
    lVar8 = lVar8 + 2;
    puVar13 = puVar13 + 2;
  }
  uVar10 = 0x11c05;
LAB_0042b94c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

