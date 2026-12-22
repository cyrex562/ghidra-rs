
long sqlite3HashInsert(uint *param_1,byte *param_2,long param_3)

{
  uint *puVar1;
  byte bVar2;
  long *plVar3;
  undefined8 *puVar4;
  uint uVar5;
  int iVar6;
  long *plVar7;
  long lVar8;
  void *__s;
  ulong uVar9;
  int *piVar10;
  ulong uVar11;
  long lVar12;
  byte *pbVar13;
  void *pvVar14;
  undefined8 *puVar15;
  undefined1 *puVar16;
  long lVar17;
  long in_FS_OFFSET;
  uint local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  plVar7 = (long *)findElementWithHash(param_1,param_2,&local_34);
  lVar17 = plVar7[2];
  if (lVar17 == 0) {
    if (param_3 != 0) {
      lVar8 = sqlite3Malloc(0x20);
      if (lVar8 == 0) {
        lVar17 = param_3;
      }
      else {
        *(byte **)(lVar8 + 0x18) = param_2;
        *(long *)(lVar8 + 0x10) = param_3;
        uVar5 = param_1[1] + 1;
        param_1[1] = uVar5;
        if ((9 < uVar5) && (*param_1 * 2 < uVar5)) {
          uVar5 = uVar5 * 2;
          if (0x40 < uVar5) {
            uVar5 = 0x40;
          }
          if (*param_1 != uVar5) {
            if (sqlite3Hooks != (code *)0x0) {
              (*sqlite3Hooks)();
            }
            __s = (void *)sqlite3Malloc((ulong)uVar5 << 4);
            if (DAT_004db888 != (code *)0x0) {
              (*DAT_004db888)();
            }
            if (__s != (void *)0x0) {
              sqlite3_free(*(undefined8 *)(param_1 + 4));
              *(void **)(param_1 + 4) = __s;
              iVar6 = (*DAT_004d9198)(__s);
              uVar9 = (ulong)(long)iVar6 >> 4;
              *param_1 = (uint)uVar9;
              memset(__s,0,(long)iVar6 & 0xffffffff0);
              puVar15 = *(undefined8 **)(param_1 + 2);
              param_1[2] = 0;
              param_1[3] = 0;
              puVar16 = sqlite3UpperToLower;
              if (puVar15 != (undefined8 *)0x0) {
                do {
                  pbVar13 = (byte *)puVar15[3];
                  bVar2 = *pbVar13;
                  if (bVar2 == 0) {
                    pvVar14 = __s;
                  }
                  else {
                    uVar5 = 0;
                    do {
                      uVar11 = (ulong)bVar2;
                      pbVar13 = pbVar13 + 1;
                      bVar2 = *pbVar13;
                      uVar5 = (uVar5 + (byte)puVar16[uVar11]) * -0x61c8864f;
                    } while (bVar2 != 0);
                    pvVar14 = (void *)((long)__s + ((ulong)uVar5 % (uVar9 & 0xffffffff)) * 0x10);
                  }
                  puVar4 = (undefined8 *)*puVar15;
                  insertElement(param_1,pvVar14,puVar15);
                  puVar15 = puVar4;
                } while (puVar15 != (undefined8 *)0x0);
              }
              bVar2 = *param_2;
              local_34 = 0;
              if (bVar2 != 0) {
                local_34 = 0;
                do {
                  uVar9 = (ulong)bVar2;
                  param_2 = param_2 + 1;
                  bVar2 = *param_2;
                  local_34 = (local_34 + (byte)sqlite3UpperToLower[uVar9]) * -0x61c8864f;
                } while (bVar2 != 0);
              }
              local_34 = local_34 % *param_1;
            }
          }
        }
        lVar12 = *(long *)(param_1 + 4);
        if (lVar12 != 0) {
          lVar12 = lVar12 + (ulong)local_34 * 0x10;
        }
        insertElement(param_1,lVar12,lVar8);
      }
    }
  }
  else if (param_3 == 0) {
    plVar3 = (long *)plVar7[1];
    lVar8 = *plVar7;
    if (plVar3 == (long *)0x0) {
      *(long *)(param_1 + 2) = lVar8;
    }
    else {
      *plVar3 = lVar8;
    }
    if (lVar8 != 0) {
      *(long **)(lVar8 + 8) = plVar3;
    }
    if (*(long *)(param_1 + 4) != 0) {
      piVar10 = (int *)(*(long *)(param_1 + 4) + (ulong)local_34 * 0x10);
      if (plVar7 == *(long **)(piVar10 + 2)) {
        *(long *)(piVar10 + 2) = lVar8;
      }
      *piVar10 = *piVar10 + -1;
    }
    sqlite3_free(plVar7);
    puVar1 = param_1 + 1;
    *puVar1 = *puVar1 - 1;
    if (*puVar1 == 0) {
      puVar15 = *(undefined8 **)(param_1 + 2);
      param_1[2] = 0;
      param_1[3] = 0;
      sqlite3_free(*(undefined8 *)(param_1 + 4));
      param_1[4] = 0;
      param_1[5] = 0;
      *param_1 = 0;
      while (puVar15 != (undefined8 *)0x0) {
        puVar4 = (undefined8 *)*puVar15;
        sqlite3_free(puVar15);
        puVar15 = puVar4;
      }
      param_1[1] = 0;
    }
  }
  else {
    plVar7[2] = param_3;
    plVar7[3] = (long)param_2;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar17;
}

