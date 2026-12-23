
ulong whereLoopAddVirtual(long *param_1,ulong param_2,ulong param_3)

{
  long lVar1;
  ushort uVar2;
  ulong uVar3;
  ushort uVar4;
  ulong uVar5;
  uint *puVar6;
  long *plVar7;
  ulong *puVar8;
  uint uVar9;
  char cVar10;
  uint uVar11;
  bool bVar12;
  bool bVar13;
  undefined1 uVar14;
  int iVar15;
  uint *puVar16;
  long lVar17;
  char *pcVar18;
  undefined8 uVar19;
  int iVar20;
  ulong uVar21;
  uint *puVar22;
  int *piVar23;
  uint uVar24;
  ushort *puVar25;
  uint uVar26;
  ulong uVar27;
  uint *puVar28;
  uint uVar29;
  ulong uVar30;
  ulong uVar31;
  long lVar32;
  ulong uVar33;
  uint local_84;
  int local_64;
  
  puVar6 = (uint *)param_1[2];
  puVar8 = (ulong *)param_1[3];
  lVar17 = param_1[1];
  plVar7 = *(long **)*param_1;
  iVar15 = *(int *)(lVar17 + 0x14);
  lVar32 = ((undefined8 *)*param_1)[1] + (ulong)(byte)puVar8[2] * 0x70;
  if (iVar15 < 1) {
    iVar20 = 0;
    if (puVar6 != (uint *)0x0) goto LAB_010cbd58;
LAB_010cbdb4:
    uVar29 = 0;
  }
  else {
    iVar20 = 0;
    puVar25 = (ushort *)(*(long *)(lVar17 + 0x20) + 0x14);
    do {
      if ((((*(int *)(puVar25 + 4) == *(int *)(lVar32 + 0x48)) &&
           ((*(ulong *)(puVar25 + 10) & param_3) == 0)) && ((*puVar25 & 0xf7ff) != 0)) &&
         ((puVar25[-1] & 0x80) == 0)) {
        iVar20 = iVar20 + 1;
      }
      iVar15 = iVar15 + -1;
      puVar25 = puVar25 + 0x1c;
    } while (iVar15 != 0);
    if (puVar6 == (uint *)0x0) goto LAB_010cbdb4;
LAB_010cbd58:
    uVar29 = *puVar6;
    if ((int)uVar29 < 1) {
      uVar21 = 0;
    }
    else {
      uVar21 = 0;
      puVar16 = puVar6;
      do {
        if (((**(char **)(puVar16 + 2) != -0x5a) ||
            (*(int *)(*(char **)(puVar16 + 2) + 0x2c) != *(int *)(lVar32 + 0x48))) ||
           (((byte)puVar16[6] >> 1 & 1) != 0)) goto LAB_010cbdc0;
        uVar21 = uVar21 + 1;
        puVar16 = puVar16 + 6;
      } while (uVar29 != uVar21);
      uVar21 = (ulong)uVar29;
    }
LAB_010cbdc0:
    if ((uint)uVar21 != uVar29) {
      uVar29 = 0;
    }
  }
  lVar1 = (long)iVar20 * 0x14 + (long)(int)uVar29 * 8;
  if (*plVar7 == 0) {
    puVar16 = (uint *)sqlite3Malloc(lVar1 + 0x70);
  }
  else {
    puVar16 = (uint *)sqlite3DbMallocRawNN(*plVar7,lVar1 + 0x70);
  }
  if (puVar16 == (uint *)0x0) {
    sqlite3ErrorMsg(plVar7,"out of memory");
    return 7;
  }
  fastMemset((____u8)puVar16,0,lVar1 + 0x70);
  puVar22 = puVar16 + 0x1c;
  puVar16[4] = uVar29;
  *(uint **)(puVar16 + 2) = puVar22;
  uVar9 = *(uint *)(lVar17 + 0x14);
  *(long *)(puVar16 + 0x18) = lVar17;
  *(long **)(puVar16 + 0x1a) = plVar7;
  *(uint **)(puVar16 + 6) = puVar22 + (long)iVar20 * 3;
  *(uint **)(puVar16 + 8) = puVar22 + (long)iVar20 * 3 + (long)(int)uVar29 * 2;
  if ((int)uVar9 < 1) {
    local_84 = 0;
    uVar24 = 0;
  }
  else {
    iVar15 = *(int *)(lVar32 + 0x48);
    uVar26 = 0;
    uVar24 = 0;
    puVar25 = (ushort *)(*(long *)(lVar17 + 0x20) + 0x14);
    local_84 = 0;
    do {
      if (((*(int *)(puVar25 + 4) == iVar15) && ((*(ulong *)(puVar25 + 10) & param_3) == 0)) &&
         ((((*puVar25 & 0xf7ff) != 0 && ((puVar25[-1] >> 7 & 1) == 0)) &&
          (((*(byte *)(lVar32 + 0x44) >> 3 & 1) == 0 ||
           ((*(byte *)(*(long *)(puVar25 + -10) + 4) & 1) != 0)))))) {
        uVar2 = *puVar25 & 0x1fff;
        puVar28 = puVar22 + (long)(int)uVar24 * 3;
        uVar4 = 2;
        if (uVar2 != 1) {
          uVar4 = uVar2;
        }
        *puVar28 = *(uint *)(puVar25 + 6);
        puVar28[2] = uVar26;
        if (uVar4 == 0x40) {
          uVar14 = *(undefined1 *)((long)puVar25 + 3);
LAB_010cbeac:
          *(undefined1 *)(puVar28 + 1) = uVar14;
        }
        else {
          if ((uVar4 & 0x180) != 0) {
            uVar14 = 0x47;
            if (uVar4 != 0x100) {
              uVar14 = 0x48;
            }
            goto LAB_010cbeac;
          }
          *(char *)(puVar28 + 1) = (char)uVar4;
          if ((uVar4 & 0x3c) != 0) {
            pcVar18 = *(char **)(*(long *)(puVar25 + -10) + 0x18);
            cVar10 = *pcVar18;
            if (cVar10 == -0x51) {
              cVar10 = pcVar18[2];
            }
            if (cVar10 != -0x50) {
              if (cVar10 != -0x77) goto LAB_010cbeb0;
              pcVar18 = *(char **)(pcVar18 + 0x20);
            }
            if (1 < **(int **)(pcVar18 + 0x20)) {
              uVar11 = 1 << (ulong)(uVar24 & 0x1f);
              if (0xf < (int)uVar24) {
                uVar11 = 0;
              }
              local_84 = uVar11 | local_84;
              if (uVar2 == 0x10) {
                uVar14 = 8;
              }
              else {
                if (uVar2 != 4) goto LAB_010cbeb0;
                uVar14 = 0x20;
              }
              goto LAB_010cbeac;
            }
          }
        }
LAB_010cbeb0:
        uVar24 = uVar24 + 1;
      }
      uVar26 = uVar26 + 1;
      puVar25 = puVar25 + 0x1c;
    } while (uVar9 != uVar26);
  }
  *puVar16 = uVar24;
  if (0 < (int)uVar29) {
    uVar21 = (ulong)uVar29;
    puVar22 = puVar16 + (long)iVar20 * 3 + 0x1d;
    do {
      uVar29 = puVar6[6];
      uVar21 = uVar21 - 1;
      puVar22[-1] = (int)*(short *)(*(long *)(puVar6 + 2) + 0x30);
      *(byte *)puVar22 = (byte)uVar29 & 1;
      puVar22 = puVar22 + 2;
      puVar6 = puVar6 + 6;
    } while (uVar21 != 0);
  }
  *(undefined1 *)((long)puVar8 + 0x1c) = 0;
  uVar29 = *puVar16;
  lVar32 = *plVar7;
  *(undefined2 *)((long)puVar8 + 0x12) = 0;
  *(undefined4 *)(puVar8 + 5) = 0x400;
  *(undefined2 *)((long)puVar8 + 0x2c) = 0;
  iVar15 = whereLoopResize(lVar32,puVar8,(ulong)uVar29);
  if (iVar15 != 0) {
    lVar17 = *plVar7;
    if (lVar17 != 0) {
      if (*(long *)(lVar17 + 0x2f8) != 0) {
        measureAllocationSize(lVar17,puVar16);
        return 7;
      }
      if (puVar16 < *(uint **)(lVar17 + 0x1e8)) {
        if (puVar16 < *(uint **)(lVar17 + 0x1d8)) {
          if (puVar16 < *(uint **)(lVar17 + 0x1e0)) goto LAB_010cc0c4;
          uVar19 = *(undefined8 *)(lVar17 + 0x1c0);
          *(uint **)(lVar17 + 0x1c0) = puVar16;
        }
        else {
          uVar19 = *(undefined8 *)(lVar17 + 0x1d0);
          *(uint **)(lVar17 + 0x1d0) = puVar16;
        }
        *(undefined8 *)puVar16 = uVar19;
        return 7;
      }
    }
LAB_010cc0c4:
    if (sqlite3Config != 0) {
      iVar15 = (*DAT_01118580)(puVar16);
      sqlite3Stat = sqlite3Stat - iVar15;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar16);
    return 7;
  }
  uVar21 = whereLoopAddVirtualOne(param_1,param_2,0xffffffffffffffff,0,puVar16,local_84,&local_64);
  if ((int)uVar21 == 0) {
    uVar3 = *puVar8 & (param_2 ^ 0xffffffffffffffff);
    if ((uVar3 == 0) && (local_64 == 0)) {
      uVar21 = 0;
    }
    else {
      if (local_64 == 0) {
        uVar33 = 0;
        bVar13 = false;
      }
      else {
        uVar21 = whereLoopAddVirtualOne
                           (param_1,param_2,0xffffffffffffffff,1,puVar16,local_84,&local_64);
        uVar33 = *puVar8 & ~param_2;
        bVar13 = uVar33 == 0;
        if ((int)uVar21 != 0) goto LAB_010cc2c0;
      }
      uVar30 = 0;
      bVar12 = bVar13;
      do {
        do {
          if ((int)uVar29 < 1) {
LAB_010cc240:
            if (bVar13) {
              uVar21 = 0;
            }
            else {
              uVar21 = whereLoopAddVirtualOne(param_1,param_2,param_2,0,puVar16,local_84,&local_64);
              if (local_64 == 0) {
                bVar12 = true;
              }
            }
            if ((int)uVar21 == 0 && !bVar12) {
              uVar21 = whereLoopAddVirtualOne(param_1,param_2,param_2,1,puVar16,local_84,&local_64);
            }
            goto LAB_010cc2c0;
          }
          piVar23 = (int *)(*(long *)(puVar16 + 2) + 8);
          uVar21 = (ulong)uVar29;
          uVar31 = 0xffffffffffffffff;
          do {
            uVar27 = *(ulong *)(*(long *)(lVar17 + 0x20) + (long)*piVar23 * 0x38 + 0x28) & ~param_2;
            uVar5 = uVar27;
            if (uVar31 <= uVar27) {
              uVar5 = uVar31;
            }
            if (uVar27 <= uVar30) {
              uVar5 = uVar31;
            }
            uVar21 = uVar21 - 1;
            piVar23 = piVar23 + 3;
            uVar31 = uVar5;
          } while (uVar21 != 0);
          if (uVar5 == 0xffffffffffffffff) goto LAB_010cc240;
          uVar30 = uVar5;
        } while (uVar5 == uVar3 || uVar5 == uVar33);
        uVar21 = whereLoopAddVirtualOne
                           (param_1,param_2,uVar5 | param_2,0,puVar16,local_84,&local_64);
        if (*puVar8 == param_2) {
          if (local_64 == 0) {
            bVar12 = true;
          }
          bVar13 = true;
        }
      } while ((int)uVar21 == 0);
    }
  }
LAB_010cc2c0:
  if ((puVar16[0xe] != 0) && (lVar17 = *(long *)(puVar16 + 0xc), lVar17 != 0)) {
    uVar21 = uVar21 & 0xffffffff;
    if (sqlite3Config != 0) {
      iVar15 = (*DAT_01118580)(lVar17);
      sqlite3Stat = sqlite3Stat - iVar15;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar17);
  }
  lVar17 = *plVar7;
  if (lVar17 != 0) {
    if (*(long *)(lVar17 + 0x2f8) != 0) {
      measureAllocationSize(lVar17,puVar16);
      goto LAB_010cc3bc;
    }
    if (puVar16 < *(uint **)(lVar17 + 0x1e8)) {
      if (*(uint **)(lVar17 + 0x1d8) <= puVar16) {
        uVar19 = *(undefined8 *)(lVar17 + 0x1d0);
        *(uint **)(lVar17 + 0x1d0) = puVar16;
        *(undefined8 *)puVar16 = uVar19;
        return uVar21;
      }
      if (*(uint **)(lVar17 + 0x1e0) <= puVar16) {
        uVar19 = *(undefined8 *)(lVar17 + 0x1c0);
        *(uint **)(lVar17 + 0x1c0) = puVar16;
        *(undefined8 *)puVar16 = uVar19;
        return uVar21;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar15 = (*DAT_01118580)(puVar16);
    sqlite3Stat = sqlite3Stat - iVar15;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar16);
LAB_010cc3bc:
  return uVar21 & 0xffffffff;
}

