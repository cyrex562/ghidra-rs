
ulong sqlite3VdbeHalt(long *param_1)

{
  uint uVar1;
  uint uVar2;
  char cVar3;
  ushort uVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  ulong uVar8;
  long lVar9;
  undefined8 uVar10;
  undefined8 *puVar11;
  long lVar12;
  long lVar13;
  undefined8 *puVar14;
  bool bVar15;
  
  if (*(int *)((long)param_1 + 0x24) != 0x2df20da3) {
    return 0;
  }
  lVar12 = *param_1;
  if (*(char *)(lVar12 + 99) != '\0') {
    *(undefined4 *)(param_1 + 7) = 7;
  }
  lVar9 = param_1[0x21];
  if (param_1[0x21] != 0) {
    do {
      lVar13 = lVar9;
      lVar9 = *(long *)(lVar13 + 8);
    } while (lVar9 != 0);
    sqlite3VdbeFrameRestore(lVar13);
    param_1[0x21] = 0;
    *(undefined4 *)(param_1 + 0x23) = 0;
  }
  lVar9 = param_1[0x10];
  if ((lVar9 != 0) && (iVar6 = *(int *)((long)param_1 + 0x2c), 0 < iVar6)) {
    lVar13 = 0;
    do {
      if (*(long *)(lVar9 + lVar13 * 8) != 0) {
        sqlite3VdbeFreeCursor(param_1);
        lVar9 = param_1[0x10];
        iVar6 = *(int *)((long)param_1 + 0x2c);
        *(undefined8 *)(lVar9 + lVar13 * 8) = 0;
      }
      lVar13 = lVar13 + 1;
    } while (lVar13 < iVar6);
  }
  if (param_1[0xe] != 0) {
    releaseMemArray(param_1[0xe],(int)param_1[5]);
  }
  puVar14 = (undefined8 *)param_1[0x22];
  while (puVar14 != (undefined8 *)0x0) {
    iVar6 = *(int *)(puVar14 + 0xc);
    iVar7 = *(int *)((long)puVar14 + 100);
    uVar8 = (ulong)iVar6;
    param_1[0x22] = puVar14[1];
    if (0 < iVar7) {
      lVar9 = 0;
      do {
        sqlite3VdbeFreeCursor(*puVar14,puVar14[(long)iVar6 * 7 + lVar9 + 0xf]);
        lVar9 = lVar9 + 1;
      } while (lVar9 < *(int *)((long)puVar14 + 100));
      uVar8 = (ulong)*(uint *)(puVar14 + 0xc);
    }
    releaseMemArray(puVar14 + 0xf,uVar8);
    sqlite3VdbeDeleteAuxData(*(undefined8 *)*puVar14,puVar14 + 9,0xffffffff,0);
    lVar9 = *(long *)*puVar14;
    if (lVar9 == 0) {
LAB_0105f4f4:
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(puVar14);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar14);
    }
    else if (*(long *)(lVar9 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar9 + 0x1e8) <= puVar14) goto LAB_0105f4f4;
      if (puVar14 < *(undefined8 **)(lVar9 + 0x1d8)) {
        if (puVar14 < *(undefined8 **)(lVar9 + 0x1e0)) goto LAB_0105f4f4;
        uVar10 = *(undefined8 *)(lVar9 + 0x1c0);
        *(undefined8 **)(lVar9 + 0x1c0) = puVar14;
        *puVar14 = uVar10;
      }
      else {
        uVar10 = *(undefined8 *)(lVar9 + 0x1d0);
        *(undefined8 **)(lVar9 + 0x1d0) = puVar14;
        *puVar14 = uVar10;
      }
    }
    else {
      measureAllocationSize(lVar9,puVar14);
    }
    puVar14 = (undefined8 *)param_1[0x22];
  }
  if (param_1[0x25] != 0) {
    sqlite3VdbeDeleteAuxData(*param_1,param_1 + 0x25,0xffffffff,0);
  }
  if (*(int *)((long)param_1 + 0x34) < 0) goto LAB_0105f9e4;
  if ((*(ushort *)((long)param_1 + 0xce) >> 8 & 1) != 0) {
    uVar1 = *(uint *)((long)param_1 + 0xd4);
    if (uVar1 != 0) {
      uVar2 = *(uint *)(*param_1 + 0x28);
      if (0 < (int)uVar2) {
        lVar9 = *(long *)(*param_1 + 0x20);
        if (((uVar1 & 1) != 0) &&
           (puVar14 = *(undefined8 **)(lVar9 + 8), puVar14 != (undefined8 *)0x0)) {
          *(undefined8 *)(puVar14[1] + 8) = *puVar14;
        }
        if (2 < uVar2) {
          puVar14 = (undefined8 *)(lVar9 + 0x48);
          uVar8 = 2;
          do {
            if (((uVar1 >> (ulong)((uint)uVar8 & 0x1f) & 1) != 0) &&
               (puVar11 = (undefined8 *)*puVar14, puVar11 != (undefined8 *)0x0)) {
              *(undefined8 *)(puVar11[1] + 8) = *puVar11;
            }
            uVar8 = uVar8 + 1;
            puVar14 = puVar14 + 4;
          } while (uVar2 != uVar8);
        }
      }
    }
    uVar1 = *(uint *)(param_1 + 7);
    if (uVar1 == 0) {
LAB_0105f68c:
      bVar15 = false;
LAB_0105f690:
      if (0 < param_1[0xb]) {
        *(undefined4 *)(param_1 + 7) = 0x313;
        *(undefined1 *)((long)param_1 + 0xca) = 2;
        sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
      }
LAB_0105f6c0:
      iVar6 = 0;
      bVar5 = true;
    }
    else {
      if ((0xd < (uVar1 & 0xff)) || ((1 << (ulong)(uVar1 & 0x1f) & 0x2680U) == 0)) {
        if (*(char *)((long)param_1 + 0xca) == '\x03') goto LAB_0105f68c;
        bVar15 = false;
        goto LAB_0105f6c0;
      }
      uVar1 = uVar1 & 0xff;
      if ((uVar1 == 9) && ((*(ushort *)((long)param_1 + 0xce) >> 7 & 1) != 0)) {
        iVar6 = 0;
        bVar5 = true;
        bVar15 = true;
      }
      else if (((uVar1 == 0xd) || (uVar1 == 7)) &&
              ((*(ushort *)((long)param_1 + 0xce) >> 6 & 1) != 0)) {
        bVar5 = false;
        bVar15 = true;
        iVar6 = 2;
      }
      else {
        sqlite3RollbackAll(lVar12,0x204);
        sqlite3CloseSavepoints(lVar12);
        lVar9 = param_1[7];
        bVar5 = true;
        param_1[8] = 0;
        *(undefined1 *)(lVar12 + 0x61) = 1;
        if ((int)lVar9 == 0) {
          bVar15 = true;
          goto LAB_0105f690;
        }
        iVar6 = 0;
        bVar15 = true;
      }
    }
    if ((((*(int *)(lVar12 + 0x214) < 1) || (*(long *)(lVar12 + 0x238) != 0)) &&
        (*(char *)(lVar12 + 0x61) != '\0')) &&
       (*(uint *)(lVar12 + 0xd8) == (uint)((*(ushort *)((long)param_1 + 0xce) & 0x80) == 0))) {
      if ((int)param_1[7] == 0) {
LAB_0105f710:
        if (0 < *(long *)(*param_1 + 0x2f0) + *(long *)(*param_1 + 0x2e8)) {
          *(undefined4 *)(param_1 + 7) = 0x313;
          *(undefined1 *)((long)param_1 + 0xca) = 2;
          sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
          uVar8 = 0x313;
          if ((*(ushort *)((long)param_1 + 0xce) >> 7 & 1) != 0) {
            return 1;
          }
LAB_0105f818:
          *(int *)(param_1 + 7) = (int)uVar8;
          goto LAB_0105f81c;
        }
        if ((*(ulong *)(lVar12 + 0x30) >> 0x21 & 1) != 0) {
          uVar8 = 0xb;
          *(ulong *)(lVar12 + 0x30) = *(ulong *)(lVar12 + 0x30) & 0xfffffffdffffffff;
          goto LAB_0105f818;
        }
        uVar8 = vdbeCommit(lVar12,param_1);
        if ((int)uVar8 != 0) {
          if (((int)uVar8 == 5) && ((*(ushort *)((long)param_1 + 0xce) >> 7 & 1) != 0)) {
            return uVar8;
          }
          goto LAB_0105f818;
        }
        *(ulong *)(lVar12 + 0x30) = *(ulong *)(lVar12 + 0x30) & 0xfffffffffff7ffff;
        *(undefined8 *)(lVar12 + 0x2f0) = 0;
        *(undefined8 *)(lVar12 + 0x2e8) = 0;
        *(uint *)(lVar12 + 0x2c) = *(uint *)(lVar12 + 0x2c) & 0xfffffffe;
        *(undefined4 *)(lVar12 + 0x2e4) = 0;
      }
      else {
        if (*(char *)((long)param_1 + 0xca) != '\x03') {
          bVar15 = true;
        }
        if (!bVar15) goto LAB_0105f710;
LAB_0105f81c:
        sqlite3RollbackAll(lVar12,0);
        param_1[8] = 0;
        *(undefined4 *)(lVar12 + 0x2e4) = 0;
      }
      if (!bVar5) goto LAB_0105f86c;
      if ((*(ushort *)((long)param_1 + 0xce) >> 4 & 1) == 0) goto LAB_0105f9a8;
LAB_0105f994:
      lVar9 = param_1[8];
LAB_0105f998:
      *(long *)(lVar12 + 0x78) = lVar9;
      *(long *)(lVar12 + 0x80) = *(long *)(lVar12 + 0x80) + lVar9;
    }
    else {
      if (bVar5) {
        if (((int)param_1[7] == 0) || (*(char *)((long)param_1 + 0xca) == '\x03')) {
          iVar6 = 1;
          goto LAB_0105f86c;
        }
        if (*(char *)((long)param_1 + 0xca) == '\x02') {
          iVar6 = 2;
          goto LAB_0105f86c;
        }
        sqlite3RollbackAll(lVar12,0x204);
        sqlite3CloseSavepoints(lVar12);
        lVar9 = 0;
        param_1[8] = 0;
        *(undefined1 *)(lVar12 + 0x61) = 1;
        if ((*(byte *)((long)param_1 + 0xce) >> 4 & 1) == 0) goto LAB_0105f9a8;
        goto LAB_0105f998;
      }
LAB_0105f86c:
      if (((*(int *)(*param_1 + 0x2e4) != 0) && ((int)param_1[9] != 0)) &&
         (iVar7 = vdbeCloseStatement(param_1,iVar6), iVar7 != 0)) {
        if ((*(uint *)(param_1 + 7) == 0) || ((*(uint *)(param_1 + 7) & 0xff) == 0x13)) {
          puVar14 = (undefined8 *)param_1[0x16];
          *(int *)(param_1 + 7) = iVar7;
          if (puVar14 != (undefined8 *)0x0) {
            if (*(long *)(lVar12 + 0x2f8) == 0) {
              if (puVar14 < *(undefined8 **)(lVar12 + 0x1e8)) {
                if (puVar14 < *(undefined8 **)(lVar12 + 0x1d8)) {
                  if (puVar14 < *(undefined8 **)(lVar12 + 0x1e0)) goto LAB_0105f8e8;
                  uVar10 = *(undefined8 *)(lVar12 + 0x1c0);
                  *(undefined8 **)(lVar12 + 0x1c0) = puVar14;
                }
                else {
                  uVar10 = *(undefined8 *)(lVar12 + 0x1d0);
                  *(undefined8 **)(lVar12 + 0x1d0) = puVar14;
                }
                *puVar14 = uVar10;
              }
              else {
LAB_0105f8e8:
                if (sqlite3Config != 0) {
                  iVar7 = (*DAT_01118580)(puVar14);
                  sqlite3Stat = sqlite3Stat - iVar7;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar14);
              }
            }
            else {
              measureAllocationSize(lVar12);
            }
          }
          param_1[0x16] = 0;
        }
        sqlite3RollbackAll(lVar12,0x204);
        sqlite3CloseSavepoints(lVar12);
        param_1[8] = 0;
        *(undefined1 *)(lVar12 + 0x61) = 1;
      }
      if ((*(ushort *)((long)param_1 + 0xce) >> 4 & 1) == 0) goto LAB_0105f9a8;
      if (iVar6 != 2) goto LAB_0105f994;
      *(undefined8 *)(lVar12 + 0x78) = 0;
    }
    param_1[8] = 0;
  }
LAB_0105f9a8:
  if (-1 < *(int *)((long)param_1 + 0x34)) {
    *(int *)(lVar12 + 0xd0) = *(int *)(lVar12 + 0xd0) + -1;
    uVar4 = *(ushort *)((long)param_1 + 0xce);
    if ((uVar4 >> 7 & 1) == 0) {
      *(int *)(lVar12 + 0xd8) = *(int *)(lVar12 + 0xd8) + -1;
      uVar4 = *(ushort *)((long)param_1 + 0xce);
    }
    if ((uVar4 >> 8 & 1) != 0) {
      *(int *)(lVar12 + 0xd4) = *(int *)(lVar12 + 0xd4) + -1;
    }
  }
LAB_0105f9e4:
  cVar3 = *(char *)(lVar12 + 99);
  *(undefined4 *)((long)param_1 + 0x24) = 0x319c2973;
  if (cVar3 == '\0') {
    uVar1 = *(uint *)(param_1 + 7);
    if (uVar1 != 5) {
      uVar1 = 0;
    }
    uVar8 = (ulong)uVar1;
  }
  else {
    uVar8 = 0;
    *(undefined4 *)(param_1 + 7) = 7;
  }
  return uVar8;
}

