
ulong pager_write(long param_1)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  bool bVar4;
  uint uVar5;
  ulong uVar6;
  undefined4 *puVar7;
  undefined8 *puVar8;
  ushort uVar9;
  undefined4 uVar10;
  int iVar11;
  char cVar12;
  long *plVar13;
  long lVar14;
  uint *puVar15;
  uint uVar16;
  uint uVar17;
  long *plVar18;
  long lVar19;
  
  plVar18 = *(long **)(param_1 + 0x28);
  cVar12 = *(char *)((long)plVar18 + 0x15);
  if (cVar12 == '\x02') {
    if (*(uint *)(plVar18 + 6) != 0) {
      return (ulong)*(uint *)(plVar18 + 6);
    }
    if ((plVar18[0x24] == 0) && (*(char *)((long)plVar18 + 9) != '\x02')) {
      lVar19 = *plVar18;
      lVar14 = plVar18[4];
      puVar7 = (undefined4 *)sqlite3Malloc(0x200);
      if (puVar7 == (undefined4 *)0x0) {
        plVar18[8] = 0;
        return 7;
      }
      *puVar7 = (int)lVar14;
      *(undefined8 *)(puVar7 + 0x7e) = 0;
      *(undefined8 *)(puVar7 + 0x7c) = 0;
      *(undefined8 *)(puVar7 + 0x3f) = 0;
      *(undefined8 *)(puVar7 + 0x3d) = 0;
      *(undefined8 *)(puVar7 + 0x3b) = 0;
      *(undefined8 *)(puVar7 + 0x39) = 0;
      *(undefined8 *)(puVar7 + 0x37) = 0;
      *(undefined8 *)(puVar7 + 0x35) = 0;
      *(undefined8 *)(puVar7 + 0x33) = 0;
      *(undefined8 *)(puVar7 + 0x31) = 0;
      *(undefined8 *)(puVar7 + 0x2f) = 0;
      *(undefined8 *)(puVar7 + 0x2d) = 0;
      *(undefined8 *)(puVar7 + 0x2b) = 0;
      *(undefined8 *)(puVar7 + 0x29) = 0;
      *(undefined8 *)(puVar7 + 0x27) = 0;
      *(undefined8 *)(puVar7 + 0x25) = 0;
      *(undefined8 *)(puVar7 + 0x23) = 0;
      *(undefined8 *)(puVar7 + 0x21) = 0;
      *(undefined8 *)(puVar7 + 0x1f) = 0;
      *(undefined8 *)(puVar7 + 0x1d) = 0;
      *(undefined8 *)(puVar7 + 0x1b) = 0;
      *(undefined8 *)(puVar7 + 0x19) = 0;
      *(undefined8 *)(puVar7 + 0x17) = 0;
      *(undefined8 *)(puVar7 + 0x15) = 0;
      *(undefined8 *)(puVar7 + 0x13) = 0;
      *(undefined8 *)(puVar7 + 0x11) = 0;
      *(undefined8 *)(puVar7 + 0xf) = 0;
      *(undefined8 *)(puVar7 + 0xd) = 0;
      *(undefined8 *)(puVar7 + 0xb) = 0;
      *(undefined8 *)(puVar7 + 9) = 0;
      *(undefined8 *)(puVar7 + 7) = 0;
      *(undefined8 *)(puVar7 + 5) = 0;
      *(undefined8 *)(puVar7 + 3) = 0;
      *(undefined8 *)(puVar7 + 1) = 0;
      *(undefined8 *)(puVar7 + 0x47) = 0;
      *(undefined8 *)(puVar7 + 0x45) = 0;
      *(undefined8 *)(puVar7 + 0x4b) = 0;
      *(undefined8 *)(puVar7 + 0x49) = 0;
      *(undefined8 *)(puVar7 + 0x4f) = 0;
      *(undefined8 *)(puVar7 + 0x4d) = 0;
      *(undefined8 *)(puVar7 + 0x53) = 0;
      *(undefined8 *)(puVar7 + 0x51) = 0;
      *(undefined8 *)(puVar7 + 0x57) = 0;
      *(undefined8 *)(puVar7 + 0x55) = 0;
      *(undefined8 *)(puVar7 + 0x5b) = 0;
      *(undefined8 *)(puVar7 + 0x59) = 0;
      *(undefined8 *)(puVar7 + 0x5f) = 0;
      *(undefined8 *)(puVar7 + 0x5d) = 0;
      *(undefined8 *)(puVar7 + 99) = 0;
      *(undefined8 *)(puVar7 + 0x61) = 0;
      *(undefined8 *)(puVar7 + 0x67) = 0;
      *(undefined8 *)(puVar7 + 0x65) = 0;
      *(undefined8 *)(puVar7 + 0x6b) = 0;
      *(undefined8 *)(puVar7 + 0x69) = 0;
      *(undefined8 *)(puVar7 + 0x6f) = 0;
      *(undefined8 *)(puVar7 + 0x6d) = 0;
      *(undefined8 *)(puVar7 + 0x73) = 0;
      *(undefined8 *)(puVar7 + 0x71) = 0;
      *(undefined8 *)(puVar7 + 0x77) = 0;
      *(undefined8 *)(puVar7 + 0x75) = 0;
      *(undefined8 *)(puVar7 + 0x7b) = 0;
      *(undefined8 *)(puVar7 + 0x79) = 0;
      *(undefined8 *)(puVar7 + 0x43) = 0;
      *(undefined8 *)(puVar7 + 0x41) = 0;
      plVar13 = (long *)plVar18[10];
      plVar18[8] = (long)puVar7;
      if (*plVar13 == 0) {
        if (*(char *)((long)plVar18 + 9) == '\x04') {
          plVar13[5] = 0;
          plVar13[4] = 0;
          plVar13[7] = 0;
          plVar13[6] = 0;
          *plVar13 = (long)&MemJournalMethods;
          plVar13[1] = -0xfffffc08;
          plVar13[3] = 0;
          plVar13[2] = 0;
          plVar13[8] = 0;
          plVar13[9] = 0;
        }
        else {
          bVar4 = (char)plVar18[2] != '\0';
          uVar10 = 0x806;
          if (bVar4) {
            uVar10 = 0x100e;
          }
          iVar1 = 0;
          if (bVar4) {
            iVar1 = DAT_01118564;
          }
          uVar5 = databaseIsUnmoved(plVar18);
          if (uVar5 == 0) {
            puVar8 = (undefined8 *)plVar18[10];
            lVar14 = plVar18[0x1b];
            puVar8[3] = 0;
            puVar8[2] = 0;
            puVar8[5] = 0;
            puVar8[4] = 0;
            puVar8[7] = 0;
            puVar8[6] = 0;
            puVar8[9] = 0;
            puVar8[8] = 0;
            puVar8[1] = 0;
            *puVar8 = 0;
            if (iVar1 != 0) {
              iVar11 = iVar1;
              if (iVar1 < 1) {
                iVar11 = 0x3f8;
              }
              *(undefined4 *)(puVar8 + 7) = uVar10;
              *puVar8 = &MemJournalMethods;
              *(int *)(puVar8 + 1) = iVar11;
              *(int *)((long)puVar8 + 0xc) = iVar1;
              puVar8[8] = lVar19;
              puVar8[9] = lVar14;
              goto LAB_0105ac98;
            }
            uVar5 = (**(code **)(lVar19 + 0x28))(lVar19,lVar14,puVar8,uVar10,0);
          }
          if (uVar5 != 0) goto LAB_0105acb0;
        }
      }
LAB_0105ac98:
      *(undefined4 *)((long)plVar18 + 0x34) = 0;
      *(undefined1 *)(plVar18 + 3) = 0;
      plVar18[0xc] = 0;
      plVar18[0xd] = 0;
      uVar5 = writeJournalHdr(plVar18);
      if (uVar5 != 0) {
LAB_0105acb0:
        sqlite3BitvecDestroy(plVar18[8]);
        plVar18[8] = 0;
        return (ulong)uVar5;
      }
    }
    cVar12 = '\x03';
    *(undefined1 *)((long)plVar18 + 0x15) = 3;
  }
  uVar3 = *(ushort *)(param_1 + 0x34);
  if ((uVar3 & 0x11) == 0) {
    uVar9 = uVar3;
  }
  else {
    uVar9 = uVar3 & 0xffef;
    *(ushort *)(param_1 + 0x34) = uVar9;
    if ((uVar3 & 1) != 0) {
      plVar13 = *(long **)(param_1 + 0x18);
      uVar9 = uVar9 ^ 3;
      *(ushort *)(param_1 + 0x34) = uVar9;
      lVar14 = *plVar13;
      *(long *)(param_1 + 0x38) = lVar14;
      *(undefined8 *)(param_1 + 0x40) = 0;
      if (lVar14 == 0) {
        plVar13[1] = param_1;
        if (*(char *)((long)plVar13 + 0x2c) != '\0') {
          *(undefined1 *)((long)plVar13 + 0x2d) = 1;
        }
      }
      else {
        *(long *)(lVar14 + 0x40) = param_1;
      }
      *plVar13 = param_1;
      if (((uVar3 >> 3 & 1) == 0) && (plVar13[2] == 0)) {
        plVar13[2] = param_1;
      }
    }
  }
  puVar15 = (uint *)plVar18[8];
  if (puVar15 == (uint *)0x0) goto LAB_0105aab8;
  uVar5 = *(uint *)(param_1 + 0x30) - 1;
  if (uVar5 < *puVar15) {
    do {
      uVar17 = puVar15[2];
      if (uVar17 == 0) {
        if (*puVar15 < 0xf81) {
          if ((*(byte *)((long)puVar15 + (ulong)(uVar5 >> 3) + 0x10) >> (ulong)(uVar5 & 7) & 1) != 0
             ) goto LAB_0105aab8;
        }
        else {
          uVar17 = puVar15[(ulong)(uVar5 % 0x7c) + 4];
          if (uVar17 != 0) {
            uVar16 = uVar5 % 0x7c;
            goto LAB_0105ab30;
          }
        }
        break;
      }
      uVar16 = 0;
      if (uVar17 != 0) {
        uVar16 = uVar5 / uVar17;
      }
      uVar5 = uVar5 - uVar16 * uVar17;
      puVar15 = *(uint **)(puVar15 + (ulong)uVar16 * 2 + 4);
    } while (puVar15 != (uint *)0x0);
  }
  goto LAB_0105aa64;
  while( true ) {
    uVar2 = 0;
    if (uVar16 != 0x7b) {
      uVar2 = uVar16 + 1;
    }
    uVar17 = puVar15[(ulong)uVar2 + 4];
    uVar16 = uVar2;
    if (uVar17 == 0) break;
LAB_0105ab30:
    if (uVar17 == uVar5 + 1) goto LAB_0105aab8;
  }
LAB_0105aa64:
  if (*(uint *)((long)plVar18 + 0x24) < *(uint *)(param_1 + 0x30)) {
    if (cVar12 != '\x04') {
      uVar9 = uVar9 | 8;
    }
  }
  else {
    uVar6 = pagerAddPageToRollbackJournal(param_1);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    uVar9 = *(ushort *)(param_1 + 0x34);
  }
LAB_0105aab8:
  lVar14 = plVar18[0x10];
  *(ushort *)(param_1 + 0x34) = uVar9 | 4;
  if ((int)lVar14 < 1) {
    uVar6 = 0;
  }
  else {
    uVar6 = subjournalPageIfRequired(param_1);
  }
  if (*(uint *)(plVar18 + 4) < *(uint *)(param_1 + 0x30)) {
    *(uint *)(plVar18 + 4) = *(uint *)(param_1 + 0x30);
  }
  return uVar6;
}

