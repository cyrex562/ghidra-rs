
int pagerWriteLargeSector(long param_1)

{
  uint uVar1;
  uint uVar2;
  short sVar3;
  ushort uVar4;
  bool bVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  long *plVar10;
  uint uVar11;
  long lVar12;
  uint *puVar13;
  code *pcVar14;
  uint uVar15;
  long lVar16;
  long lVar17;
  uint uVar18;
  long lVar19;
  long lVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  long *local_68;
  
  lVar20 = *(long *)(param_1 + 0x28);
  iVar21 = 0;
  if (*(long *)(lVar20 + 0xc0) != 0) {
    iVar21 = (int)((long)(ulong)*(uint *)(lVar20 + 0xb8) / *(long *)(lVar20 + 0xc0));
  }
  uVar11 = *(uint *)(param_1 + 0x30);
  uVar1 = uVar11 - 1 & -iVar21;
  uVar18 = *(uint *)(lVar20 + 0x20);
  iVar22 = uVar18 - uVar1;
  if (uVar1 + iVar21 <= uVar18) {
    iVar22 = iVar21;
  }
  if (uVar18 < uVar11) {
    iVar22 = uVar11 - uVar1;
  }
  *(byte *)(lVar20 + 0x19) = *(byte *)(lVar20 + 0x19) | 4;
  if (0 < iVar22) {
    iVar23 = 0;
    bVar5 = false;
    iVar21 = uVar1 + 1;
LAB_0105a634:
    if (((iVar23 + iVar21 != *(int *)(param_1 + 0x30)) &&
        (puVar13 = *(uint **)(lVar20 + 0x40), puVar13 != (uint *)0x0)) &&
       (uVar11 = iVar23 + uVar1, uVar11 < *puVar13)) {
      do {
        uVar18 = puVar13[2];
        if (uVar18 == 0) {
          if (*puVar13 < 0xf81) {
            if ((*(byte *)((long)puVar13 + (ulong)(uVar11 >> 3) + 0x10) >> (ulong)(uVar11 & 7) & 1)
                != 0) goto LAB_0105a758;
          }
          else {
            uVar18 = puVar13[(ulong)(uVar11 % 0x7c) + 4];
            if (uVar18 != 0) {
              uVar15 = uVar11 % 0x7c;
              goto LAB_0105a7d4;
            }
          }
          break;
        }
        uVar15 = 0;
        if (uVar18 != 0) {
          uVar15 = uVar11 / uVar18;
        }
        uVar11 = uVar11 - uVar15 * uVar18;
        puVar13 = *(uint **)(puVar13 + (ulong)uVar15 * 2 + 4);
      } while (puVar13 != (uint *)0x0);
    }
    goto LAB_0105a678;
  }
  iVar6 = 0;
  goto LAB_0105a944;
  while( true ) {
    uVar2 = 0;
    if (uVar15 != 0x7b) {
      uVar2 = uVar15 + 1;
    }
    uVar18 = puVar13[(ulong)uVar2 + 4];
    uVar15 = uVar2;
    if (uVar18 == 0) break;
LAB_0105a7d4:
    if (uVar18 == uVar11 + 1) goto LAB_0105a758;
  }
LAB_0105a678:
  iVar6 = 0;
  if (*(long *)(lVar20 + 0xc0) != 0) {
    iVar6 = (int)((long)sqlite3PendingByte / *(long *)(lVar20 + 0xc0));
  }
  if (iVar23 + iVar21 != iVar6 + 1) {
    iVar6 = (**(code **)(lVar20 + 0x108))(lVar20,iVar23 + iVar21,&local_68,0);
    if (iVar6 != 0) goto LAB_0105a944;
    iVar6 = pager_write(local_68);
    if ((*(ushort *)((long)local_68 + 0x34) & 8) != 0) {
      bVar5 = true;
    }
    if ((*(ushort *)((long)local_68 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar12 = local_68[5];
      lVar7 = local_68[6];
      lVar9 = local_68[1];
      lVar16 = *(long *)(lVar12 + 0xc0);
      plVar8 = *(long **)(lVar12 + 0x48);
      lVar19 = *plVar8;
      lVar17 = *(long *)(lVar12 + 0xa8);
      *(int *)(lVar12 + 0x98) = *(int *)(lVar12 + 0x98) + -1;
      pcVar14 = *(code **)(lVar19 + 0x90);
      *(long **)(lVar12 + 0xa8) = local_68;
      local_68[4] = lVar17;
      (*pcVar14)(plVar8,lVar16 * (ulong)((int)lVar7 - 1),lVar9);
    }
    goto LAB_0105a720;
  }
LAB_0105a690:
  iVar6 = 0;
LAB_0105a720:
  iVar23 = iVar23 + 1;
  if ((iVar22 <= iVar23) || (iVar6 != 0)) goto LAB_0105a868;
  goto LAB_0105a634;
LAB_0105a758:
  lVar7 = (*DAT_01118628)(*(undefined8 *)(*(long *)(lVar20 + 0x118) + 0x40),iVar23 + iVar21,0);
  if (lVar7 != 0) {
    plVar8 = *(long **)(lVar7 + 8);
    lVar9 = *(long *)(lVar20 + 0x118);
    if (*plVar8 == 0) {
      local_68 = (long *)pcacheFetchFinishWithInit(lVar9,iVar23 + iVar21,lVar7);
      if (local_68 == (long *)0x0) goto LAB_0105a690;
    }
    else {
      sVar3 = *(short *)((long)plVar8 + 0x36);
      *(int *)(lVar9 + 0x18) = *(int *)(lVar9 + 0x18) + 1;
      *(short *)((long)plVar8 + 0x36) = sVar3 + 1;
      local_68 = plVar8;
    }
    if ((*(ushort *)((long)local_68 + 0x34) & 8) != 0) {
      bVar5 = true;
    }
    if ((*(ushort *)((long)local_68 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar12 = local_68[5];
      lVar7 = local_68[6];
      lVar9 = local_68[1];
      lVar16 = *(long *)(lVar12 + 0xc0);
      plVar8 = *(long **)(lVar12 + 0x48);
      lVar19 = *plVar8;
      lVar17 = *(long *)(lVar12 + 0xa8);
      *(int *)(lVar12 + 0x98) = *(int *)(lVar12 + 0x98) + -1;
      pcVar14 = *(code **)(lVar19 + 0x90);
      *(long **)(lVar12 + 0xa8) = local_68;
      local_68[4] = lVar17;
      (*pcVar14)(plVar8,lVar16 * (ulong)((int)lVar7 - 1),lVar9);
    }
  }
  goto LAB_0105a690;
LAB_0105a868:
  if ((iVar6 == 0) && (bVar5)) {
    do {
      lVar7 = (*DAT_01118628)(*(undefined8 *)(*(long *)(lVar20 + 0x118) + 0x40),iVar21,0);
      if (lVar7 != 0) {
        plVar8 = *(long **)(lVar7 + 8);
        lVar9 = *(long *)(lVar20 + 0x118);
        if (*plVar8 == 0) {
          plVar8 = (long *)pcacheFetchFinishWithInit(lVar9,iVar21,lVar7);
          if (plVar8 == (long *)0x0) goto LAB_0105a878;
        }
        else {
          sVar3 = *(short *)((long)plVar8 + 0x36);
          *(int *)(lVar9 + 0x18) = *(int *)(lVar9 + 0x18) + 1;
          *(short *)((long)plVar8 + 0x36) = sVar3 + 1;
        }
        uVar4 = *(ushort *)((long)plVar8 + 0x34);
        *(ushort *)((long)plVar8 + 0x34) = uVar4 | 8;
        if ((uVar4 >> 5 & 1) == 0) {
          sqlite3PcacheRelease();
        }
        else {
          lVar12 = plVar8[5];
          lVar7 = plVar8[6];
          lVar9 = plVar8[1];
          lVar16 = *(long *)(lVar12 + 0xc0);
          plVar10 = *(long **)(lVar12 + 0x48);
          lVar19 = *plVar10;
          lVar17 = *(long *)(lVar12 + 0xa8);
          *(int *)(lVar12 + 0x98) = *(int *)(lVar12 + 0x98) + -1;
          pcVar14 = *(code **)(lVar19 + 0x90);
          *(long **)(lVar12 + 0xa8) = plVar8;
          plVar8[4] = lVar17;
          (*pcVar14)(plVar10,lVar16 * (ulong)((int)lVar7 - 1),lVar9);
        }
      }
LAB_0105a878:
      iVar22 = iVar22 + -1;
      iVar21 = iVar21 + 1;
    } while (iVar22 != 0);
  }
LAB_0105a944:
  *(byte *)(lVar20 + 0x19) = *(byte *)(lVar20 + 0x19) & 0xfb;
  return iVar6;
}

