
ulong sqlite3PagerSavepoint(long param_1,int param_2,int param_3)

{
  undefined4 uVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  undefined4 *puVar6;
  long lVar7;
  undefined *puVar8;
  undefined8 *puVar9;
  long lVar10;
  long lVar11;
  ulong uVar12;
  int iVar13;
  long *plVar14;
  bool bVar15;
  uint uVar16;
  long lVar17;
  long lVar18;
  ulong uVar19;
  uint uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  undefined8 uVar23;
  undefined8 uVar24;
  undefined8 uVar25;
  long local_70;
  uint local_68 [2];
  long local_60 [2];
  
  if (*(uint *)(param_1 + 0x30) != 0) {
    return (ulong)*(uint *)(param_1 + 0x30);
  }
  if (*(int *)(param_1 + 0x80) <= param_3) {
    return 0;
  }
  iVar13 = param_3;
  if (param_2 != 1) {
    iVar13 = param_3 + 1;
  }
  if (iVar13 < *(int *)(param_1 + 0x80)) {
    lVar7 = (long)param_3;
    if (param_2 != 1) {
      lVar7 = lVar7 + 1;
    }
    lVar17 = lVar7 * 0x38 + 0x10;
    do {
      sqlite3BitvecDestroy(*(undefined8 *)(*(long *)(param_1 + 0x78) + lVar17));
      lVar7 = lVar7 + 1;
      lVar17 = lVar17 + 0x38;
    } while (lVar7 < *(int *)(param_1 + 0x80));
  }
  *(int *)(param_1 + 0x80) = iVar13;
  if (param_2 == 1) {
    lVar7 = *(long *)(param_1 + 0x78) + (long)iVar13 * 0x38;
    if (*(int *)(lVar7 + 0x20) == 0) {
      return 0;
    }
    puVar8 = (undefined *)**(undefined8 **)(param_1 + 0x58);
    if (puVar8 == (undefined *)0x0) {
      return 0;
    }
    if (puVar8 == &MemJournalMethods) {
      uVar12 = memjrnlTruncate(*(undefined8 **)(param_1 + 0x58),
                               (*(long *)(param_1 + 0xc0) + 4) * (ulong)*(uint *)(lVar7 + 0x1c));
    }
    else {
      uVar12 = 0;
    }
    *(undefined4 *)(param_1 + 0x3c) = *(undefined4 *)(lVar7 + 0x1c);
    return uVar12;
  }
  lVar7 = *(long *)(param_1 + 0x120);
  if ((lVar7 == 0) && (**(long **)(param_1 + 0x50) == 0)) {
    return 0;
  }
  if (iVar13 == 0) {
LAB_010555ac:
    *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(param_1 + 0x24);
    *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
    if (lVar7 != 0) {
      if (*(char *)(lVar7 + 0x40) == '\0') {
        uVar12 = 0;
        goto LAB_010557d8;
      }
      uVar16 = *(uint *)(lVar7 + 0x58);
      puVar9 = (undefined8 *)**(long **)(lVar7 + 0x30);
      uVar24 = puVar9[1];
      uVar23 = *puVar9;
      uVar22 = puVar9[3];
      uVar21 = puVar9[2];
      uVar25 = puVar9[4];
      *(undefined8 *)(lVar7 + 0x70) = puVar9[5];
      *(undefined8 *)(lVar7 + 0x68) = uVar25;
      *(undefined8 *)(lVar7 + 0x60) = uVar22;
      *(undefined8 *)(lVar7 + 0x58) = uVar21;
      uVar4 = *(uint *)(lVar7 + 0x58);
      *(undefined8 *)(lVar7 + 0x50) = uVar24;
      *(undefined8 *)(lVar7 + 0x48) = uVar23;
      if (uVar16 < uVar4 + 1) {
        uVar3 = 0;
      }
      else {
        uVar4 = uVar4 + 0x1001;
        do {
          if (((ulong)uVar4 + 0xffffffff021 & 0xffffffff000) == 0) {
            puVar6 = (undefined4 *)(**(long **)(lVar7 + 0x30) + (ulong)(uVar4 - 0x1000) * 4 + 0x84);
          }
          else {
            puVar6 = (undefined4 *)
                     ((*(long **)(lVar7 + 0x30))[(int)((ulong)uVar4 + 0xffffffff021 >> 0xc)] +
                     (ulong)(uVar4 - 0xfdf & 0xfff) * 4);
          }
          uVar3 = pagerUndoCallback(param_1,*puVar6);
          uVar20 = uVar4 - 0xfff;
          uVar4 = uVar4 + 1;
        } while (uVar3 == 0 && uVar20 <= uVar16);
        uVar4 = *(uint *)(lVar7 + 0x58);
      }
      if ((uVar16 != uVar4) && (uVar4 != 0)) {
        uVar12 = (ulong)(uVar4 + 0x1000) + 0xffffffff021;
        uVar19 = uVar12 >> 0xc;
        iVar13 = (int)uVar19;
        if ((*(int *)(lVar7 + 0x28) <= iVar13) ||
           (lVar17 = *(long *)(*(long *)(lVar7 + 0x30) +
                              (-(uVar12 >> 0x2b & 1) & 0xfffffff800000000 |
                              (uVar19 & 0xffffffff) << 3)), lVar17 == 0)) {
          iVar5 = walIndexPageRealloc(lVar7,uVar19 & 0xffffffff,local_60);
          if ((local_60[0] == 0) || (iVar5 != 0)) goto LAB_010557d4;
          uVar4 = *(uint *)(lVar7 + 0x58);
          lVar17 = local_60[0];
        }
        lVar7 = 0x88;
        if (iVar13 != 0) {
          lVar7 = 0;
        }
        lVar18 = 0;
        iVar5 = 0;
        if (iVar13 != 0) {
          iVar5 = iVar13 * 0x1000 + -0x22;
        }
        do {
          if ((int)(uVar4 - iVar5) < (int)(uint)*(ushort *)(lVar17 + 0x4000 + lVar18)) {
            *(undefined2 *)(lVar17 + 0x4000 + lVar18) = 0;
          }
          lVar18 = lVar18 + 2;
        } while (lVar18 != 0x4000);
        lVar7 = lVar7 + (long)(int)(uVar4 - iVar5) * 4;
        fastMemset((____u8)(lVar17 + lVar7),0,(long)(0x4000 - (int)lVar7));
      }
LAB_010557d4:
      uVar12 = (ulong)uVar3;
LAB_010557d8:
      lVar7 = sqlite3PcacheDirtyList(*(undefined8 *)(param_1 + 0x118));
      if ((int)uVar12 != 0) {
        return uVar12;
      }
      if (lVar7 == 0) {
        return uVar12;
      }
      do {
        puVar6 = (undefined4 *)(lVar7 + 0x30);
        lVar7 = *(long *)(lVar7 + 0x20);
        uVar12 = pagerUndoCallback(param_1,*puVar6);
        if (lVar7 == 0) {
          return uVar12;
        }
      } while ((int)uVar12 == 0);
      return uVar12;
    }
    lVar17 = 0;
    bVar15 = true;
    lVar7 = *(long *)(param_1 + 0x60);
    *(long *)(param_1 + 0x60) = 0;
    puVar6 = (undefined4 *)0x0;
LAB_01055820:
    do {
      plVar14 = (long *)(param_1 + 0x60);
      if (lVar7 <= *plVar14) {
        uVar4 = 0;
        break;
      }
      local_68[0] = 0;
      uVar4 = readJournalHdr(param_1,0,lVar7,local_68,&local_70);
      uVar16 = local_68[0];
      if (local_68[0] == 0) {
        lVar18 = *(long *)(param_1 + 0x68) + (ulong)*(uint *)(param_1 + 0xb8);
        if (lVar18 == *(long *)(param_1 + 0x60)) {
          lVar10 = *(long *)(param_1 + 0xc0) + 8;
          uVar16 = 0;
          if (lVar10 != 0) {
            uVar16 = (uint)((lVar7 - lVar18) / lVar10);
          }
          goto joined_r0x010558b8;
        }
      }
      else {
joined_r0x010558b8:
        if ((uVar4 == 0) && (uVar16 != 0)) {
          uVar20 = 1;
          while (*plVar14 < lVar7) {
            uVar4 = pager_playback_one_page(param_1,plVar14,puVar6,1,1);
            if ((uVar4 != 0) || (bVar2 = uVar16 <= uVar20, uVar20 = uVar20 + 1, bVar2))
            goto LAB_0105581c;
          }
          uVar4 = 0;
        }
      }
LAB_0105581c:
    } while (uVar4 == 0);
    if (bVar15) goto LAB_01055a34;
  }
  else {
    lVar18 = *(long *)(param_1 + 0x78) + (long)iVar13 * 0x38;
    lVar17 = lVar18 + -0x38;
    if (lVar17 == 0) goto LAB_010555ac;
    uVar1 = *(undefined4 *)(lVar18 + -0x20);
    puVar6 = (undefined4 *)sqlite3Malloc(0x200);
    if (puVar6 == (undefined4 *)0x0) {
      return 7;
    }
    *puVar6 = uVar1;
    *(undefined8 *)(puVar6 + 0x7e) = 0;
    *(undefined8 *)(puVar6 + 0x7c) = 0;
    *(undefined8 *)(puVar6 + 0x3f) = 0;
    *(undefined8 *)(puVar6 + 0x3d) = 0;
    *(undefined8 *)(puVar6 + 0x3b) = 0;
    *(undefined8 *)(puVar6 + 0x39) = 0;
    *(undefined8 *)(puVar6 + 0x37) = 0;
    *(undefined8 *)(puVar6 + 0x35) = 0;
    *(undefined8 *)(puVar6 + 0x33) = 0;
    *(undefined8 *)(puVar6 + 0x31) = 0;
    *(undefined8 *)(puVar6 + 0x2f) = 0;
    *(undefined8 *)(puVar6 + 0x2d) = 0;
    *(undefined8 *)(puVar6 + 0x2b) = 0;
    *(undefined8 *)(puVar6 + 0x29) = 0;
    *(undefined8 *)(puVar6 + 0x27) = 0;
    *(undefined8 *)(puVar6 + 0x25) = 0;
    *(undefined8 *)(puVar6 + 0x23) = 0;
    *(undefined8 *)(puVar6 + 0x21) = 0;
    *(undefined8 *)(puVar6 + 0x1f) = 0;
    *(undefined8 *)(puVar6 + 0x1d) = 0;
    *(undefined8 *)(puVar6 + 0x1b) = 0;
    *(undefined8 *)(puVar6 + 0x19) = 0;
    *(undefined8 *)(puVar6 + 0x17) = 0;
    *(undefined8 *)(puVar6 + 0x15) = 0;
    *(undefined8 *)(puVar6 + 0x13) = 0;
    *(undefined8 *)(puVar6 + 0x11) = 0;
    *(undefined8 *)(puVar6 + 0xf) = 0;
    *(undefined8 *)(puVar6 + 0xd) = 0;
    *(undefined8 *)(puVar6 + 0xb) = 0;
    *(undefined8 *)(puVar6 + 9) = 0;
    *(undefined8 *)(puVar6 + 7) = 0;
    *(undefined8 *)(puVar6 + 5) = 0;
    *(undefined8 *)(puVar6 + 3) = 0;
    *(undefined8 *)(puVar6 + 1) = 0;
    *(undefined8 *)(puVar6 + 0x47) = 0;
    *(undefined8 *)(puVar6 + 0x45) = 0;
    *(undefined8 *)(puVar6 + 0x4b) = 0;
    *(undefined8 *)(puVar6 + 0x49) = 0;
    *(undefined8 *)(puVar6 + 0x4f) = 0;
    *(undefined8 *)(puVar6 + 0x4d) = 0;
    *(undefined8 *)(puVar6 + 0x53) = 0;
    *(undefined8 *)(puVar6 + 0x51) = 0;
    *(undefined8 *)(puVar6 + 0x57) = 0;
    *(undefined8 *)(puVar6 + 0x55) = 0;
    *(undefined8 *)(puVar6 + 0x5b) = 0;
    *(undefined8 *)(puVar6 + 0x59) = 0;
    *(undefined8 *)(puVar6 + 0x5f) = 0;
    *(undefined8 *)(puVar6 + 0x5d) = 0;
    *(undefined8 *)(puVar6 + 99) = 0;
    *(undefined8 *)(puVar6 + 0x61) = 0;
    *(undefined8 *)(puVar6 + 0x67) = 0;
    *(undefined8 *)(puVar6 + 0x65) = 0;
    *(undefined8 *)(puVar6 + 0x6b) = 0;
    *(undefined8 *)(puVar6 + 0x69) = 0;
    *(undefined8 *)(puVar6 + 0x6f) = 0;
    *(undefined8 *)(puVar6 + 0x6d) = 0;
    *(undefined8 *)(puVar6 + 0x73) = 0;
    *(undefined8 *)(puVar6 + 0x71) = 0;
    *(undefined8 *)(puVar6 + 0x77) = 0;
    *(undefined8 *)(puVar6 + 0x75) = 0;
    *(undefined8 *)(puVar6 + 0x7b) = 0;
    *(undefined8 *)(puVar6 + 0x79) = 0;
    *(undefined8 *)(puVar6 + 0x43) = 0;
    *(undefined8 *)(puVar6 + 0x41) = 0;
    plVar14 = (long *)(param_1 + 0x60);
    lVar7 = *plVar14;
    *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(lVar18 + -0x20);
    *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
    if (*(long *)(param_1 + 0x120) != 0) {
      bVar15 = false;
      *plVar14 = 0;
      goto LAB_01055820;
    }
    lVar10 = *(long *)(lVar18 + -0x30);
    *plVar14 = *(long *)(lVar18 + -0x38);
    lVar18 = lVar7;
    if (lVar10 != 0) {
      lVar18 = lVar10;
    }
    do {
      if (lVar18 <= *plVar14) {
        bVar15 = false;
        goto LAB_01055820;
      }
      uVar4 = pager_playback_one_page(param_1,plVar14,puVar6,1,1);
    } while (uVar4 == 0);
  }
  uVar16 = *(uint *)(lVar17 + 0x1c);
  lVar18 = *(long *)(param_1 + 0x120);
  local_70 = (*(long *)(param_1 + 0xc0) + 4) * (ulong)uVar16;
  if (lVar18 == 0) {
    if (uVar4 != 0) goto LAB_01055a34;
  }
  else {
    if (*(int *)(lVar17 + 0x30) == *(int *)(lVar18 + 0x88)) {
      uVar4 = *(uint *)(lVar17 + 0x24);
    }
    else {
      *(undefined4 *)(lVar17 + 0x24) = 0;
      uVar4 = 0;
      *(undefined4 *)(lVar17 + 0x30) = *(undefined4 *)(lVar18 + 0x88);
    }
    if (uVar4 < *(uint *)(lVar18 + 0x58)) {
      *(uint *)(lVar18 + 0x58) = uVar4;
      *(undefined4 *)(lVar18 + 0x60) = *(undefined4 *)(lVar17 + 0x28);
      *(undefined4 *)(lVar18 + 100) = *(undefined4 *)(lVar17 + 0x2c);
      if (uVar4 != 0) {
        uVar12 = (ulong)(uVar4 + 0x1000) + 0xffffffff021;
        uVar19 = uVar12 >> 0xc;
        iVar13 = (int)uVar19;
        if ((*(int *)(lVar18 + 0x28) <= iVar13) ||
           (lVar10 = *(long *)(*(long *)(lVar18 + 0x30) +
                              (-(uVar12 >> 0x2b & 1) & 0xfffffff800000000 |
                              (uVar19 & 0xffffffff) << 3)), lVar10 == 0)) {
          iVar5 = walIndexPageRealloc(lVar18,uVar19 & 0xffffffff,local_60);
          if ((local_60[0] == 0) || (iVar5 != 0)) goto LAB_010559f8;
          uVar4 = *(uint *)(lVar18 + 0x58);
          lVar10 = local_60[0];
        }
        lVar18 = 0x88;
        if (iVar13 != 0) {
          lVar18 = 0;
        }
        lVar11 = 0;
        iVar5 = 0;
        if (iVar13 != 0) {
          iVar5 = iVar13 * 0x1000 + -0x22;
        }
        do {
          if ((int)(uVar4 - iVar5) < (int)(uint)*(ushort *)(lVar10 + 0x4000 + lVar11)) {
            *(undefined2 *)(lVar10 + 0x4000 + lVar11) = 0;
          }
          lVar11 = lVar11 + 2;
        } while (lVar11 != 0x4000);
        lVar18 = lVar18 + (long)(int)(uVar4 - iVar5) * 4;
        fastMemset((____u8)(lVar10 + lVar18),0,(long)(0x4000 - (int)lVar18));
      }
LAB_010559f8:
      uVar16 = *(uint *)(lVar17 + 0x1c);
    }
  }
  uVar16 = uVar16 - 1;
  do {
    uVar16 = uVar16 + 1;
    if (*(uint *)(param_1 + 0x3c) <= uVar16) {
      uVar4 = 0;
      break;
    }
    uVar4 = pager_playback_one_page(param_1,&local_70,puVar6,0,1);
  } while (uVar4 == 0);
LAB_01055a34:
  sqlite3BitvecDestroy(puVar6);
  if (uVar4 == 0) {
    *(long *)(param_1 + 0x60) = lVar7;
    return 0;
  }
  return (ulong)uVar4;
}

