
ulong pagerWalFrames(long param_1,long param_2,uint param_3,uint param_4)

{
  byte bVar1;
  ulong uVar2;
  ulong uVar3;
  code *pcVar4;
  char cVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  ulong uVar9;
  uint *puVar10;
  uint uVar11;
  long lVar12;
  long *plVar13;
  uint *puVar14;
  uint uVar15;
  long lVar16;
  uint uVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  bool bVar21;
  long local_100;
  uint local_f8;
  long local_a0 [2];
  uint local_8c;
  ulong local_88;
  long *plStack_80;
  long local_78;
  uint local_70;
  uint local_6c;
  undefined8 local_68;
  uint local_60;
  uint local_5c;
  undefined8 local_58;
  uint local_50;
  uint local_4c;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar6 = 1;
  local_a0[0] = param_2;
  if (param_4 != 0) {
    if (param_2 == 0) {
      iVar6 = 0;
    }
    else {
      iVar6 = 0;
      plVar13 = local_a0;
      do {
        if (*(uint *)(param_2 + 0x30) <= param_3) {
          plVar13 = (long *)(param_2 + 0x20);
          iVar6 = iVar6 + 1;
        }
        param_2 = *(long *)(param_2 + 0x20);
        *plVar13 = param_2;
      } while (param_2 != 0);
    }
  }
  lVar16 = local_a0[0];
  *(int *)(param_1 + 0xf8) = *(int *)(param_1 + 0xf8) + iVar6;
  if (*(int *)(local_a0[0] + 0x30) == 1) {
    pager_write_changecounter_part_0(local_a0[0]);
  }
  bVar1 = *(byte *)(param_1 + 0xf);
  uVar2 = *(ulong *)(param_1 + 0x120);
  uVar3 = *(ulong *)(param_1 + 0xc0);
  plVar13 = (long *)**(long **)(uVar2 + 0x30);
  if (((*(long *)(uVar2 + 0x48) == *plVar13 && *(long *)(uVar2 + 0x50) == plVar13[1]) &&
      (*(long *)(uVar2 + 0x58) == plVar13[2] && *(long *)(uVar2 + 0x60) == plVar13[3])) &&
     (*(long *)(uVar2 + 0x68) == plVar13[4] && *(long *)(uVar2 + 0x70) == plVar13[5])) {
    uVar17 = 0;
  }
  else {
    uVar17 = (int)plVar13[2] + 1;
  }
  if (*(short *)(uVar2 + 0x3c) == 0) {
    if ((int)plVar13[0xc] == 0) {
LAB_0045e7e7:
      cVar5 = *(char *)(uVar2 + 0x3f);
LAB_0045e7ec:
      if (cVar5 == '\0') {
        (**(code **)(**(long **)(uVar2 + 8) + 0x70))(*(long **)(uVar2 + 8),3,1,5);
      }
    }
    else {
      iVar6 = sqlite3_initialize();
      if (iVar6 == 0) {
        sqlite3_randomness_part_0(4,&local_88);
      }
      if (*(char *)(uVar2 + 0x3f) == '\0') {
        uVar9 = (**(code **)(**(long **)(uVar2 + 8) + 0x70))(*(long **)(uVar2 + 8),4,4,10);
        if ((int)uVar9 != 0) {
          if ((int)uVar9 != 5) goto LAB_0045e840;
          goto LAB_0045e7e7;
        }
      }
      walRestartHdr(uVar2,local_88 & 0xffffffff);
      if (*(char *)(uVar2 + 0x3f) == '\0') {
        (**(code **)(**(long **)(uVar2 + 8) + 0x70))(*(long **)(uVar2 + 8),4,4,9);
        cVar5 = *(char *)(uVar2 + 0x3f);
        goto LAB_0045e7ec;
      }
    }
    *(undefined2 *)(uVar2 + 0x3c) = 0xffff;
    do {
      uVar9 = walTryBeginRead(uVar2,&local_88,1);
    } while ((int)uVar9 == -1);
    if ((int)uVar9 != 0) goto LAB_0045e840;
  }
  uVar15 = *(uint *)(uVar2 + 0x58);
  local_f8 = (uint)uVar3;
  if (uVar15 == 0) {
    local_68 = 0x18e22d0082067f37;
    local_60 = local_f8 >> 0x18 | (local_f8 & 0xff0000) >> 8 | (local_f8 & 0xff00) << 8 |
               local_f8 << 0x18;
    uVar8 = *(uint *)(uVar2 + 0x88);
    local_5c = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
    if ((uVar8 == 0) && (iVar6 = sqlite3_initialize(), iVar6 == 0)) {
      sqlite3_randomness_part_0(8,uVar2 + 0x68);
    }
    uVar11 = 0;
    local_58 = *(undefined8 *)(uVar2 + 0x68);
    uVar8 = 0;
    puVar10 = (uint *)&local_68;
    do {
      puVar14 = puVar10 + 2;
      uVar11 = uVar11 + *puVar10 + uVar8;
      uVar8 = uVar8 + puVar10[1] + uVar11;
      puVar10 = puVar14;
    } while (puVar14 != &local_50);
    local_50 = uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
               uVar11 * 0x1000000;
    local_4c = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 * 0x1000000;
    *(uint *)(uVar2 + 0x38) = local_f8;
    *(undefined1 *)(uVar2 + 0x55) = 0;
    *(uint *)(uVar2 + 100) = uVar8;
    *(undefined1 *)(uVar2 + 0x43) = 1;
    lVar18 = **(long **)(uVar2 + 0x10);
    *(uint *)(uVar2 + 0x60) = uVar11;
    uVar9 = (**(code **)(lVar18 + 0x18))(*(long **)(uVar2 + 0x10),&local_68,0x20,0);
    if (((int)uVar9 != 0) ||
       (((*(char *)(uVar2 + 0x44) != '\0' && (((int)(uint)bVar1 >> 2 & 3U) != 0)) &&
        (uVar9 = (**(code **)(**(long **)(uVar2 + 0x10) + 0x28))(), (int)uVar9 != 0))))
    goto LAB_0045e840;
  }
  plVar13 = *(long **)(uVar2 + 0x10);
  lVar19 = (long)(int)(local_f8 + 0x18);
  local_78 = 0;
  lVar20 = (ulong)uVar15 * lVar19 + 0x20;
  local_100 = 0;
  lVar18 = lVar16;
  local_88 = uVar2;
  plStack_80 = plVar13;
  local_70 = (uint)bVar1;
  local_6c = local_f8;
  do {
    if (uVar17 != 0) {
      while( true ) {
        if ((*(long *)(lVar18 + 0x20) == 0) && (((param_4 ^ 1) & 1) == 0)) {
          local_100 = lVar18;
          goto LAB_0045ec08;
        }
        local_8c = 0;
        sqlite3WalFindFrame_constprop_0(uVar2,*(undefined4 *)(lVar18 + 0x30),&local_8c);
        if (local_8c < uVar17) break;
        if (local_8c <= *(int *)(uVar2 + 0x7c) - 1U) {
          *(uint *)(uVar2 + 0x7c) = local_8c;
        }
        uVar9 = (**(code **)(**(long **)(uVar2 + 0x10) + 0x18))
                          (*(long **)(uVar2 + 0x10),*(undefined8 *)(lVar18 + 8),uVar3 & 0xffffffff);
        if ((int)uVar9 != 0) goto LAB_0045e840;
        *(ushort *)(lVar18 + 0x34) = *(ushort *)(lVar18 + 0x34) & 0xffbf;
        lVar18 = *(long *)(lVar18 + 0x20);
        if (lVar18 == 0) goto LAB_0045e9d0;
      }
    }
    local_100 = lVar18;
    uVar8 = 0;
    if ((param_4 != 0) && (*(long *)(lVar18 + 0x20) == 0)) {
LAB_0045ec08:
      uVar8 = param_3;
    }
    uVar15 = uVar15 + 1;
    uVar9 = walWriteOneFrame_isra_0
                      (&local_88,*(undefined8 *)(local_100 + 8),*(undefined4 *)(local_100 + 0x30),
                       uVar8,lVar20);
    if ((int)uVar9 != 0) goto LAB_0045e840;
    *(ushort *)(local_100 + 0x34) = *(ushort *)(local_100 + 0x34) | 0x40;
    lVar18 = *(long *)(local_100 + 0x20);
    lVar20 = lVar20 + lVar19;
  } while (lVar18 != 0);
LAB_0045e9d0:
  if (param_4 == 0) {
LAB_0045ed40:
    iVar6 = *(int *)(uVar2 + 0x58);
    iVar7 = 0;
  }
  else {
    if (*(int *)(uVar2 + 0x7c) != 0) {
      iVar6 = *(int *)(uVar2 + 0x38) + 0x18;
      iVar7 = sqlite3_initialize();
      if ((iVar7 == 0) && (0 < iVar6)) {
        lVar18 = (long)iVar6;
        puVar10 = (uint *)sqlite3Malloc(lVar18);
        if (puVar10 != (uint *)0x0) {
          lVar12 = 0x18;
          if (*(int *)(uVar2 + 0x7c) != 1) {
            lVar12 = (ulong)(*(int *)(uVar2 + 0x7c) - 2) * lVar18 + 0x30;
          }
          uVar8 = (**(code **)(**(long **)(uVar2 + 0x10) + 0x10))
                            (*(long **)(uVar2 + 0x10),puVar10,8,lVar12);
          uVar17 = *puVar10;
          *(uint *)(uVar2 + 0x60) =
               uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 | uVar17 << 0x18;
          uVar17 = puVar10[1];
          *(uint *)(uVar2 + 100) =
               uVar17 >> 0x18 | (uVar17 & 0xff0000) >> 8 | (uVar17 & 0xff00) << 8 | uVar17 << 0x18;
          uVar17 = *(uint *)(uVar2 + 0x7c);
          *(undefined4 *)(uVar2 + 0x7c) = 0;
          if ((uVar8 == 0) && (uVar17 <= uVar15)) {
            do {
              lVar12 = (ulong)(uVar17 - 1) * lVar18 + 0x20;
              uVar8 = (**(code **)(**(long **)(uVar2 + 0x10) + 0x10))
                                (*(long **)(uVar2 + 0x10),puVar10,iVar6,lVar12);
              if (uVar8 != 0) {
                sqlite3_free(puVar10);
                uVar9 = (ulong)uVar8;
                goto LAB_0045e840;
              }
              uVar8 = *puVar10;
              uVar11 = puVar10[1];
              uVar17 = uVar17 + 1;
              walEncodeFrame(uVar2,uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 |
                                   uVar8 << 0x18,
                             uVar11 >> 0x18 | (uVar11 & 0xff0000) >> 8 | (uVar11 & 0xff00) << 8 |
                             uVar11 << 0x18,puVar10 + 6,&local_68);
              uVar8 = (**(code **)(**(long **)(uVar2 + 0x10) + 0x18))
                                (*(long **)(uVar2 + 0x10),&local_68,0x18,lVar12);
            } while ((uVar8 == 0) && (uVar17 <= uVar15));
          }
          sqlite3_free(puVar10);
          uVar9 = (ulong)uVar8;
          if (uVar8 != 0) goto LAB_0045e840;
          goto LAB_0045e9fe;
        }
      }
      uVar9 = 7;
      goto LAB_0045e840;
    }
LAB_0045e9fe:
    if ((bVar1 & 3) == 0) {
      if (*(char *)(uVar2 + 0x43) == '\0') goto LAB_0045ed40;
      lVar18 = *(long *)(uVar2 + 0x20);
      iVar7 = 0;
joined_r0x0045ee41:
      uVar9 = 0;
      if (-1 < lVar18) {
LAB_0045ee43:
        lVar19 = (ulong)(iVar7 + uVar15) * lVar19;
        if (lVar18 <= lVar19 + 0x1f) {
          lVar18 = lVar19 + 0x20;
        }
        walLimitSize(uVar2,lVar18);
        *(undefined1 *)(uVar2 + 0x43) = 0;
        uVar9 = uVar9 & 0xffffffff;
LAB_0045ee70:
        if ((int)uVar9 != 0) goto LAB_0045e840;
      }
    }
    else {
      if (*(char *)(uVar2 + 0x45) == '\0') {
LAB_0045f0b8:
        uVar9 = (**(code **)(*plVar13 + 0x28))(plVar13,bVar1 & 3);
        if (*(char *)(uVar2 + 0x43) == '\0') {
          iVar7 = 0;
        }
        else {
          lVar18 = *(long *)(uVar2 + 0x20);
          iVar7 = 0;
          if (-1 < lVar18) goto LAB_0045ee43;
        }
        goto LAB_0045ee70;
      }
      pcVar4 = *(code **)(**(long **)(uVar2 + 0x10) + 0x58);
      if (pcVar4 == (code *)0x0) {
        lVar18 = 0x1000;
      }
      else {
        iVar7 = (*pcVar4)();
        iVar6 = 0x10000;
        if (iVar7 < 0x10001) {
          iVar6 = iVar7;
        }
        lVar18 = (long)iVar6;
        if (iVar7 < 0x20) {
          lVar18 = 0x200;
        }
      }
      lVar12 = lVar20 + -1 + lVar18;
      lVar12 = lVar12 - lVar12 % lVar18;
      local_78 = lVar12;
      if (lVar20 < lVar12) {
        iVar7 = 0;
        do {
          uVar9 = walWriteOneFrame_isra_0
                            (&local_88,*(undefined8 *)(local_100 + 8),
                             *(undefined4 *)(local_100 + 0x30),param_3,lVar20);
          if ((int)uVar9 != 0) goto LAB_0045e840;
          lVar20 = lVar20 + lVar19;
          iVar7 = iVar7 + 1;
        } while (lVar20 < lVar12);
      }
      else {
        if (lVar12 == lVar20) goto LAB_0045f0b8;
        iVar7 = 0;
      }
      if (*(char *)(uVar2 + 0x43) != '\0') {
        lVar18 = *(long *)(uVar2 + 0x20);
        goto joined_r0x0045ee41;
      }
    }
    iVar6 = *(int *)(uVar2 + 0x58);
  }
  lVar18 = lVar16;
  do {
    if ((*(byte *)(lVar18 + 0x34) & 0x40) == 0) {
      bVar21 = true;
      uVar9 = 0;
    }
    else {
      iVar6 = iVar6 + 1;
      uVar9 = walIndexAppend(uVar2,iVar6,*(undefined4 *)(lVar18 + 0x30));
      bVar21 = (int)uVar9 == 0;
    }
    lVar18 = *(long *)(lVar18 + 0x20);
  } while ((lVar18 != 0) && (bVar21));
  if ((iVar7 == 0) || (!bVar21)) {
LAB_0045edc0:
    if ((int)uVar9 == 0) {
      *(int *)(uVar2 + 0x58) = iVar6;
      *(ushort *)(uVar2 + 0x56) = (ushort)(uVar3 >> 0x10) | (ushort)((uVar3 >> 8 & 0xff) << 8);
      if (param_4 != 0) {
        *(int *)(uVar2 + 0x50) = *(int *)(uVar2 + 0x50) + 1;
        *(uint *)(uVar2 + 0x5c) = param_3;
        walIndexWriteHdr(uVar2);
        *(int *)(uVar2 + 0x18) = iVar6;
        uVar9 = uVar9 & 0xffffffff;
      }
      lVar18 = *(long *)(param_1 + 0x70);
      if (lVar18 != 0) {
        uVar9 = uVar9 & 0xffffffff;
        do {
          backupUpdate(lVar18,*(undefined4 *)(lVar16 + 0x30),*(undefined8 *)(lVar16 + 8));
          lVar16 = *(long *)(lVar16 + 0x20);
          while( true ) {
            if (lVar16 == 0) goto LAB_0045e840;
            lVar18 = *(long *)(param_1 + 0x70);
            if (lVar18 != 0) break;
            lVar16 = *(long *)(lVar16 + 0x20);
          }
        } while( true );
      }
    }
  }
  else {
    iVar7 = iVar7 + iVar6;
    do {
      iVar6 = iVar6 + 1;
      uVar9 = walIndexAppend(uVar2,iVar6,*(undefined4 *)(local_100 + 0x30));
      if (iVar7 == iVar6) goto LAB_0045edc0;
    } while ((int)uVar9 == 0);
  }
LAB_0045e840:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar9;
}

