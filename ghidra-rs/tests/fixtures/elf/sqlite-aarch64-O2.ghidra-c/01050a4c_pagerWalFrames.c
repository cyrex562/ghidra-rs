
/* WARNING: Type propagation algorithm not settling */

ulong pagerWalFrames(long param_1,long param_2,uint param_3,int param_4)

{
  bool bVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  bool bVar5;
  int iVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  ulong uVar10;
  uint *puVar11;
  uint uVar12;
  long *plVar13;
  code *pcVar14;
  long lVar15;
  long *plVar16;
  undefined8 uVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  uint uVar21;
  ulong uVar22;
  long lVar23;
  long lVar24;
  long lVar25;
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  long local_a8;
  undefined8 local_a0;
  undefined4 local_98;
  int local_94;
  undefined8 local_90;
  undefined1 local_88;
  undefined1 local_87;
  undefined1 local_86;
  undefined1 local_85;
  undefined1 local_84;
  undefined1 local_83;
  undefined1 local_82;
  undefined1 local_81;
  long local_80;
  long *plStack_78;
  long local_70;
  uint local_68;
  int iStack_64;
  
  local_a8 = param_2;
  if (param_4 == 0) {
    iVar8 = 1;
  }
  else {
    iVar8 = 0;
    plVar13 = &local_a8;
    do {
      lVar15 = *(long *)(param_2 + 0x20);
      if (param_3 < *(uint *)(param_2 + 0x30)) {
      }
      else {
        iVar8 = iVar8 + 1;
        plVar13 = (long *)(param_2 + 0x20);
      }
      *plVar13 = lVar15;
      param_2 = lVar15;
    } while (lVar15 != 0);
  }
  lVar15 = local_a8;
  *(int *)(param_1 + 0xf8) = *(int *)(param_1 + 0xf8) + iVar8;
  if (*(int *)(local_a8 + 0x30) == 1) {
    uVar12 = *(uint *)(*(long *)(local_a8 + 0x28) + 0x88);
    uVar12 = (uVar12 & 0xff00ff00) >> 8 | (uVar12 & 0xff00ff) << 8;
    uVar12 = (uVar12 >> 0x10 | uVar12 << 0x10) + 1;
    uVar12 = (uVar12 & 0xff00ff00) >> 8 | (uVar12 & 0xff00ff) << 8;
    uVar12 = uVar12 >> 0x10 | uVar12 << 0x10;
    *(uint *)(*(long *)(local_a8 + 8) + 0x18) = uVar12;
    *(uint *)(*(long *)(local_a8 + 8) + 0x5c) = uVar12;
    *(undefined4 *)(*(long *)(local_a8 + 8) + 0x60) = 0x48572e00;
  }
  lVar18 = *(long *)(param_1 + 0x120);
  plVar16 = (long *)(lVar18 + 0x48);
  plVar13 = (long *)**(undefined8 **)(lVar18 + 0x30);
  if (((((*plVar16 == *plVar13 && *(long *)(lVar18 + 0x50) == plVar13[1]) &&
        *(long *)(lVar18 + 0x58) == plVar13[2]) && *(long *)(lVar18 + 0x60) == plVar13[3]) &&
      *(long *)(lVar18 + 0x68) == plVar13[4]) && *(long *)(lVar18 + 0x70) == plVar13[5]) {
    uVar12 = 0;
  }
  else {
    uVar12 = (int)plVar13[2] + 1;
  }
  uVar17 = *(undefined8 *)(param_1 + 0xc0);
  bVar3 = *(byte *)(param_1 + 0xf);
  if (*(short *)(lVar18 + 0x3c) == 0) {
    if ((int)plVar13[0xc] == 0) {
LAB_01051008:
      if (*(char *)(lVar18 + 0x3f) == '\0') {
        (**(code **)(**(long **)(lVar18 + 8) + 0x70))(*(long **)(lVar18 + 8),3,1,5);
      }
      iVar8 = 1;
      *(undefined2 *)(lVar18 + 0x3c) = 0xffff;
      do {
        uVar22 = walTryBeginRead(lVar18,&local_a0,1,iVar8);
        iVar8 = iVar8 + 1;
      } while ((int)uVar22 == -1);
    }
    else {
      sqlite3_randomness(4,&local_a0);
      if (*(char *)(lVar18 + 0x3f) != '\0') {
LAB_01050ca8:
        walRestartHdr(lVar18,local_a0 & 0xffffffff);
        if (*(char *)(lVar18 + 0x3f) == '\0') {
          (**(code **)(**(long **)(lVar18 + 8) + 0x70))(*(long **)(lVar18 + 8),4,4,9);
        }
        goto LAB_01051008;
      }
      uVar22 = (**(code **)(**(long **)(lVar18 + 8) + 0x70))(*(long **)(lVar18 + 8),4,4,10);
      if ((int)uVar22 == 5) goto LAB_01051008;
      if ((int)uVar22 == 0) goto LAB_01050ca8;
    }
    if ((int)uVar22 != 0) {
      return uVar22;
    }
  }
  uVar22 = (ulong)*(uint *)(lVar18 + 0x58);
  iVar8 = (int)uVar17;
  if (*(uint *)(lVar18 + 0x58) == 0) {
    iVar6 = *(int *)(lVar18 + 0x88);
    auVar26._4_4_ = iVar6;
    auVar26._0_4_ = iVar6;
    auVar26._8_4_ = iVar6;
    auVar26._12_4_ = iVar6;
    auVar27._8_8_ = 0xfffffff8;
    auVar27._0_8_ = 0xfffffff0ffffffe8;
    auVar27 = NEON_ushl(auVar26,auVar27,4);
    local_98 = CONCAT13((char)uVar17,
                        CONCAT12((char)((ulong)uVar17 >> 8),
                                 CONCAT11((char)((ulong)uVar17 >> 0x10),
                                          (char)((ulong)uVar17 >> 0x18))));
    local_a0 = 0x18e22d0082067f37;
    local_94 = CONCAT13(auVar27[0xc],CONCAT12(auVar27[8],CONCAT11(auVar27[4],auVar27[0])));
    if (iVar6 == 0) {
      sqlite3_randomness(8,lVar18 + 0x68);
    }
    *(int *)(lVar18 + 0x38) = iVar8;
    *(undefined1 *)(lVar18 + 0x55) = 0;
    local_90 = *(undefined8 *)(lVar18 + 0x68);
    iVar6 = local_a0._4_4_ + (uint)local_a0 + (uint)local_a0 + local_98;
    iVar2 = local_94 + local_a0._4_4_ + (uint)local_a0 + iVar6;
    iVar6 = iVar6 + (int)local_90 + iVar2;
    local_85 = (undefined1)iVar6;
    iVar2 = iVar2 + (int)((ulong)local_90 >> 0x20) + iVar6;
    local_88 = (undefined1)((uint)iVar6 >> 0x18);
    local_87 = (undefined1)((uint)iVar6 >> 0x10);
    local_86 = (undefined1)((uint)iVar6 >> 8);
    local_84 = (undefined1)((uint)iVar2 >> 0x18);
    local_81 = (undefined1)iVar2;
    local_83 = (undefined1)((uint)iVar2 >> 0x10);
    local_82 = (undefined1)((uint)iVar2 >> 8);
    *(int *)(lVar18 + 0x60) = iVar6;
    *(int *)(lVar18 + 100) = iVar2;
    *(undefined1 *)(lVar18 + 0x43) = 1;
    uVar10 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x18))
                       (*(long **)(lVar18 + 0x10),&local_a0,0x20,0);
    if ((int)uVar10 != 0) {
      return uVar10;
    }
    if (((*(char *)(lVar18 + 0x44) != '\0') && ((bVar3 >> 2 & 3) != 0)) &&
       (uVar10 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x28))(), (int)uVar10 != 0)) {
      return uVar10;
    }
  }
  lVar20 = 0;
  plVar13 = *(long **)(lVar18 + 0x10);
  local_70 = 0;
  lVar19 = (long)(iVar8 + 0x18);
  lVar23 = lVar19 * uVar22 + 0x20;
  lVar24 = lVar15;
  local_80 = lVar18;
  plStack_78 = plVar13;
  local_68 = (uint)bVar3;
  iStack_64 = iVar8;
  do {
    uVar21 = param_3;
    if (uVar12 == 0) {
LAB_01050bf8:
      if (param_4 == 0) {
        uVar21 = 0;
      }
      else if (*(long *)(lVar24 + 0x20) != 0) {
        uVar21 = 0;
      }
LAB_01050c10:
      uVar10 = walWriteOneFrame(&local_80,lVar24,uVar21,lVar23);
      if ((int)uVar10 != 0) {
        return uVar10;
      }
      uVar22 = (ulong)((int)uVar22 + 1);
      lVar23 = lVar23 + lVar19;
      *(ushort *)(lVar24 + 0x34) = *(ushort *)(lVar24 + 0x34) | 0x40;
      lVar20 = lVar24;
    }
    else {
      if ((param_4 != 0) && (*(long *)(lVar24 + 0x20) == 0)) goto LAB_01050c10;
      local_a0 = local_a0 & 0xffffffff00000000;
      sqlite3WalFindFrame(lVar18,*(undefined4 *)(lVar24 + 0x30),&local_a0);
      if ((uint)local_a0 < uVar12) goto LAB_01050bf8;
      if ((uint)local_a0 <= *(int *)(lVar18 + 0x7c) - 1U) {
        *(uint *)(lVar18 + 0x7c) = (uint)local_a0;
      }
      uVar10 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x18))
                         (*(long **)(lVar18 + 0x10),*(undefined8 *)(lVar24 + 8),uVar17,
                          lVar19 * (ulong)((uint)local_a0 - 1) + 0x38);
      if ((int)uVar10 != 0) {
        return uVar10;
      }
      *(ushort *)(lVar24 + 0x34) = *(ushort *)(lVar24 + 0x34) & 0xffbf;
    }
    lVar24 = *(long *)(lVar24 + 0x20);
  } while (lVar24 != 0);
  if (param_4 == 0) {
    uVar22 = 0;
    uVar12 = 0;
    goto LAB_010511c0;
  }
  uVar21 = (uint)uVar22;
  if (*(int *)(lVar18 + 0x7c) != 0) {
    iVar8 = *(int *)(lVar18 + 0x38);
    iVar6 = sqlite3_initialize();
    if ((iVar8 < -0x17) || (iVar6 != 0)) {
      return 7;
    }
    uVar22 = (ulong)(iVar8 + 0x18);
    puVar11 = (uint *)sqlite3Malloc(uVar22);
    if (puVar11 == (uint *)0x0) {
      return 7;
    }
    lVar24 = 0x18;
    if (*(int *)(lVar18 + 0x7c) != 1) {
      lVar24 = uVar22 * (*(int *)(lVar18 + 0x7c) - 2) + 0x30;
    }
    uVar7 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x10))
                      (*(long **)(lVar18 + 0x10),puVar11,8,lVar24);
    uVar12 = (*puVar11 & 0xff00ff00) >> 8 | (*puVar11 & 0xff00ff) << 8;
    *(uint *)(lVar18 + 0x60) = uVar12 >> 0x10 | uVar12 << 0x10;
    uVar9 = (puVar11[1] & 0xff00ff00) >> 8 | (puVar11[1] & 0xff00ff) << 8;
    uVar12 = *(uint *)(lVar18 + 0x7c);
    *(undefined4 *)(lVar18 + 0x7c) = 0;
    *(uint *)(lVar18 + 100) = uVar9 >> 0x10 | uVar9 << 0x10;
    if ((uVar7 == 0) && (uVar12 <= uVar21)) {
      while( true ) {
        lVar24 = uVar22 * (uVar12 - 1);
        uVar7 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x10))
                          (*(long **)(lVar18 + 0x10),puVar11,uVar22,lVar24 + 0x20);
        if (uVar7 != 0) break;
        uVar9 = (*puVar11 & 0xff00ff00) >> 8 | (*puVar11 & 0xff00ff) << 8;
        uVar7 = (puVar11[1] & 0xff00ff00) >> 8 | (puVar11[1] & 0xff00ff) << 8;
        walEncodeFrame(lVar18,uVar9 >> 0x10 | uVar9 << 0x10,uVar7 >> 0x10 | uVar7 << 0x10,
                       puVar11 + 6,&local_a0);
        uVar7 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x18))
                          (*(long **)(lVar18 + 0x10),&local_a0,0x18,lVar24 + 0x20);
        if ((uVar21 < uVar12 + 1) || (uVar12 = uVar12 + 1, uVar7 != 0)) break;
      }
    }
    if (sqlite3Config != 0) {
      iVar8 = (*DAT_01118580)(puVar11);
      sqlite3Stat = sqlite3Stat - iVar8;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar11);
    if (uVar7 != 0) {
      return (ulong)uVar7;
    }
  }
  if ((bVar3 & 3) == 0) {
    uVar22 = 0;
    uVar12 = 0;
    cVar4 = *(char *)(lVar18 + 0x43);
  }
  else {
    if (*(char *)(lVar18 + 0x45) == '\0') {
      uVar12 = 0;
    }
    else {
      pcVar14 = *(code **)(**(long **)(lVar18 + 0x10) + 0x58);
      if (pcVar14 == (code *)0x0) {
        uVar22 = 0x1000;
      }
      else {
        uVar9 = (*pcVar14)();
        uVar12 = uVar9;
        if (0xffff < uVar9) {
          uVar12 = 0x10000;
        }
        uVar7 = 0x200;
        if (0x1f < (int)uVar9) {
          uVar7 = uVar12;
        }
        uVar22 = (ulong)uVar7;
      }
      uVar12 = 0;
      lVar24 = 0;
      if (uVar22 != 0) {
        lVar24 = (long)(uVar22 + lVar23 + -1) / (long)uVar22;
      }
      lVar24 = lVar24 * uVar22;
      local_70 = lVar24;
      if (lVar23 < lVar24) {
        lVar25 = lVar23;
        do {
          uVar22 = walWriteOneFrame(&local_80,lVar20,param_3,lVar25);
          if ((int)uVar22 != 0) {
            return uVar22;
          }
          lVar25 = lVar25 + lVar19;
          uVar12 = uVar12 + 1;
        } while (lVar25 < lVar24);
      }
      if (lVar24 != lVar23) {
        uVar22 = 0;
        cVar4 = *(char *)(lVar18 + 0x43);
        goto joined_r0x01051074;
      }
    }
    uVar22 = (**(code **)(*plVar13 + 0x28))(plVar13,bVar3 & 3);
    cVar4 = *(char *)(lVar18 + 0x43);
  }
joined_r0x01051074:
  if ((cVar4 != '\0') && (lVar23 = *(long *)(lVar18 + 0x20), -1 < lVar23)) {
    uVar22 = uVar22 & 0xffffffff;
    lVar24 = lVar19 * (ulong)(uVar12 + uVar21) + 0x20;
    if (lVar24 <= lVar23) {
      lVar24 = lVar23;
    }
    if (sqlite3Hooks_0 != (code *)0x0) {
      (*sqlite3Hooks_0)();
    }
    uVar10 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x30))(*(long **)(lVar18 + 0x10),&local_a0);
    if ((int)uVar10 == 0) {
      if (lVar24 < (long)local_a0) {
        uVar10 = (**(code **)(**(long **)(lVar18 + 0x10) + 0x20))(*(long **)(lVar18 + 0x10),lVar24);
      }
      else {
        uVar10 = 0;
      }
    }
    if (sqlite3Hooks_1 != (code *)0x0) {
      uVar10 = uVar10 & 0xffffffff;
      (*sqlite3Hooks_1)();
    }
    if ((int)uVar10 != 0) {
      sqlite3_log(uVar10,"cannot limit WAL size: %s",*(undefined8 *)(lVar18 + 0x80));
    }
    *(undefined1 *)(lVar18 + 0x43) = 0;
  }
LAB_010511c0:
  iVar8 = *(int *)(lVar18 + 0x58);
  if ((lVar15 != 0) && ((int)uVar22 == 0)) {
    lVar23 = lVar15;
    do {
      if ((*(ushort *)(lVar23 + 0x34) >> 6 & 1) == 0) {
        uVar22 = 0;
        lVar23 = *(long *)(lVar23 + 0x20);
      }
      else {
        iVar8 = iVar8 + 1;
        uVar22 = walIndexAppend(lVar18,iVar8,*(undefined4 *)(lVar23 + 0x30));
        lVar23 = *(long *)(lVar23 + 0x20);
      }
    } while ((lVar23 != 0) && ((int)uVar22 == 0));
  }
  bVar5 = (int)uVar22 == 0;
  if (((int)uVar22 == 0) && (0 < (int)uVar12)) {
    do {
      iVar8 = iVar8 + 1;
      uVar22 = walIndexAppend(lVar18,iVar8,*(undefined4 *)(lVar20 + 0x30));
      bVar5 = (int)uVar22 == 0;
      if ((int)uVar22 != 0) break;
      bVar1 = 1 < uVar12;
      uVar12 = uVar12 - 1;
    } while (bVar1);
  }
  if (bVar5) {
    *(int *)(lVar18 + 0x58) = iVar8;
    *(ushort *)(lVar18 + 0x56) = (ushort)uVar17 & 0xff00 | (ushort)((ulong)uVar17 >> 0x10);
    if (param_4 != 0) {
      iVar6 = *(int *)(lVar18 + 0x50);
      *(uint *)(lVar18 + 0x5c) = param_3;
      *(int *)(lVar18 + 0x50) = iVar6 + 1;
      plVar13 = (long *)**(undefined8 **)(lVar18 + 0x30);
      *(undefined1 *)(lVar18 + 0x54) = 1;
      iVar6 = iVar6 + *(int *)(lVar18 + 0x4c) + 0x5bc431;
      *(undefined4 *)(lVar18 + 0x48) = 0x2de218;
      iVar2 = *(int *)(lVar18 + 0x4c) + *(int *)(lVar18 + 0x54) + 0x2de218 + iVar6;
      iVar6 = iVar6 + iVar8 + iVar2;
      iVar2 = iVar2 + param_3 + iVar6;
      iVar6 = iVar6 + *(int *)(lVar18 + 0x60) + iVar2;
      lVar24 = *plVar16;
      iVar2 = iVar2 + *(int *)(lVar18 + 100) + iVar6;
      iVar6 = iVar6 + *(int *)(lVar18 + 0x68) + iVar2;
      *(int *)(lVar18 + 0x70) = iVar6;
      *(int *)(lVar18 + 0x74) = iVar2 + *(int *)(lVar18 + 0x6c) + iVar6;
      lVar20 = *(long *)(lVar18 + 0x60);
      lVar23 = *(long *)(lVar18 + 0x58);
      auVar27 = *(undefined1 (*) [16])(lVar18 + 0x68);
      plVar13[7] = *(long *)(lVar18 + 0x50);
      plVar13[6] = lVar24;
      plVar13[9] = lVar20;
      plVar13[8] = lVar23;
      plVar13[0xb] = auVar27._8_8_;
      plVar13[10] = auVar27._0_8_;
      if (*(char *)(lVar18 + 0x3f) != '\x02') {
        (**(code **)(**(long **)(lVar18 + 8) + 0x78))();
      }
      lVar20 = *(long *)(lVar18 + 0x60);
      lVar23 = *(long *)(lVar18 + 0x58);
      auVar27 = *(undefined1 (*) [16])(lVar18 + 0x68);
      lVar24 = *plVar16;
      plVar13[1] = *(long *)(lVar18 + 0x50);
      *plVar13 = lVar24;
      plVar13[3] = lVar20;
      plVar13[2] = lVar23;
      plVar13[5] = auVar27._8_8_;
      plVar13[4] = auVar27._0_8_;
      *(int *)(lVar18 + 0x18) = iVar8;
    }
  }
  else if ((int)uVar22 != 0) {
    return uVar22;
  }
  lVar18 = *(long *)(param_1 + 0x70);
  if ((lVar18 != 0) && (lVar15 != 0)) {
    while( true ) {
      if (lVar18 != 0) {
        backupUpdate(lVar18,*(undefined4 *)(lVar15 + 0x30),*(undefined8 *)(lVar15 + 8));
      }
      lVar15 = *(long *)(lVar15 + 0x20);
      if (lVar15 == 0) break;
      lVar18 = *(long *)(param_1 + 0x70);
    }
  }
  return 0;
}

