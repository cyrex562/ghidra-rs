
/* WARNING: Type propagation algorithm not settling */

int allocateBtreePage(long param_1,long *param_2,uint *param_3,uint param_4,char param_5)

{
  undefined8 *puVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  byte bVar5;
  undefined1 auVar6 [16];
  bool bVar7;
  bool bVar8;
  int iVar9;
  long lVar10;
  long lVar11;
  uint uVar12;
  byte bVar13;
  long lVar14;
  long lVar15;
  ulong uVar16;
  long *plVar17;
  long lVar18;
  uint *puVar19;
  uint uVar20;
  byte *pbVar21;
  ulong uVar22;
  uint uVar23;
  ulong uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  ulong uVar29;
  undefined4 *puVar30;
  long lVar31;
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  long local_70;
  long local_68;
  
  lVar31 = *(long *)(param_1 + 0x18);
  uVar28 = *(uint *)(param_1 + 0x40);
  uVar12 = *(uint *)(*(long *)(lVar31 + 0x50) + 0x24);
  uVar12 = (uVar12 & 0xff00ff00) >> 8 | (uVar12 & 0xff00ff) << 8;
  uVar12 = uVar12 >> 0x10 | uVar12 << 0x10;
  if (uVar28 <= uVar12) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x117e3,&DAT_01004379);
    return 0xb;
  }
  if (uVar12 == 0) {
    lVar31 = *(long *)(lVar31 + 0x70);
    bVar8 = *(char *)(param_1 + 0x23) == '\0';
    lVar10 = *(long *)(lVar31 + 0x28);
    if (((*(ushort *)(lVar31 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar10 + 0x20) < *(uint *)(lVar31 + 0x30))) {
      if (*(int *)(lVar10 + 0x30) != 0) {
        return *(int *)(lVar10 + 0x30);
      }
      if (*(uint *)(lVar10 + 0xc0) < *(uint *)(lVar10 + 0xb8)) {
        iVar9 = pagerWriteLargeSector();
      }
      else {
        iVar9 = pager_write();
      }
    }
    else {
      if (*(int *)(lVar10 + 0x80) == 0) goto LAB_0105cfe0;
      iVar9 = subjournalPageIfRequired();
    }
    if (iVar9 != 0) {
      return iVar9;
    }
    uVar28 = *(uint *)(param_1 + 0x40);
LAB_0105cfe0:
    uVar25 = sqlite3PendingByte;
    uVar12 = uVar28 + 1;
    *(uint *)(param_1 + 0x40) = uVar12;
    uVar27 = 0;
    if (*(uint *)(param_1 + 0x34) != 0) {
      uVar27 = uVar25 / *(uint *)(param_1 + 0x34);
    }
    if (uVar28 == uVar27) {
      uVar12 = uVar28 + 2;
      *(uint *)(param_1 + 0x40) = uVar12;
    }
    if (*(char *)(param_1 + 0x21) != '\0') {
      if (uVar12 < 2) {
        uVar28 = 0;
      }
      else {
        uVar28 = *(uint *)(param_1 + 0x38) / 5 + 1;
        uVar25 = 0;
        if (uVar28 != 0) {
          uVar25 = (uVar12 - 2) / uVar28;
        }
        iVar9 = 2;
        if (uVar25 * uVar28 + 1 == uVar27) {
          iVar9 = 3;
        }
        uVar28 = iVar9 + uVar25 * uVar28;
      }
      if (uVar28 == uVar12) {
        iVar9 = btreeGetUnusedPage(param_1,uVar12,&local_68,bVar8);
        if (iVar9 != 0) {
          return iVar9;
        }
        iVar9 = sqlite3PagerWrite(*(undefined8 *)(CONCAT71(local_68._1_7_,(char)local_68) + 0x70));
        releasePage(CONCAT71(local_68._1_7_,(char)local_68));
        if (iVar9 != 0) {
          return iVar9;
        }
        uVar28 = 0;
        if (*(uint *)(param_1 + 0x34) != 0) {
          uVar28 = sqlite3PendingByte / *(uint *)(param_1 + 0x34);
        }
        uVar27 = *(uint *)(param_1 + 0x40);
        uVar12 = uVar27 + 1;
        *(uint *)(param_1 + 0x40) = uVar12;
        if (uVar27 == uVar28) {
          uVar12 = uVar27 + 2;
          *(uint *)(param_1 + 0x40) = uVar12;
        }
      }
    }
    auVar34._4_4_ = uVar12;
    auVar34._0_4_ = uVar12;
    auVar34._8_4_ = uVar12;
    auVar34._12_4_ = uVar12;
    auVar33._8_8_ = 0xfffffff8;
    auVar33._0_8_ = 0xfffffff0ffffffe8;
    auVar33 = NEON_ushl(auVar34,auVar33,4);
    *(uint *)(*(long *)(*(long *)(param_1 + 0x18) + 0x50) + 0x1c) =
         CONCAT13(auVar33[0xc],CONCAT12(auVar33[8],CONCAT11(auVar33[4],auVar33[0])));
    uVar12 = *(uint *)(param_1 + 0x40);
    *param_3 = uVar12;
    iVar9 = btreeGetUnusedPage(param_1,uVar12,param_2,bVar8);
    if (iVar9 != 0) {
      return iVar9;
    }
    iVar9 = sqlite3PagerWrite(*(undefined8 *)(*param_2 + 0x70));
    if (iVar9 == 0) {
      return 0;
    }
    releasePage(*param_2);
    *param_2 = 0;
    return iVar9;
  }
  if (param_5 == '\x02') {
    bVar8 = true;
  }
  else if ((param_5 == '\x01') && (param_4 <= uVar28)) {
    iVar9 = ptrmapGet(param_1,param_4,&local_68,0);
    bVar8 = (char)local_68 == '\x02';
    if (iVar9 != 0) {
      return iVar9;
    }
  }
  else {
    bVar8 = false;
  }
  lVar10 = *(long *)(lVar31 + 0x70);
  lVar14 = *(long *)(lVar10 + 0x28);
  if (((*(ushort *)(lVar10 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar14 + 0x20) < *(uint *)(lVar10 + 0x30))) {
    if (*(int *)(lVar14 + 0x30) != 0) {
      return *(int *)(lVar14 + 0x30);
    }
    if (*(uint *)(lVar14 + 0xc0) < *(uint *)(lVar14 + 0xb8)) {
      iVar9 = pagerWriteLargeSector();
    }
    else {
      iVar9 = pager_write();
    }
LAB_0105c7ec:
    if (iVar9 != 0) {
      return iVar9;
    }
  }
  else if (*(int *)(lVar14 + 0x80) != 0) {
    iVar9 = subjournalPageIfRequired();
    goto LAB_0105c7ec;
  }
  uVar27 = 0;
  uVar25 = (uVar12 - 1 & 0xff00ff00) >> 8 | (uVar12 - 1 & 0xff00ff) << 8;
  *(uint *)(*(long *)(lVar31 + 0x50) + 0x24) = uVar25 >> 0x10 | uVar25 << 0x10;
  lVar10 = 0;
LAB_0105c84c:
  if (lVar10 == 0) {
    lVar14 = *(long *)(lVar31 + 0x50);
    uVar25 = (uint)*(byte *)(lVar14 + 0x20) << 0x18 | (uint)*(byte *)(lVar14 + 0x21) << 0x10;
    bVar13 = *(byte *)(lVar14 + 0x22);
    pbVar21 = (byte *)(lVar14 + 0x23);
  }
  else {
    pbVar21 = *(byte **)(lVar10 + 0x50);
    uVar25 = (uint)*pbVar21 << 0x18 | (uint)pbVar21[1] << 0x10;
    bVar13 = pbVar21[2];
    pbVar21 = pbVar21 + 3;
  }
  uVar25 = uVar25 | (uint)bVar13 << 8 | (uint)*pbVar21;
  if (uVar28 < uVar25 || uVar12 < uVar27) {
    iVar9 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1181b,&DAT_01004379);
    goto LAB_0105d294;
  }
  iVar9 = btreeGetUnusedPage(param_1,uVar25,&local_68,0);
  if (iVar9 != 0) goto LAB_0105d294;
  lVar14 = CONCAT71(local_68._1_7_,(char)local_68);
  puVar30 = *(undefined4 **)(lVar14 + 0x50);
  uVar20 = (puVar30[1] & 0xff00ff00) >> 8 | (puVar30[1] & 0xff00ff) << 8;
  uVar20 = uVar20 >> 0x10 | uVar20 << 0x10;
  if ((!bVar8) && (uVar20 == 0)) {
    lVar11 = *(long *)(lVar14 + 0x70);
    lVar15 = *(long *)(lVar11 + 0x28);
    if (((*(ushort *)(lVar11 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar15 + 0x20) < *(uint *)(lVar11 + 0x30))) {
      iVar9 = *(int *)(lVar15 + 0x30);
      if (iVar9 != 0) goto LAB_0105d23c;
      if (*(uint *)(lVar15 + 0xc0) < *(uint *)(lVar15 + 0xb8)) {
        iVar9 = pagerWriteLargeSector();
      }
      else {
        iVar9 = pager_write();
      }
LAB_0105ca18:
      if (iVar9 != 0) goto LAB_0105d23c;
      puVar30 = *(undefined4 **)(lVar14 + 0x50);
    }
    else if (*(int *)(lVar15 + 0x80) != 0) {
      iVar9 = subjournalPageIfRequired();
      goto LAB_0105ca18;
    }
    *param_3 = uVar25;
    *(undefined4 *)(*(long *)(lVar31 + 0x50) + 0x20) = *puVar30;
    *param_2 = lVar14;
LAB_0105ca4c:
    iVar9 = 0;
    lVar14 = 0;
    plVar17 = &local_68;
    goto LAB_0105ca54;
  }
  if ((*(uint *)(param_1 + 0x38) >> 2) - 2 < uVar20) {
    iVar9 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11838,&DAT_01004379);
    goto LAB_0105d23c;
  }
  if (!bVar8) {
LAB_0105c964:
    if (uVar20 == 0) {
LAB_0105cb18:
      iVar9 = 0;
      goto joined_r0x0105cb20;
    }
    if (param_4 == 0) {
LAB_0105ca74:
      uVar29 = 0;
    }
    else {
      if (param_5 == '\x02') {
        uVar29 = 0;
        uVar16 = 8;
        do {
          uVar25 = *(uint *)((long)puVar30 + (uVar16 & 0xfffffffc));
          uVar25 = (uVar25 & 0xff00ff00) >> 8 | (uVar25 & 0xff00ff) << 8;
          if ((uVar25 >> 0x10 | uVar25 << 0x10) <= param_4) goto LAB_0105ca78;
          uVar29 = uVar29 + 1;
          uVar16 = uVar16 + 4;
        } while (uVar20 != uVar29);
        goto LAB_0105ca74;
      }
      if (uVar20 == 1) goto LAB_0105ca74;
      uVar29 = 0;
      uVar16 = 1;
      uVar25 = (puVar30[2] & 0xff00ff00) >> 8 | (puVar30[2] & 0xff00ff) << 8;
      uVar26 = (uVar25 >> 0x10 | uVar25 << 0x10) - param_4;
      uVar25 = 0x7fffffff;
      if (uVar26 != 0x80000000) {
        uVar25 = -uVar26;
      }
      if (-1 < (int)uVar26) {
        uVar25 = uVar26;
      }
      uVar22 = 0xc;
      do {
        uVar24 = uVar22 & 0xfffffffc;
        uVar22 = uVar22 + 4;
        uVar26 = *(uint *)((long)puVar30 + uVar24);
        uVar26 = (uVar26 & 0xff00ff00) >> 8 | (uVar26 & 0xff00ff) << 8;
        uVar23 = (uVar26 >> 0x10 | uVar26 << 0x10) - param_4;
        uVar26 = 0x7fffffff;
        if (uVar23 != 0x80000000) {
          uVar26 = -uVar23;
        }
        if (-1 < (int)uVar23) {
          uVar26 = uVar23;
        }
        uVar23 = (uint)uVar16;
        if (uVar25 <= uVar26) {
          uVar23 = (uint)uVar29;
        }
        uVar29 = (ulong)uVar23;
        uVar16 = uVar16 + 1;
        if (uVar25 <= uVar26) {
          uVar26 = uVar25;
        }
        uVar25 = uVar26;
      } while (uVar20 != uVar16);
    }
LAB_0105ca78:
    uVar25 = (uint)uVar29 * 4 + 8;
    uVar26 = *(uint *)((long)puVar30 + (ulong)uVar25);
    uVar26 = (uVar26 & 0xff00ff00) >> 8 | (uVar26 & 0xff00ff) << 8;
    uVar26 = uVar26 >> 0x10 | uVar26 << 0x10;
    if (uVar26 <= uVar28 && 1 < uVar26) {
      if ((uVar26 != param_4 && (param_4 <= uVar26 || param_5 != '\x02')) && bVar8) {
        bVar8 = true;
        goto LAB_0105cb18;
      }
      *param_3 = uVar26;
      lVar11 = *(long *)(lVar14 + 0x70);
      lVar15 = *(long *)(lVar11 + 0x28);
      if (((*(ushort *)(lVar11 + 0x34) >> 2 & 1) == 0) ||
         (*(uint *)(lVar15 + 0x20) < *(uint *)(lVar11 + 0x30))) {
        iVar9 = *(int *)(lVar15 + 0x30);
        if (iVar9 != 0) goto LAB_0105d23c;
        if (*(uint *)(lVar15 + 0xc0) < *(uint *)(lVar15 + 0xb8)) {
          iVar9 = pagerWriteLargeSector();
        }
        else {
          iVar9 = pager_write();
        }
LAB_0105ccc4:
        if (iVar9 != 0) goto LAB_0105d23c;
      }
      else if (*(int *)(lVar15 + 0x80) != 0) {
        iVar9 = subjournalPageIfRequired();
        goto LAB_0105ccc4;
      }
      uVar26 = uVar20 - 1;
      if ((uint)uVar29 < uVar26) {
        *(undefined4 *)((long)puVar30 + (ulong)uVar25) =
             *(undefined4 *)((long)puVar30 + (ulong)(uVar20 * 4 + 4));
      }
      auVar32._4_4_ = uVar26;
      auVar32._0_4_ = uVar26;
      auVar32._8_4_ = uVar26;
      auVar32._12_4_ = uVar26;
      auVar6._8_8_ = 0xfffffff8;
      auVar6._0_8_ = 0xfffffff0ffffffe8;
      auVar33 = NEON_ushl(auVar32,auVar6,4);
      puVar30[1] = CONCAT13(auVar33[0xc],CONCAT12(auVar33[8],CONCAT11(auVar33[4],auVar33[0])));
      puVar19 = *(uint **)(param_1 + 0x60);
      uVar25 = *param_3;
      if (puVar19 == (uint *)0x0) {
LAB_0105cd78:
        bVar13 = 1;
      }
      else {
        if (uVar25 <= *puVar19) {
          uVar20 = uVar25 - 1;
          if (uVar20 < *puVar19) {
            do {
              uVar26 = puVar19[2];
              if (uVar26 == 0) {
                if (*puVar19 < 0xf81) {
                  bVar13 = (*(byte *)((long)puVar19 + (ulong)(uVar20 >> 3) + 0x10) >>
                            (ulong)(uVar20 & 7) ^ 0xff) & 1;
                  goto LAB_0105cd7c;
                }
                uVar26 = puVar19[(ulong)(uVar20 % 0x7c) + 4];
                if (uVar26 != 0) {
                  uVar23 = uVar20 % 0x7c;
                  goto LAB_0105cfa0;
                }
                break;
              }
              uVar23 = 0;
              if (uVar26 != 0) {
                uVar23 = uVar20 / uVar26;
              }
              uVar20 = uVar20 - uVar23 * uVar26;
              puVar19 = *(uint **)(puVar19 + (ulong)uVar23 * 2 + 4);
            } while (puVar19 != (uint *)0x0);
          }
          goto LAB_0105cd78;
        }
        bVar13 = 0;
      }
      goto LAB_0105cd7c;
    }
    iVar9 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1189b,&DAT_01004379);
    goto joined_r0x0105d1e8;
  }
  if ((param_4 != uVar25) && (param_5 != '\x02' || param_4 <= uVar25)) goto LAB_0105c964;
  *param_3 = uVar25;
  *param_2 = lVar14;
  lVar11 = *(long *)(lVar14 + 0x70);
  lVar15 = *(long *)(lVar11 + 0x28);
  if (((*(byte *)(lVar11 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar15 + 0x20) < *(uint *)(lVar11 + 0x30))) {
    iVar9 = *(int *)(lVar15 + 0x30);
    if (iVar9 != 0) goto LAB_0105d23c;
    if (*(uint *)(lVar15 + 0xc0) < *(uint *)(lVar15 + 0xb8)) {
      iVar9 = pagerWriteLargeSector();
    }
    else {
      iVar9 = pager_write();
    }
LAB_0105cb44:
    if (iVar9 != 0) goto LAB_0105d23c;
  }
  else if (*(int *)(lVar15 + 0x80) != 0) {
    iVar9 = subjournalPageIfRequired();
    goto LAB_0105cb44;
  }
  if (uVar20 != 0) {
    lVar11 = *(long *)(lVar14 + 0x50);
    bVar13 = *(byte *)(lVar11 + 8);
    bVar3 = *(byte *)(lVar11 + 9);
    bVar4 = *(byte *)(lVar11 + 10);
    bVar5 = *(byte *)(lVar11 + 0xb);
    uVar25 = (uint)bVar13 << 0x18 | (uint)bVar3 << 0x10 | (uint)bVar4 << 8 | (uint)bVar5;
    if (uVar28 < uVar25) {
      iVar9 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1185a,&DAT_01004379);
      goto LAB_0105d23c;
    }
    iVar9 = btreeGetUnusedPage(param_1,uVar25,&local_70,0);
    lVar11 = local_70;
    if (iVar9 != 0) goto LAB_0105d23c;
    lVar15 = *(long *)(local_70 + 0x70);
    lVar18 = *(long *)(lVar15 + 0x28);
    if (((*(ushort *)(lVar15 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar18 + 0x20) < *(uint *)(lVar15 + 0x30))) {
      iVar9 = *(int *)(lVar18 + 0x30);
      if (iVar9 == 0) {
        if (*(uint *)(lVar18 + 0xc0) < *(uint *)(lVar18 + 0xb8)) {
          iVar9 = pagerWriteLargeSector();
        }
        else {
          iVar9 = pager_write();
        }
        goto LAB_0105ce28;
      }
LAB_0105d1f0:
      releasePage(lVar11);
      goto LAB_0105d23c;
    }
    if (*(int *)(lVar18 + 0x80) != 0) {
      iVar9 = subjournalPageIfRequired();
LAB_0105ce28:
      if (iVar9 != 0) goto LAB_0105d1f0;
    }
    **(undefined4 **)(lVar11 + 0x50) = **(undefined4 **)(lVar14 + 0x50);
    uVar20 = uVar20 - 1;
    uVar25 = (uVar20 & 0xff00ff00) >> 8 | (uVar20 & 0xff00ff) << 8;
    *(uint *)(*(long *)(lVar11 + 0x50) + 4) = uVar25 >> 0x10 | uVar25 << 0x10;
    memcpyFast((____u8)(*(long *)(lVar11 + 0x50) + 8),(____const_u8)(*(long *)(lVar14 + 0x50) + 0xc)
               ,(ulong)(uVar20 * 4));
    releasePage(lVar11);
    if (lVar10 != 0) {
      iVar9 = sqlite3PagerWrite(*(undefined8 *)(lVar10 + 0x70));
      if (iVar9 == 0) {
        pbVar21 = *(byte **)(lVar10 + 0x50);
        *pbVar21 = bVar13;
        pbVar21[1] = bVar3;
        pbVar21[2] = bVar4;
        pbVar21[3] = bVar5;
        goto LAB_0105ca4c;
      }
      goto LAB_0105d23c;
    }
    lVar14 = *(long *)(lVar31 + 0x50);
    *(byte *)(lVar14 + 0x20) = bVar13;
    *(byte *)(lVar14 + 0x21) = bVar3;
    *(byte *)(lVar14 + 0x22) = bVar4;
    *(byte *)(lVar14 + 0x23) = bVar5;
    goto LAB_0105ca4c;
  }
  if (lVar10 == 0) {
    puVar1 = (undefined8 *)(lVar14 + 0x50);
    iVar9 = 0;
    lVar14 = 0;
    *(undefined4 *)(*(long *)(lVar31 + 0x50) + 0x20) = *(undefined4 *)*puVar1;
    plVar17 = &local_68;
    goto LAB_0105ca54;
  }
  lVar11 = *(long *)(lVar10 + 0x70);
  lVar15 = *(long *)(lVar11 + 0x28);
  if (((*(ushort *)(lVar11 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar15 + 0x20) < *(uint *)(lVar11 + 0x30))) {
    iVar9 = *(int *)(lVar15 + 0x30);
    if (iVar9 != 0) goto LAB_0105d23c;
    if (*(uint *)(lVar15 + 0xc0) < *(uint *)(lVar15 + 0xb8)) {
      iVar9 = pagerWriteLargeSector();
    }
    else {
      iVar9 = pager_write();
    }
LAB_0105cefc:
    if (iVar9 != 0) goto LAB_0105d23c;
  }
  else if (*(int *)(lVar15 + 0x80) != 0) {
    iVar9 = subjournalPageIfRequired();
    goto LAB_0105cefc;
  }
  puVar1 = (undefined8 *)(lVar14 + 0x50);
  iVar9 = 0;
  lVar14 = 0;
  **(undefined4 **)(lVar10 + 0x50) = *(undefined4 *)*puVar1;
  plVar17 = &local_68;
  goto LAB_0105ca54;
  while( true ) {
    bVar13 = 1;
    uVar2 = 0;
    if (uVar23 != 0x7b) {
      uVar2 = uVar23 + 1;
    }
    uVar26 = puVar19[(ulong)uVar2 + 4];
    uVar23 = uVar2;
    if (uVar26 == 0) break;
LAB_0105cfa0:
    if (uVar26 == uVar20 + 1) {
      bVar13 = 0;
      break;
    }
  }
LAB_0105cd7c:
  iVar9 = btreeGetUnusedPage(param_1,uVar25,param_2,bVar13);
  if ((iVar9 != 0) || (iVar9 = sqlite3PagerWrite(*(undefined8 *)(*param_2 + 0x70)), iVar9 == 0))
  goto joined_r0x0105cd98;
  releasePage(*param_2);
  plVar17 = param_2;
LAB_0105ca54:
  *plVar17 = 0;
joined_r0x0105cd98:
  bVar8 = false;
joined_r0x0105cb20:
  if (lVar10 != 0) {
    lVar10 = *(long *)(lVar10 + 0x70);
    if ((*(ushort *)(lVar10 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar11 = *(long *)(lVar10 + 0x28);
      *(int *)(lVar11 + 0x98) = *(int *)(lVar11 + 0x98) + -1;
      *(undefined8 *)(lVar10 + 0x20) = *(undefined8 *)(lVar11 + 0xa8);
      *(long *)(lVar11 + 0xa8) = lVar10;
      (**(code **)(**(long **)(lVar11 + 0x48) + 0x90))
                (*(long **)(lVar11 + 0x48),
                 *(long *)(lVar11 + 0xc0) * (ulong)(*(int *)(lVar10 + 0x30) - 1),
                 *(undefined8 *)(lVar10 + 8));
    }
  }
  bVar7 = !bVar8;
  uVar27 = uVar27 + 1;
  bVar8 = true;
  lVar10 = lVar14;
  if (bVar7) {
    lVar10 = 0;
joined_r0x0105d1e8:
    if (lVar14 != 0) {
LAB_0105d23c:
      lVar31 = *(long *)(lVar14 + 0x70);
      if ((*(ushort *)(lVar31 + 0x34) >> 5 & 1) == 0) {
        sqlite3PcacheRelease();
      }
      else {
        lVar14 = *(long *)(lVar31 + 0x28);
        *(int *)(lVar14 + 0x98) = *(int *)(lVar14 + 0x98) + -1;
        *(undefined8 *)(lVar31 + 0x20) = *(undefined8 *)(lVar14 + 0xa8);
        *(long *)(lVar14 + 0xa8) = lVar31;
        (**(code **)(**(long **)(lVar14 + 0x48) + 0x90))
                  (*(long **)(lVar14 + 0x48),
                   *(long *)(lVar14 + 0xc0) * (ulong)(*(int *)(lVar31 + 0x30) - 1),
                   *(undefined8 *)(lVar31 + 8));
      }
    }
LAB_0105d294:
    if (lVar10 == 0) {
      return iVar9;
    }
    lVar31 = *(long *)(lVar10 + 0x70);
    if ((*(ushort *)(lVar31 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
      return iVar9;
    }
    lVar10 = *(long *)(lVar31 + 0x28);
    *(int *)(lVar10 + 0x98) = *(int *)(lVar10 + 0x98) + -1;
    *(undefined8 *)(lVar31 + 0x20) = *(undefined8 *)(lVar10 + 0xa8);
    *(long *)(lVar10 + 0xa8) = lVar31;
    (**(code **)(**(long **)(lVar10 + 0x48) + 0x90))
              (*(long **)(lVar10 + 0x48),
               *(long *)(lVar10 + 0xc0) * (ulong)(*(int *)(lVar31 + 0x30) - 1),
               *(undefined8 *)(lVar31 + 8));
    return iVar9;
  }
  goto LAB_0105c84c;
}

