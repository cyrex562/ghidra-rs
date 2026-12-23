
ulong sqlite3BtreeBeginTrans(long *param_1,int param_2,uint *param_3)

{
  long *plVar1;
  uint uVar2;
  char cVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  short sVar7;
  uint3 uVar8;
  int iVar9;
  uint uVar10;
  long lVar11;
  ulong uVar12;
  byte bVar13;
  uint uVar14;
  long lVar15;
  undefined8 *puVar16;
  long lVar17;
  long *plVar18;
  uint uVar19;
  char *pcVar20;
  undefined4 uVar21;
  undefined1 auVar22 [16];
  undefined1 auVar23 [16];
  int local_6c;
  long local_68;
  
  lVar15 = *param_1;
  plVar1 = (long *)param_1[1];
  lVar17 = param_1[2];
  lVar11 = *plVar1;
  plVar1[1] = lVar15;
  if (((char)lVar17 == '\x02') || ((param_2 == 0 && ((char)lVar17 == '\x01')))) {
LAB_01039438:
    if (param_3 != (uint *)0x0) {
      uVar14 = *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x28);
      uVar14 = (uVar14 & 0xff00ff00) >> 8 | (uVar14 & 0xff00ff) << 8;
      *param_3 = uVar14 >> 0x10 | uVar14 << 0x10;
    }
    if (((param_2 == 0) || (*(int *)(*param_1 + 0x2e0) <= *(int *)(lVar11 + 0x80))) ||
       (*(char *)(lVar11 + 10) == '\0')) {
      return 0;
    }
    uVar12 = pagerOpenSavepoint();
    return uVar12;
  }
  if (((*(byte *)(lVar15 + 0x33) >> 1 & 1) != 0) && (*(char *)(lVar11 + 0x12) == '\0')) {
    *(ushort *)(plVar1 + 5) = *(ushort *)(plVar1 + 5) & 0xfffe;
  }
  uVar5 = *(ushort *)(plVar1 + 5);
  if ((param_2 != 0) && ((uVar5 & 1) != 0)) {
    return 8;
  }
  if (param_2 == 0) {
    if ((uVar5 >> 7 & 1) == 0) goto LAB_01039518;
  }
  else if (((uVar5 >> 7 & 1) == 0) && (*(char *)((long)plVar1 + 0x24) != '\x02')) {
    if (1 < param_2) {
      for (puVar16 = (undefined8 *)plVar1[0xf]; puVar16 != (undefined8 *)0x0;
          puVar16 = (undefined8 *)puVar16[2]) {
        plVar18 = (long *)*puVar16;
        if (plVar18 != param_1) goto LAB_01039510;
      }
    }
    goto LAB_01039518;
  }
  plVar18 = (long *)plVar1[0x10];
LAB_01039510:
  if (*plVar18 != 0) {
    return 0x106;
  }
LAB_01039518:
  if (*(char *)((long)param_1 + 0x11) != '\0') {
    if (((uVar5 >> 6 & 1) != 0) && ((long *)plVar1[0x10] != param_1)) {
      return 0x106;
    }
    for (puVar16 = (undefined8 *)plVar1[0xf]; puVar16 != (undefined8 *)0x0;
        puVar16 = (undefined8 *)puVar16[2]) {
      if ((((long *)*puVar16 != param_1) && (*(int *)(puVar16 + 1) == 1)) &&
         (*(char *)((long)puVar16 + 0xc) != '\x01')) {
        return 0x106;
      }
    }
  }
  *(ushort *)(plVar1 + 5) = uVar5 & 0xffef;
  if ((int)plVar1[8] == 0) {
    *(ushort *)(plVar1 + 5) = uVar5 | 0x10;
  }
  uVar12 = 0;
  lVar15 = plVar1[3];
joined_r0x01039564:
  if (lVar15 == 0) {
LAB_0103962c:
    uVar12 = sqlite3PagerSharedLock(*plVar1);
    if (((int)uVar12 != 0) ||
       (uVar12 = (**(code **)(*plVar1 + 0x108))(*plVar1,1,&local_68,0), (int)uVar12 != 0))
    goto LAB_01039bac;
    lVar15 = *(long *)(local_68 + 0x10);
    if (*(int *)(lVar15 + 4) == 1) {
      plVar18 = *(long **)(lVar15 + 0x50);
    }
    else {
      plVar18 = *(long **)(local_68 + 8);
      *(long *)(lVar15 + 0x70) = local_68;
      *(undefined4 *)(lVar15 + 4) = 1;
      *(long **)(lVar15 + 0x48) = plVar1;
      *(long **)(lVar15 + 0x50) = plVar18;
      *(undefined1 *)(lVar15 + 9) = 100;
    }
    uVar2 = *(uint *)(*plVar1 + 0x20);
    uVar14 = (*(uint *)((long)plVar18 + 0x1c) & 0xff00ff00) >> 8 |
             (*(uint *)((long)plVar18 + 0x1c) & 0xff00ff) << 8;
    uVar14 = uVar14 >> 0x10 | uVar14 << 0x10;
    if ((uVar14 == 0) || ((int)plVar18[3] != *(int *)((long)plVar18 + 0x5c))) {
      uVar14 = uVar2;
    }
    if ((*(byte *)(plVar1[1] + 0x33) & 2) != 0) {
      uVar14 = 0;
    }
    if (uVar14 == 0) {
      uVar19 = *(uint *)(plVar1 + 7);
LAB_01039800:
      plVar1[3] = lVar15;
      *(short *)((long)plVar1 + 0x2e) = (short)uVar19 + -0x23;
      uVar12 = 0;
      *(uint *)(plVar1 + 8) = uVar14;
      lVar15 = (ulong)(uVar19 * 0x40 - 0x300) / 0xff + 0xffffffe9;
      sVar7 = (short)((ulong)(uVar19 * 0x20 - 0x180) / 0xff) + -0x17;
      uVar14 = (uint)lVar15 & 0xffff;
      *(short *)((long)plVar1 + 0x2a) = (short)lVar15;
      *(short *)((long)plVar1 + 0x2c) = sVar7;
      *(short *)(plVar1 + 6) = sVar7;
      if (0x7e < uVar14) {
        uVar14 = 0x7f;
      }
      *(char *)((long)plVar1 + 0x25) = (char)uVar14;
      goto LAB_01039928;
    }
    if (*plVar18 == 0x66206574694c5153 && plVar18[1] == 0x332074616d726f) {
      if (2 < *(byte *)((long)plVar18 + 0x12)) {
        *(ushort *)(plVar1 + 5) = *(ushort *)(plVar1 + 5) | 1;
      }
      if (2 < *(byte *)((long)plVar18 + 0x13)) goto LAB_010397e0;
      if ((*(byte *)((long)plVar18 + 0x13) == 2) && ((*(ushort *)(plVar1 + 5) >> 5 & 1) == 0)) {
        local_6c = 0;
        uVar10 = sqlite3PagerOpenWal(*plVar1,&local_6c);
        if (uVar10 != 0) goto LAB_010397e4;
        if (local_6c != 0) goto LAB_01039748;
        releasePageOne(lVar15);
LAB_01039624:
        if (plVar1[3] != 0) goto LAB_01039864;
        goto LAB_0103962c;
      }
LAB_01039748:
      if (*(short *)((long)plVar18 + 0x15) != 0x2040 || *(char *)((long)plVar18 + 0x17) != ' ')
      goto LAB_010397e0;
      uVar10 = 0x1a;
      uVar6 = (uint)*(byte *)(plVar18 + 2) << 8 | (uint)*(byte *)((long)plVar18 + 0x11) << 0x10;
      if ((((uVar6 - 1 & uVar6) == 0) && (uVar6 < 0x10001)) && (0x100 < uVar6)) {
        *(ushort *)(plVar1 + 5) = *(ushort *)(plVar1 + 5) | 2;
        bVar13 = *(byte *)((long)plVar18 + 0x14);
        uVar19 = uVar6 - bVar13;
        if (uVar6 == *(uint *)((long)plVar1 + 0x34)) {
          if (((*(ulong *)(plVar1[1] + 0x30) & 0x10000001) == 1) || (uVar14 <= uVar2)) {
            if (0x1df < uVar19) {
              *(uint *)((long)plVar1 + 0x34) = uVar6;
              *(uint *)(plVar1 + 7) = uVar19;
              uVar21 = *(undefined4 *)((long)plVar18 + 0x34);
              uVar8 = CONCAT12((char)((uint)uVar21 >> 8),(ushort)(byte)uVar21) |
                      (uint3)(CONCAT16((char)((uint)uVar21 >> 0x18),
                                       (uint6)(byte)((uint)uVar21 >> 0x10) << 0x20) >> 0x20);
              *(bool *)((long)plVar1 + 0x21) = (uVar8 & 0xff) != 0 || uVar8 >> 0x10 != 0;
              lVar17 = plVar18[8];
              uVar8 = CONCAT12((char)((ulong)lVar17 >> 8),(ushort)(byte)lVar17) |
                      (uint3)(CONCAT16((char)((ulong)lVar17 >> 0x18),
                                       (uint6)(byte)((ulong)lVar17 >> 0x10) << 0x20) >> 0x20);
              *(bool *)((long)plVar1 + 0x22) = (uVar8 & 0xff) != 0 || uVar8 >> 0x10 != 0;
              goto LAB_01039800;
            }
          }
          else {
            sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10cb5,&DAT_01004379);
            uVar10 = 0xb;
          }
          goto LAB_010397e4;
        }
        releasePageOne(lVar15);
        *(uint *)((long)plVar1 + 0x34) = uVar6;
        *(uint *)(plVar1 + 7) = uVar19;
        freeTempSpace(plVar1);
        uVar12 = sqlite3PagerSetPagesize(*plVar1,(long)plVar1 + 0x34,(uint)bVar13);
        if ((int)uVar12 == 0) goto LAB_01039624;
        goto LAB_01039bac;
      }
    }
    else {
LAB_010397e0:
      uVar10 = 0x1a;
    }
LAB_010397e4:
    uVar12 = (ulong)uVar10;
    releasePageOne(lVar15);
    plVar1[3] = 0;
    goto LAB_01039bac;
  }
  goto LAB_01039928;
LAB_01039864:
  uVar12 = 0;
LAB_01039928:
  if ((param_2 == 0) || ((int)uVar12 != 0)) {
LAB_01039ba8:
    if ((int)uVar12 == 0) {
      if (((char)param_1[2] == '\0') &&
         (cVar3 = *(char *)((long)param_1 + 0x11),
         *(int *)((long)plVar1 + 0x3c) = *(int *)((long)plVar1 + 0x3c) + 1, cVar3 != '\0')) {
        lVar15 = plVar1[0xf];
        *(undefined1 *)((long)param_1 + 0x3c) = 1;
        param_1[8] = lVar15;
        plVar1[0xf] = (long)(param_1 + 6);
      }
      bVar4 = *(byte *)((long)plVar1 + 0x24);
      bVar13 = 1;
      if (param_2 != 0) {
        bVar13 = 2;
      }
      *(byte *)(param_1 + 2) = bVar13;
      if (bVar4 < bVar13) {
        *(byte *)((long)plVar1 + 0x24) = bVar13;
      }
      if (param_2 != 0) {
        lVar15 = plVar1[3];
        plVar1[0x10] = (long)param_1;
        uVar5 = 0x40;
        if (param_2 < 2) {
          uVar5 = 0;
        }
        lVar17 = *(long *)(lVar15 + 0x50);
        *(ushort *)(plVar1 + 5) = *(ushort *)(plVar1 + 5) & 0xffbf | uVar5;
        uVar14 = *(uint *)(lVar17 + 0x1c);
        uVar14 = (uVar14 & 0xff00ff00) >> 8 | (uVar14 & 0xff00ff) << 8;
        if (*(uint *)(plVar1 + 8) != (uVar14 >> 0x10 | uVar14 << 0x10)) {
          uVar12 = sqlite3PagerWrite(*(undefined8 *)(lVar15 + 0x70));
          if ((int)uVar12 != 0) {
            return uVar12;
          }
          uVar21 = (undefined4)plVar1[8];
          auVar22._4_4_ = uVar21;
          auVar22._0_4_ = uVar21;
          auVar22._8_4_ = uVar21;
          auVar22._12_4_ = uVar21;
          auVar23._8_8_ = 0xfffffff8;
          auVar23._0_8_ = 0xfffffff0ffffffe8;
          auVar23 = NEON_ushl(auVar22,auVar23,4);
          *(uint *)(*(long *)(lVar15 + 0x50) + 0x1c) =
               CONCAT13(auVar23[0xc],CONCAT12(auVar23[8],CONCAT11(auVar23[4],auVar23[0])));
        }
      }
      goto LAB_01039438;
    }
  }
  else {
    if ((*(ushort *)(plVar1 + 5) & 1) == 0) {
      uVar12 = (ulong)*(uint *)(lVar11 + 0x30);
      if (*(uint *)(lVar11 + 0x30) == 0) {
        *(bool *)(lVar11 + 0x1a) = *(char *)(*param_1 + 0x62) == '\x02';
        if (*(char *)(lVar11 + 0x15) == '\x01') {
          lVar15 = *(long *)(lVar11 + 0x120);
          if (lVar15 != 0) {
            if ((*(char *)(lVar11 + 8) != '\0') &&
               (pcVar20 = (char *)(lVar15 + 0x3f), *pcVar20 == '\0')) {
              if ((*(byte *)(lVar11 + 0x16) < 4) || (*(byte *)(lVar11 + 0x16) == 5)) {
                if (*(char *)(lVar11 + 0x11) != '\0') {
                  *(undefined1 *)(lVar11 + 0x16) = 4;
                  goto LAB_010399bc;
                }
                uVar12 = (**(code **)(**(long **)(lVar11 + 0x48) + 0x38))
                                   (*(long **)(lVar11 + 0x48),4);
                if ((int)uVar12 != 0) goto LAB_01039944;
                lVar15 = *(long *)(lVar11 + 0x120);
                *(undefined1 *)(lVar11 + 0x16) = 4;
                pcVar20 = (char *)(lVar15 + 0x3f);
                if (*pcVar20 == '\0') goto LAB_010399bc;
              }
              else {
LAB_010399bc:
                (**(code **)(**(long **)(lVar15 + 8) + 0x70))
                          (*(long **)(lVar15 + 8),*(short *)(lVar15 + 0x3c) + 3,1,5);
                lVar15 = *(long *)(lVar11 + 0x120);
              }
              *pcVar20 = '\x01';
            }
            if (*(char *)(lVar15 + 0x42) == '\0') {
              if ((*(char *)(lVar15 + 0x3f) == '\0') &&
                 (uVar12 = (**(code **)(**(long **)(lVar15 + 8) + 0x70))
                                     (*(long **)(lVar15 + 8),0,1,10), (int)uVar12 != 0))
              goto LAB_01039944;
              *(undefined1 *)(lVar15 + 0x40) = 1;
              plVar18 = (long *)**(undefined8 **)(lVar15 + 0x30);
              if (((((*(long *)(lVar15 + 0x48) == *plVar18 && *(long *)(lVar15 + 0x50) == plVar18[1]
                     ) && *(long *)(lVar15 + 0x58) == plVar18[2]) &&
                   *(long *)(lVar15 + 0x60) == plVar18[3]) && *(long *)(lVar15 + 0x68) == plVar18[4]
                  ) && *(long *)(lVar15 + 0x70) == plVar18[5]) goto LAB_01039b88;
              if (*(char *)(lVar15 + 0x3f) == '\0') {
                (**(code **)(**(long **)(lVar15 + 8) + 0x70))(*(long **)(lVar15 + 8),0,1,9);
              }
              *(undefined1 *)(lVar15 + 0x40) = 0;
              goto LAB_01039b0c;
            }
            goto LAB_010399f4;
          }
          bVar13 = *(byte *)(lVar11 + 0x16);
          if ((bVar13 < 6) && ((1 << (ulong)(bVar13 & 0x1f) & 0x23U) != 0)) {
            if (*(char *)(lVar11 + 0x11) == '\0') {
              uVar12 = (**(code **)(**(long **)(lVar11 + 0x48) + 0x38))(*(long **)(lVar11 + 0x48),2)
              ;
              if ((int)uVar12 != 0) goto LAB_01039944;
              if (*(char *)(lVar11 + 0x16) != '\x05') goto LAB_01039a2c;
            }
            else if (bVar13 != 5) {
LAB_01039a2c:
              *(undefined1 *)(lVar11 + 0x16) = 2;
            }
          }
          if (1 < param_2) {
            do {
              if ((3 < *(byte *)(lVar11 + 0x16)) && (*(byte *)(lVar11 + 0x16) != 5))
              goto LAB_01039b88;
              if (*(char *)(lVar11 + 0x11) != '\0') {
LAB_01039b7c:
                *(undefined1 *)(lVar11 + 0x16) = 4;
                goto LAB_01039b88;
              }
              uVar12 = (**(code **)(**(long **)(lVar11 + 0x48) + 0x38))(*(long **)(lVar11 + 0x48),4)
              ;
              if ((int)uVar12 != 5) {
                if ((int)uVar12 == 0) goto LAB_01039b7c;
                goto LAB_01039944;
              }
              iVar9 = (**(code **)(lVar11 + 0xe0))(*(undefined8 *)(lVar11 + 0xe8));
              uVar12 = 5;
            } while (iVar9 != 0);
            goto LAB_01039bac;
          }
LAB_01039b88:
          uVar21 = *(undefined4 *)(lVar11 + 0x20);
          *(undefined8 *)(lVar11 + 0x60) = 0;
          *(undefined1 *)(lVar11 + 0x15) = 2;
          *(undefined4 *)(lVar11 + 0x28) = uVar21;
          *(undefined4 *)(lVar11 + 0x2c) = uVar21;
          *(undefined4 *)(lVar11 + 0x24) = uVar21;
        }
      }
      else {
LAB_01039944:
        if ((int)uVar12 == 0x205) {
LAB_01039b0c:
          cVar3 = *(char *)((long)plVar1 + 0x24);
          uVar14 = 5;
          if (cVar3 != '\0') {
            uVar14 = 0x205;
          }
          uVar12 = (ulong)uVar14;
          goto LAB_01039bb0;
        }
        if ((int)uVar12 != 0) goto LAB_01039ba8;
      }
      uVar12 = newDatabase(plVar1);
      goto LAB_01039ba8;
    }
LAB_010399f4:
    uVar12 = 8;
  }
LAB_01039bac:
  cVar3 = *(char *)((long)plVar1 + 0x24);
LAB_01039bb0:
  if ((cVar3 == '\0') && (lVar15 = plVar1[3], lVar15 != 0)) {
    uVar12 = uVar12 & 0xffffffff;
    plVar1[3] = 0;
    releasePageOne(lVar15);
  }
  if (((uint)uVar12 & 0xff) != 5) {
    return uVar12;
  }
  if (*(char *)((long)plVar1 + 0x24) != '\0') {
    return uVar12;
  }
  lVar15 = plVar1[1];
  if (*(code **)(lVar15 + 0x278) == (code *)0x0) {
    return uVar12;
  }
  if (*(int *)(lVar15 + 0x288) < 0) {
    return uVar12;
  }
  uVar12 = uVar12 & 0xffffffff;
  iVar9 = (**(code **)(lVar15 + 0x278))(*(undefined8 *)(lVar15 + 0x280));
  if (iVar9 == 0) {
    *(undefined4 *)(lVar15 + 0x288) = 0xffffffff;
    return uVar12;
  }
  *(int *)(lVar15 + 0x288) = *(int *)(lVar15 + 0x288) + 1;
  lVar15 = plVar1[3];
  goto joined_r0x01039564;
}

