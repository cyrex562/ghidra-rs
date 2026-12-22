
undefined8 sqlite3VdbeHalt(long *param_1)

{
  byte bVar1;
  uint uVar2;
  long *plVar3;
  undefined8 *puVar4;
  char *pcVar5;
  long lVar6;
  byte bVar7;
  char cVar8;
  int iVar9;
  int iVar10;
  undefined8 uVar11;
  long lVar12;
  size_t sVar13;
  long lVar14;
  long *plVar15;
  ulong uVar16;
  long lVar17;
  bool bVar18;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  long local_68;
  int local_48;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)((long)param_1 + 0x24) == 0x2df20da3) {
    plVar3 = (long *)*param_1;
    if (*(char *)((long)plVar3 + 99) != '\0') {
      *(undefined4 *)(param_1 + 7) = 7;
    }
    lVar20 = param_1[0x21];
    if (param_1[0x21] != 0) {
      do {
        lVar19 = lVar20;
        lVar20 = *(long *)(lVar19 + 8);
      } while (lVar20 != 0);
      sqlite3VdbeFrameRestore(lVar19);
      param_1[0x21] = 0;
      *(undefined4 *)(param_1 + 0x23) = 0;
    }
    lVar20 = param_1[0x10];
    if ((lVar20 != 0) && (0 < *(int *)((long)param_1 + 0x2c))) {
      lVar19 = 0;
      do {
        if (*(long *)(lVar20 + lVar19 * 8) != 0) {
          sqlite3VdbeFreeCursor(param_1);
          lVar20 = param_1[0x10];
          *(undefined8 *)(lVar20 + lVar19 * 8) = 0;
        }
        lVar19 = lVar19 + 1;
      } while ((int)lVar19 < *(int *)((long)param_1 + 0x2c));
    }
    if ((param_1[0xe] != 0) && ((int)param_1[5] != 0)) {
      releaseMemArray_part_0();
    }
    puVar4 = (undefined8 *)param_1[0x22];
    while (puVar4 != (undefined8 *)0x0) {
      iVar10 = *(int *)((long)puVar4 + 100);
      iVar9 = *(int *)(puVar4 + 0xc);
      param_1[0x22] = puVar4[1];
      if (0 < iVar10) {
        lVar20 = 0;
        do {
          lVar19 = lVar20 + 0xf;
          lVar20 = lVar20 + 1;
          sqlite3VdbeFreeCursor(*puVar4,puVar4[(long)iVar9 * 7 + lVar19]);
        } while ((int)lVar20 < *(int *)((long)puVar4 + 100));
        iVar9 = *(int *)(puVar4 + 0xc);
      }
      if (iVar9 != 0) {
        releaseMemArray_part_0(puVar4 + 0xf);
      }
      lVar20 = puVar4[9];
      uVar11 = *(undefined8 *)*puVar4;
      if (lVar20 != 0) {
        do {
          if (*(code **)(lVar20 + 0x10) != (code *)0x0) {
            (**(code **)(lVar20 + 0x10))(*(undefined8 *)(lVar20 + 8));
          }
          puVar4[9] = *(undefined8 *)(lVar20 + 0x18);
          sqlite3DbFreeNN(uVar11,lVar20);
          lVar20 = puVar4[9];
        } while (lVar20 != 0);
        uVar11 = *(undefined8 *)*puVar4;
      }
      sqlite3DbFreeNN(uVar11,puVar4);
      puVar4 = (undefined8 *)param_1[0x22];
    }
    lVar20 = param_1[0x25];
    if (lVar20 != 0) {
      lVar19 = *param_1;
      do {
        if (*(code **)(lVar20 + 0x10) != (code *)0x0) {
          (**(code **)(lVar20 + 0x10))(*(undefined8 *)(lVar20 + 8));
        }
        param_1[0x25] = *(long *)(lVar20 + 0x18);
        sqlite3DbFreeNN(lVar19,lVar20);
        lVar20 = param_1[0x25];
      } while (lVar20 != 0);
    }
    if (-1 < *(int *)((long)param_1 + 0x34)) {
      if ((*(byte *)((long)param_1 + 0xcf) & 1) == 0) {
        *(int *)(plVar3 + 0x1a) = (int)plVar3[0x1a] + -1;
        if (-1 < *(char *)((long)param_1 + 0xce)) {
          *(int *)(plVar3 + 0x1b) = (int)plVar3[0x1b] + -1;
        }
        goto LAB_0046351d;
      }
      lVar20 = *param_1;
      sqlite3VdbeEnter_isra_0(lVar20,*(undefined4 *)((long)param_1 + 0xd4));
      uVar2 = *(uint *)(param_1 + 7);
      bVar18 = false;
      if (uVar2 != 0) {
        if ((0xd < (uVar2 & 0xff)) || ((0x2680UL >> ((ulong)(byte)uVar2 & 0x3f) & 1) == 0)) {
          cVar8 = *(char *)((long)param_1 + 0xca);
          if (cVar8 == '\x03') {
            bVar18 = false;
            goto LAB_00463605;
          }
          if (*(int *)((long)plVar3 + 0x214) < 1) {
            if (*(char *)((long)plVar3 + 0x61) != '\0') {
              if ((int)plVar3[0x1b] == -(~(int)*(char *)((long)param_1 + 0xce) >> 0x1f))
              goto LAB_004638aa;
              goto LAB_0046362c;
            }
          }
          else {
            bVar18 = false;
            if (plVar3[0x47] != 0) goto LAB_004637ec;
          }
LAB_00463805:
          if (cVar8 != '\x02') {
            sqlite3RollbackAll(plVar3,0x204);
            sqlite3CloseSavepoints(plVar3);
            *(undefined1 *)((long)plVar3 + 0x61) = 1;
            param_1[8] = 0;
            goto LAB_00463653;
          }
LAB_00463770:
          if ((*(int *)(*param_1 + 0x2e4) != 0) && ((int)param_1[9] != 0)) {
LAB_004638c4:
            iVar10 = 2;
            goto LAB_004638ca;
          }
          if ((*(byte *)((long)param_1 + 0xce) & 0x10) == 0) goto LAB_00463673;
          lVar20 = 0;
LAB_00463667:
          plVar3[0xf] = lVar20;
          param_1[8] = 0;
          goto LAB_00463673;
        }
        bVar1 = *(byte *)((long)param_1 + 0xce);
        bVar7 = -((char)~bVar1 >> 7);
        if (((uVar2 & 0xff) == 9) && (bVar7 == 0)) {
          if (*(int *)((long)plVar3 + 0x214) < 1) {
            if ((*(char *)((long)plVar3 + 0x61) == '\0') || ((int)plVar3[0x1b] != 0))
            goto LAB_004637f6;
            bVar18 = false;
            goto LAB_004638ad;
          }
          bVar18 = true;
          if (plVar3[0x47] != 0) {
LAB_004637ec:
            if (*(char *)((long)plVar3 + 0x61) != '\0') goto LAB_004636bd;
          }
          goto LAB_004637f6;
        }
        if ((((uVar2 & 0xff) != 7) && ((uVar2 & 0xff) != 0xd)) || ((bVar1 & 0x40) == 0)) {
          sqlite3RollbackAll(plVar3,0x204);
          sqlite3CloseSavepoints(plVar3);
          *(undefined1 *)((long)plVar3 + 0x61) = 1;
          param_1[8] = 0;
          if ((int)param_1[7] == 0) {
            bVar18 = true;
            goto LAB_00463605;
          }
          if (((0 < *(int *)((long)plVar3 + 0x214)) && (plVar3[0x47] == 0)) ||
             ((int)plVar3[0x1b] != -(~(int)*(char *)((long)param_1 + 0xce) >> 0x1f)))
          goto LAB_004637f6;
          goto LAB_004638aa;
        }
        if (*(int *)((long)plVar3 + 0x214) < 1) {
          if ((*(char *)((long)plVar3 + 0x61) != '\0') && ((uint)bVar7 == *(uint *)(plVar3 + 0x1b)))
          goto LAB_00463a0a;
        }
        else if ((plVar3[0x47] != 0) &&
                ((*(char *)((long)plVar3 + 0x61) != '\0' &&
                 (*(uint *)(plVar3 + 0x1b) == (uint)bVar7)))) {
LAB_00463a0a:
          bVar18 = true;
          goto LAB_004638ad;
        }
        if (*(int *)(lVar20 + 0x2e4) != 0) {
          if ((int)param_1[9] == 0) {
            if ((bVar1 & 0x10) != 0) {
              lVar20 = 0;
              goto LAB_00463667;
            }
            goto LAB_00463673;
          }
          goto LAB_004638c4;
        }
        if ((bVar1 & 0x10) != 0) {
          lVar20 = 0;
          goto LAB_00463667;
        }
LAB_0046367e:
        bVar1 = *(byte *)((long)param_1 + 0xcf);
        *(int *)(plVar3 + 0x1a) = (int)plVar3[0x1a] + -1;
        if (-1 < *(char *)((long)param_1 + 0xce)) {
          *(int *)(plVar3 + 0x1b) = (int)plVar3[0x1b] + -1;
        }
        if ((bVar1 & 1) != 0) {
          *(int *)((long)plVar3 + 0xd4) = *(int *)((long)plVar3 + 0xd4) + -1;
        }
        goto LAB_0046351d;
      }
LAB_00463605:
      if (0 < param_1[0xb]) {
        *(undefined4 *)(param_1 + 7) = 0x313;
        *(undefined1 *)((long)param_1 + 0xca) = 2;
        sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
      }
      if (((0 < *(int *)((long)plVar3 + 0x214)) && (plVar3[0x47] == 0)) ||
         (*(char *)((long)plVar3 + 0x61) == '\0')) {
LAB_0046362c:
        if ((int)param_1[7] != 0) {
LAB_004637f6:
          cVar8 = *(char *)((long)param_1 + 0xca);
          if (cVar8 != '\x03') goto LAB_00463805;
        }
        if ((*(int *)(*param_1 + 0x2e4) == 0) || ((int)param_1[9] == 0)) {
LAB_00463653:
          if ((*(byte *)((long)param_1 + 0xce) & 0x10) != 0) {
LAB_0046365c:
            lVar20 = param_1[8];
            plVar3[0x10] = plVar3[0x10] + lVar20;
            goto LAB_00463667;
          }
        }
        else {
          iVar10 = 1;
LAB_004638ca:
          iVar9 = vdbeCloseStatement(param_1,iVar10);
          if (iVar9 != 0) {
            if (((int)param_1[7] == 0) || ((char)param_1[7] == '\x13')) {
              *(int *)(param_1 + 7) = iVar9;
              if (param_1[0x16] != 0) {
                sqlite3DbFreeNN(plVar3);
              }
              param_1[0x16] = 0;
            }
            sqlite3RollbackAll(plVar3,0x204);
            sqlite3CloseSavepoints(plVar3);
            *(undefined1 *)((long)plVar3 + 0x61) = 1;
            param_1[8] = 0;
          }
          if ((*(byte *)((long)param_1 + 0xce) & 0x10) != 0) {
            if (iVar10 == 2) {
              lVar20 = 0;
              goto LAB_00463667;
            }
            goto LAB_0046365c;
          }
        }
LAB_00463673:
        if (*(int *)((long)param_1 + 0x34) < 0) goto LAB_0046351d;
        goto LAB_0046367e;
      }
LAB_004636bd:
      if ((int)plVar3[0x1b] != -(~(int)*(char *)((long)param_1 + 0xce) >> 0x1f)) goto LAB_0046362c;
      if (((int)param_1[7] != 0) && ((*(char *)((long)param_1 + 0xca) != '\x03' || (bVar18)))) {
LAB_004638aa:
        bVar18 = false;
LAB_004638ad:
        sqlite3RollbackAll(plVar3,0);
        param_1[8] = 0;
LAB_0046375d:
        *(undefined4 *)((long)plVar3 + 0x2e4) = 0;
        if (bVar18) goto LAB_00463770;
        goto LAB_00463653;
      }
      if (0 < *(long *)(*param_1 + 0x2e8) + *(long *)(*param_1 + 0x2f0)) {
        *(undefined4 *)(param_1 + 7) = 0x313;
        *(undefined1 *)((long)param_1 + 0xca) = 2;
        iVar10 = 0x313;
        sqlite3VdbeError(param_1,"FOREIGN KEY constraint failed");
        uVar11 = 1;
        if (*(char *)((long)param_1 + 0xce) < '\0') goto LAB_00463319;
LAB_00463744:
        *(int *)(param_1 + 7) = iVar10;
        sqlite3RollbackAll(plVar3,0);
        param_1[8] = 0;
LAB_0046375a:
        bVar18 = false;
        goto LAB_0046375d;
      }
      if ((plVar3[6] & 0x200000000U) != 0) {
        iVar10 = 0xb;
        plVar3[6] = plVar3[6] & 0xfffffffdffffffff;
        goto LAB_00463744;
      }
      lVar20 = plVar3[0x47];
      plVar3[0x47] = 0;
      for (lVar19 = 0; (int)lVar19 < *(int *)((long)plVar3 + 0x214); lVar19 = lVar19 + 1) {
        plVar15 = *(long **)(*(long *)(lVar20 + lVar19 * 8) + 0x10);
        if ((plVar15 != (long *)0x0) && (*(code **)(*plVar15 + 0x78) != (code *)0x0)) {
          iVar10 = (**(code **)(*plVar15 + 0x78))(plVar15);
          if (plVar15[2] != 0) {
            lVar14 = *param_1;
            if (param_1[0x16] != 0) {
              sqlite3DbFreeNN(lVar14,param_1[0x16]);
            }
            lVar12 = sqlite3DbStrDup(lVar14);
            lVar14 = plVar15[2];
            param_1[0x16] = lVar12;
            sqlite3_free(lVar14);
            plVar15[2] = 0;
          }
          if (iVar10 != 0) {
            plVar3[0x47] = lVar20;
            goto LAB_00463ad5;
          }
        }
      }
      plVar3[0x47] = lVar20;
      lVar20 = 0;
      bVar18 = false;
      iVar9 = 0;
      while ((int)lVar20 < (int)plVar3[5]) {
        while( true ) {
          lVar19 = lVar20 * 0x20 + plVar3[4];
          plVar15 = *(long **)(lVar19 + 8);
          if ((plVar15 != (long *)0x0) && ((char)plVar15[2] == '\x02')) break;
          lVar20 = lVar20 + 1;
          if ((int)plVar3[5] <= (int)lVar20) goto LAB_00463b3b;
        }
        lVar14 = *(long *)plVar15[1];
        ((long *)plVar15[1])[1] = *plVar15;
        if ((*(char *)(lVar19 + 0x10) != '\x01') &&
           (((*(char *)((long)&aMJNeeded_71 + (ulong)*(byte *)(lVar14 + 9)) != '\0' &&
             (*(char *)(lVar14 + 0x10) == '\0')) && (*(char *)(lVar14 + 0x14) == '\0')))) {
          iVar9 = iVar9 + 1;
        }
        iVar10 = *(int *)(lVar14 + 0x30);
        if (iVar10 != 0) goto LAB_00463ad5;
        if (*(long *)(lVar14 + 0x120) == 0) {
          iVar10 = pager_wait_on_lock(lVar14,4);
          if (iVar10 != 0) goto LAB_00463ad5;
          lVar20 = lVar20 + 1;
          bVar18 = true;
        }
        else {
          lVar20 = lVar20 + 1;
          bVar18 = true;
        }
      }
LAB_00463b3b:
      if (((bVar18) && ((code *)plVar3[0x23] != (code *)0x0)) &&
         (iVar10 = (*(code *)plVar3[0x23])(plVar3[0x22]), iVar10 != 0)) {
        iVar10 = 0x213;
        goto LAB_00463744;
      }
      lVar20 = **(long **)(*(long *)(plVar3[4] + 8) + 8);
      if ((*(char *)(lVar20 + 0x13) != '\0') ||
         (pcVar5 = *(char **)(lVar20 + 0xd0), pcVar5 == (char *)0x0)) {
LAB_00463d19:
        for (lVar20 = 0; local_68 = 0, (int)lVar20 < (int)plVar3[5]; lVar20 = lVar20 + 1) {
          lVar19 = *(long *)(lVar20 * 0x20 + plVar3[4] + 8);
          if (((lVar19 != 0) && (*(char *)(lVar19 + 0x10) == '\x02')) &&
             (iVar10 = sqlite3BtreeCommitPhaseOne_part_0(), iVar10 != 0)) goto LAB_00463ad5;
        }
        for (; (int)local_68 < (int)plVar3[5]; local_68 = local_68 + 1) {
          while (lVar20 = *(long *)(local_68 * 0x20 + plVar3[4] + 8), lVar20 != 0) {
            iVar10 = sqlite3BtreeCommitPhaseTwo(lVar20,0);
            if (iVar10 != 0) goto LAB_00463ad5;
            local_68 = local_68 + 1;
            if ((int)plVar3[5] <= (int)local_68) goto LAB_00463da1;
          }
        }
LAB_00463da1:
        callFinaliser(plVar3,0x80);
        *(uint *)((long)plVar3 + 0x2c) = *(uint *)((long)plVar3 + 0x2c) & 0xfffffffe;
        plVar3[6] = plVar3[6] & 0xfffffffffff7ffff;
        *(undefined1 (*) [16])(plVar3 + 0x5d) = (undefined1  [16])0x0;
        goto LAB_0046375a;
      }
      sVar13 = strlen(pcVar5);
      if ((iVar9 < 2) || ((sVar13 & 0x3fffffff) == 0)) goto LAB_00463d19;
      lVar20 = *plVar3;
      lVar19 = sqlite3MPrintf(plVar3,"%.4c%s%.16c",0,pcVar5,0);
      if (lVar19 == 0) {
        iVar10 = 7;
        goto LAB_00463744;
      }
      iVar9 = 0;
      lVar14 = lVar19 + 4;
      while( true ) {
        iVar10 = sqlite3_initialize();
        if (iVar10 == 0) {
          sqlite3_randomness_part_0(4,&local_44);
        }
        sqlite3_snprintf(0xd,lVar14 + (int)((uint)sVar13 & 0x3fffffff),"-mj%06X9%02X",local_44 >> 8)
        ;
        iVar10 = (**(code **)(lVar20 + 0x38))(lVar20,lVar14,0,&local_48);
        if (iVar10 != 0) goto LAB_0046408d;
        if (local_48 == 0) goto LAB_00463e22;
        iVar9 = iVar9 + 1;
        if (iVar9 == 0x65) break;
        if (iVar9 == 1) {
          sqlite3_log(0xd,"MJ collide: %s",lVar14);
        }
      }
      sqlite3_log(0xd,"MJ delete: %s",lVar14);
      if (*(code **)(lVar20 + 0x30) != (code *)0x0) {
        (**(code **)(lVar20 + 0x30))(lVar20,lVar14,0);
      }
LAB_00463e22:
      iVar10 = *(int *)(lVar20 + 4);
      plVar15 = (long *)sqlite3Malloc((long)iVar10);
      if (plVar15 != (long *)0x0) {
        memset(plVar15,0,(long)iVar10);
        iVar10 = (**(code **)(lVar20 + 0x28))(lVar20,lVar14,plVar15,0x4016);
        if (iVar10 != 0) {
LAB_004640ac:
          sqlite3_free(plVar15);
          goto LAB_0046408d;
        }
        lVar17 = 0;
        lVar12 = 0;
        if (0 < (int)plVar3[5]) {
          do {
            lVar6 = *(long *)(lVar17 * 0x20 + plVar3[4] + 8);
            if (((lVar6 != 0) && (*(char *)(lVar6 + 0x10) == '\x02')) &&
               (pcVar5 = *(char **)(**(long **)(lVar6 + 8) + 0xd8), pcVar5 != (char *)0x0)) {
              sVar13 = strlen(pcVar5);
              iVar10 = (**(code **)(*plVar15 + 0x18))
                                 (plVar15,pcVar5,((uint)sVar13 & 0x3fffffff) + 1,lVar12);
              if (iVar10 != 0) goto LAB_0046405a;
              sVar13 = strlen(pcVar5);
              lVar12 = lVar12 + 1 + (ulong)((uint)sVar13 & 0x3fffffff);
            }
            lVar17 = lVar17 + 1;
          } while ((int)lVar17 < (int)plVar3[5]);
        }
        lVar12 = 0;
        if (*plVar15 == 0) {
LAB_00463f2b:
          iVar10 = (**(code **)(lVar12 + 0x28))(plVar15,2);
          if (iVar10 != 0) {
LAB_0046405a:
            if (*plVar15 != 0) {
              (**(code **)(*plVar15 + 8))(plVar15);
              *plVar15 = 0;
            }
            sqlite3_free(plVar15);
            if (*(code **)(lVar20 + 0x30) != (code *)0x0) {
              (**(code **)(lVar20 + 0x30))(lVar20,lVar14,0);
            }
            goto LAB_0046408d;
          }
        }
        else {
          uVar16 = (**(code **)(*plVar15 + 0x60))(plVar15);
          if ((uVar16 & 0x400) == 0) {
            lVar12 = *plVar15;
            goto LAB_00463f2b;
          }
        }
        for (lVar12 = 0; (int)lVar12 < (int)plVar3[5]; lVar12 = lVar12 + 1) {
          lVar17 = *(long *)(lVar12 * 0x20 + plVar3[4] + 8);
          if (((lVar17 != 0) && (*(char *)(lVar17 + 0x10) == '\x02')) &&
             (iVar10 = sqlite3BtreeCommitPhaseOne_part_0(lVar17,lVar14), iVar10 != 0)) {
            lVar12 = *plVar15;
            if (lVar12 == 0) goto LAB_004640ac;
            goto LAB_00463f99;
          }
        }
        lVar12 = *plVar15;
        iVar10 = 0;
        if (lVar12 == 0) {
          sqlite3_free(plVar15);
        }
        else {
LAB_00463f99:
          (**(code **)(lVar12 + 8))(plVar15);
          *plVar15 = 0;
          sqlite3_free(plVar15);
          if (iVar10 != 0) goto LAB_0046408d;
        }
        if (*(code **)(lVar20 + 0x30) != (code *)0x0) {
          iVar10 = (**(code **)(lVar20 + 0x30))(lVar20,lVar14,1);
          sqlite3DbFreeNN(plVar3,lVar19);
          if (iVar10 == 0) goto LAB_00463fe8;
          goto LAB_00463ad5;
        }
        sqlite3DbFreeNN(plVar3,lVar19);
LAB_00463fe8:
        local_68 = 0;
        if (sqlite3Hooks != (code *)0x0) {
          (*sqlite3Hooks)();
        }
        for (; (int)local_68 < (int)plVar3[5]; local_68 = local_68 + 1) {
          lVar20 = *(long *)(local_68 * 0x20 + plVar3[4] + 8);
          if (lVar20 != 0) {
            sqlite3BtreeCommitPhaseTwo(lVar20,1);
          }
        }
        if (DAT_004db888 != (code *)0x0) {
          (*DAT_004db888)();
        }
        goto LAB_00463da1;
      }
      iVar10 = 7;
LAB_0046408d:
      sqlite3DbFreeNN(plVar3,lVar19);
LAB_00463ad5:
      if (iVar10 != 5) goto LAB_00463744;
      if (-1 < *(char *)((long)param_1 + 0xce)) {
        iVar10 = 5;
        goto LAB_00463744;
      }
LAB_00463540:
      uVar11 = 5;
      goto LAB_00463319;
    }
LAB_0046351d:
    *(undefined4 *)((long)param_1 + 0x24) = 0x319c2973;
    if (*(char *)((long)plVar3 + 99) == '\0') {
      if ((int)param_1[7] == 5) goto LAB_00463540;
    }
    else {
      *(undefined4 *)(param_1 + 7) = 7;
    }
  }
  uVar11 = 0;
LAB_00463319:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar11;
}

