
ulong pager_playback(long *param_1,int param_2)

{
  ____u8 puVar1;
  long lVar2;
  int iVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  ulong uVar11;
  ____u8 puVar12;
  undefined4 *puVar13;
  c_char *pcVar14;
  ulong uVar15;
  int iVar16;
  long lVar17;
  char *pcVar18;
  ulong *puVar19;
  ulong uVar20;
  usize uVar21;
  undefined4 *puVar22;
  c_char *s;
  undefined4 local_88;
  int local_84;
  uint local_80;
  int local_7c;
  ulong local_78;
  int local_6c;
  ulong local_68;
  
  lVar17 = *param_1;
  local_84 = 1;
  local_80 = 0;
  local_88 = (undefined4)param_1[0x18];
  uVar11 = (**(code **)(*(long *)param_1[10] + 0x30))((long *)param_1[10],&local_78);
  if ((int)uVar11 == 0) {
    pcVar18 = (char *)param_1[0x22];
    uVar11 = readSuperJournal(param_1[10],pcVar18,*(int *)(*param_1 + 8) + 1);
    if ((int)uVar11 != 0) goto LAB_01055ac4;
    if (*pcVar18 == '\0') {
      uVar11 = 0;
LAB_01055bc0:
      iVar16 = 0;
      if (local_84 == 0) goto LAB_01055db4;
      bVar4 = param_2 == 0;
      puVar19 = (ulong *)(param_1 + 0xc);
      *puVar19 = 0;
      iVar16 = 0;
LAB_01055c08:
      uVar11 = readJournalHdr(param_1,param_2,local_78,&local_7c,&local_80);
      uVar5 = local_80;
      if ((int)uVar11 == 0) {
        uVar11 = (ulong)*(uint *)(param_1 + 0x17);
        if (local_7c == -1) {
          local_7c = 0;
          if (param_1[0x18] + 8 != 0) {
            local_7c = (int)((long)(local_78 - uVar11) / (param_1[0x18] + 8));
          }
        }
        uVar15 = *puVar19;
        if ((local_7c == 0 && param_2 == 0) && (param_1[0xd] + uVar11 == uVar15)) {
          local_7c = 0;
          if (param_1[0x18] + 8 != 0) {
            local_7c = (int)((long)(local_78 - uVar15) / (param_1[0x18] + 8));
          }
        }
        iVar8 = local_7c;
        if (uVar15 == uVar11) {
          uVar15 = (ulong)local_80;
          lVar17 = *(long *)param_1[9];
          if ((lVar17 != 0) && (*(byte *)((long)param_1 + 0x15) - 4 < 0xfffffffd)) {
            uVar20 = param_1[0x18];
            uVar11 = (**(code **)(lVar17 + 0x30))((long *)param_1[9],&local_68);
            if ((int)uVar11 != 0) goto LAB_01055ac8;
            uVar21 = (usize)(int)uVar20;
            uVar15 = uVar21 * uVar15;
            if (local_68 != uVar15) {
              if ((long)local_68 < (long)uVar15) {
                if ((long)(local_68 + uVar21) <= (long)uVar15) {
                  puVar12 = (____u8)param_1[0x22];
                  fastMemset(puVar12,0,uVar21);
                  uVar11 = (**(code **)(*(long *)param_1[9] + 0x18))
                                     ((long *)param_1[9],puVar12,uVar20 & 0xffffffff,uVar15 - uVar21
                                     );
                  iVar10 = (int)uVar11;
                  goto joined_r0x01055bf8;
                }
              }
              else {
                uVar11 = (**(code **)(*(long *)param_1[9] + 0x20))((long *)param_1[9],uVar15);
                iVar10 = (int)uVar11;
joined_r0x01055bf8:
                if (iVar10 != 0) goto LAB_01055ac8;
              }
              *(uint *)(param_1 + 5) = uVar5;
            }
          }
          *(uint *)(param_1 + 4) = uVar5;
        }
        if (iVar8 != 0) {
          iVar10 = 0;
          iVar3 = iVar16 + iVar8;
          do {
            if (!bVar4) {
              lVar17 = param_1[0xe];
              *(int *)((long)param_1 + 0x84) = *(int *)((long)param_1 + 0x84) + 1;
              for (; lVar17 != 0; lVar17 = *(long *)(lVar17 + 0x40)) {
                *(undefined4 *)(lVar17 + 0x18) = 1;
              }
              sqlite3PcacheTruncate(param_1[0x23],0);
            }
            uVar11 = pager_playback_one_page(param_1,puVar19,0,1,0);
            iVar7 = (int)uVar11;
            if (iVar7 != 0) {
              if (iVar7 != 0x65) {
                if (iVar7 == 0x20a) goto LAB_01055db8;
                goto LAB_01055db4;
              }
              bVar4 = true;
              *puVar19 = local_78;
              goto LAB_01055c08;
            }
            iVar10 = iVar10 + 1;
            iVar16 = iVar16 + 1;
            bVar4 = true;
          } while (iVar10 != iVar8);
          iVar16 = iVar3;
        }
        goto LAB_01055c08;
      }
      if ((int)uVar11 == 0x65) goto LAB_01055db8;
    }
    else {
      uVar11 = (**(code **)(lVar17 + 0x38))(lVar17,pcVar18,0,&local_84);
      iVar16 = 0;
      if ((int)uVar11 == 0) goto LAB_01055bc0;
LAB_01055db4:
      if ((int)uVar11 == 0) {
LAB_01055db8:
        uVar11 = sqlite3PagerSetPagesize(param_1,&local_88,0xffffffff);
        *(char *)((long)param_1 + 0x17) = (char)param_1[2];
        if ((int)uVar11 != 0) goto LAB_01055ad4;
        puVar22 = (undefined4 *)param_1[0x22];
        uVar11 = readSuperJournal(param_1[10],puVar22 + 1,*(int *)(*param_1 + 8) + 1);
        if ((int)uVar11 != 0) goto LAB_01055ad4;
        if (*(byte *)((long)param_1 + 0x15) - 4 < 0xfffffffd) {
          lVar17 = *(long *)param_1[9];
          if (lVar17 != 0) {
            uVar11 = (**(code **)(lVar17 + 0x50))((long *)param_1[9],0x15,0);
            if (((int)uVar11 != 0xc) && ((int)uVar11 != 0)) goto LAB_01055ad4;
          }
          if ((*(char *)((long)param_1 + 0xb) == '\0') &&
             ((*(char *)((long)param_1 + 0xe) != '\0' &&
              (uVar11 = (**(code **)(*(long *)param_1[9] + 0x28))(), (int)uVar11 != 0))))
          goto LAB_01055ad4;
        }
        uVar11 = pager_end_transaction(param_1,*(char *)(puVar22 + 1) != '\0',0);
        if (((int)uVar11 != 0) || ((*(char *)(puVar22 + 1) == '\0' || (local_84 == 0))))
        goto LAB_01055ad4;
        *puVar22 = 0;
        lVar17 = *param_1;
        uVar21 = (long)*(int *)(lVar17 + 4) << 1;
        puVar12 = (____u8)sqlite3Malloc(uVar21);
        if (puVar12 == (____u8)0x0) {
          uVar11 = 7;
          goto LAB_01055ad4;
        }
        fastMemset(puVar12,0,uVar21);
        uVar5 = (**(code **)(lVar17 + 0x28))(lVar17,puVar22 + 1,puVar12,0x4001,0);
        if (uVar5 == 0) {
          iVar8 = *(int *)(lVar17 + 4);
          uVar5 = (**(code **)(*(long *)puVar12 + 0x30))(puVar12,&local_68);
          if (uVar5 != 0) goto LAB_01055ed8;
          lVar2 = (long)*(int *)(lVar17 + 8) + 1;
          puVar13 = (undefined4 *)sqlite3Malloc(local_68 + lVar2 + 6);
          uVar15 = local_68;
          if (puVar13 == (undefined4 *)0x0) {
            uVar11 = 7;
          }
          else {
            pcVar14 = (c_char *)(puVar13 + 1);
            *puVar13 = 0;
            uVar5 = (**(code **)(*(long *)puVar12 + 0x10))(puVar12,pcVar14,local_68 & 0xffffffff,0);
            uVar11 = (ulong)uVar5;
            if (uVar5 == 0) {
              pcVar14[local_68] = 0;
              pcVar14[local_68 + 1] = 0;
              if (0 < (long)local_68) {
                s = pcVar14;
                do {
                  uVar5 = (**(code **)(lVar17 + 0x38))(lVar17,s,0,&local_6c);
                  uVar11 = (ulong)uVar5;
                  if (uVar5 != 0) goto LAB_01056118;
                  if (local_6c != 0) {
                    uVar9 = (**(code **)(lVar17 + 0x28))(lVar17,s,puVar12 + iVar8,0x4001,0);
                    if (uVar9 != 0) {
                      uVar11 = (ulong)uVar9;
                      goto LAB_01056118;
                    }
                    uVar9 = readSuperJournal(puVar12 + iVar8,pcVar14 + uVar15 + 2,lVar2);
                    uVar11 = (ulong)uVar9;
                    if (*(long *)(puVar12 + iVar8) != 0) {
                      (**(code **)(*(long *)(puVar12 + iVar8) + 8))(puVar12 + iVar8);
                      puVar1 = puVar12 + iVar8;
                      puVar1[0] = 0;
                      puVar1[1] = 0;
                      puVar1[2] = 0;
                      puVar1[3] = 0;
                      puVar1[4] = 0;
                      puVar1[5] = 0;
                      puVar1[6] = 0;
                      puVar1[7] = 0;
                    }
                    if (uVar9 != 0) goto LAB_01056118;
                    if (pcVar14[uVar15 + 2] != 0) {
                      iVar10 = strcmp((char *)(pcVar14 + uVar15 + 2),(char *)(puVar22 + 1));
                      uVar11 = (ulong)uVar5;
                      if (iVar10 == 0) goto LAB_01056118;
                    }
                  }
                  uVar21 = strlen(s);
                  s = s + (uVar21 & 0x3fffffff) + 1;
                } while ((long)s - (long)pcVar14 < (long)local_68);
              }
              if (*(long *)puVar12 != 0) {
                (**(code **)(*(long *)puVar12 + 8))(puVar12);
                puVar12[0] = 0;
                puVar12[1] = 0;
                puVar12[2] = 0;
                puVar12[3] = 0;
                puVar12[4] = 0;
                puVar12[5] = 0;
                puVar12[6] = 0;
                puVar12[7] = 0;
              }
              if (*(code **)(lVar17 + 0x30) == (code *)0x0) {
                uVar11 = 0;
              }
              else {
                uVar11 = (**(code **)(lVar17 + 0x30))(lVar17,puVar22 + 1,0);
                uVar11 = uVar11 & 0xffffffff;
              }
            }
LAB_01056118:
            if (sqlite3Config != 0) {
              iVar8 = (*DAT_01118580)(puVar13);
              sqlite3Stat = sqlite3Stat - iVar8;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar13);
          }
        }
        else {
LAB_01055ed8:
          uVar11 = (ulong)uVar5;
        }
        if (*(long *)puVar12 != 0) {
          (**(code **)(*(long *)puVar12 + 8))(puVar12);
          puVar12[0] = 0;
          puVar12[1] = 0;
          puVar12[2] = 0;
          puVar12[3] = 0;
          puVar12[4] = 0;
          puVar12[5] = 0;
          puVar12[6] = 0;
          puVar12[7] = 0;
        }
        if (sqlite3Config != 0) {
          iVar8 = (*DAT_01118580)(puVar12);
          sqlite3Stat = sqlite3Stat - iVar8;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar12);
        goto LAB_01055ad4;
      }
    }
  }
  else {
LAB_01055ac4:
    iVar16 = 0;
  }
LAB_01055ac8:
  *(char *)((long)param_1 + 0x17) = (char)param_1[2];
LAB_01055ad4:
  if ((param_2 != 0) && (iVar16 != 0)) {
    uVar11 = uVar11 & 0xffffffff;
    sqlite3_log(0x21b,"recovered %d pages from %s",iVar16,param_1[0x1b]);
  }
  if ((char)param_1[2] == '\0') {
    uVar11 = uVar11 & 0xffffffff;
    uVar5 = (**(code **)(*(long *)param_1[9] + 0x60))();
    if ((uVar5 >> 0xc & 1) == 0) {
      if (*(code **)(*(long *)param_1[9] + 0x58) == (code *)0x0) {
        uVar5 = 0x1000;
      }
      else {
        uVar6 = (**(code **)(*(long *)param_1[9] + 0x58))();
        uVar9 = uVar6;
        if (0xffff < uVar6) {
          uVar9 = 0x10000;
        }
        uVar5 = 0x200;
        if (0x1f < (int)uVar6) {
          uVar5 = uVar9;
        }
      }
    }
    else {
      uVar5 = 0x200;
    }
  }
  else {
    uVar5 = 0x200;
  }
  *(uint *)(param_1 + 0x17) = uVar5;
  return uVar11;
}

