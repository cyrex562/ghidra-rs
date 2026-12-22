
int pager_playback(long *param_1,int param_2)

{
  char *pcVar1;
  char *__s1;
  long lVar2;
  char *pcVar3;
  ulong uVar4;
  undefined4 uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  long *__s;
  undefined4 *puVar9;
  long *plVar10;
  size_t sVar11;
  ulong uVar12;
  char *__s_00;
  int iVar13;
  int iVar14;
  long in_FS_OFFSET;
  byte local_a8;
  byte local_98;
  int local_64;
  undefined4 local_60;
  int local_5c;
  undefined4 local_58;
  int local_54;
  long local_50;
  ulong local_48;
  long local_40;
  
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_60 = 0;
  local_58 = (undefined4)param_1[0x18];
  local_5c = 1;
  iVar6 = (**(code **)(*(long *)param_1[10] + 0x30))((long *)param_1[10],&local_50);
  if (iVar6 != 0) {
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    goto LAB_0045226e;
  }
  pcVar3 = (char *)param_1[0x22];
  iVar6 = readSuperJournal(param_1[10],pcVar3,*(int *)(*param_1 + 8) + 1);
  if (iVar6 != 0) {
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    goto LAB_0045226e;
  }
  if ((*pcVar3 != '\0') &&
     (iVar6 = (**(code **)(lVar2 + 0x38))(lVar2,pcVar3,0,&local_5c), iVar6 != 0)) {
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    goto LAB_0045226e;
  }
  if (local_5c == 0) {
    local_a8 = 0;
    iVar14 = 0;
LAB_00452425:
    iVar6 = sqlite3PagerSetPagesize(param_1,&local_58,0xffffffff);
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    if (iVar6 == 0) {
      puVar9 = (undefined4 *)param_1[0x22];
      pcVar3 = (char *)(puVar9 + 1);
      iVar6 = readSuperJournal(param_1[10],pcVar3,*(int *)(*param_1 + 8) + 1);
      if (((iVar6 == 0) &&
          ((((byte)(*(char *)((long)param_1 + 0x15) - 1U) < 3 ||
            (iVar6 = sqlite3PagerSync(param_1,0), iVar6 == 0)) &&
           (iVar6 = pager_end_transaction(param_1,*(char *)(puVar9 + 1) != '\0',0), iVar6 == 0))))
         && ((*(char *)(puVar9 + 1) != '\0' && (iVar6 = 0, local_5c != 0)))) {
        *puVar9 = 0;
        lVar2 = *param_1;
        iVar6 = *(int *)(lVar2 + 4) * 2;
        __s = (long *)sqlite3Malloc((long)iVar6);
        if (__s == (long *)0x0) {
          iVar6 = 7;
          sqlite3_free(0);
        }
        else {
          memset(__s,0,(long)iVar6);
          iVar6 = (**(code **)(lVar2 + 0x28))(lVar2,pcVar3,__s,0x4001,0);
          if (iVar6 == 0) {
            iVar8 = *(int *)(lVar2 + 4);
            iVar6 = (**(code **)(*__s + 0x30))(__s,&local_48);
            if (iVar6 != 0) goto LAB_00452870;
            iVar13 = *(int *)(lVar2 + 8) + 1;
            puVar9 = (undefined4 *)sqlite3Malloc(local_48 + 6 + (long)iVar13);
            uVar12 = local_48;
            if (puVar9 == (undefined4 *)0x0) {
              iVar6 = 7;
              sqlite3_free(0);
            }
            else {
              *puVar9 = 0;
              pcVar1 = (char *)(puVar9 + 1);
              iVar6 = (**(code **)(*__s + 0x10))(__s,pcVar1,local_48 & 0xffffffff,0);
              if (iVar6 == 0) {
                *(undefined1 *)((long)puVar9 + local_48 + 4) = 0;
                *(undefined1 *)((long)puVar9 + local_48 + 5) = 0;
                if (0 < (long)local_48) {
                  plVar10 = (long *)((long)iVar8 + (long)__s);
                  __s1 = (char *)((long)puVar9 + uVar12 + 6);
                  __s_00 = pcVar1;
                  do {
                    iVar8 = (**(code **)(lVar2 + 0x38))(lVar2,__s_00,0,&local_54);
                    if (iVar8 != 0) goto LAB_004526b2;
                    if (local_54 == 0) goto LAB_00452674;
                    iVar8 = (**(code **)(lVar2 + 0x28))(lVar2,__s_00,plVar10,0x4001,0);
                    if (iVar8 != 0) {
LAB_004526b2:
                      iVar6 = iVar8;
                      sqlite3_free(puVar9);
                      goto LAB_004526c9;
                    }
                    iVar8 = readSuperJournal(plVar10,__s1,iVar13);
                    if (*plVar10 != 0) {
                      (**(code **)(*plVar10 + 8))(plVar10);
                      *plVar10 = 0;
                    }
                    if (iVar8 != 0) goto LAB_004526b2;
                    if (*__s1 != '\0') {
                      iVar7 = strcmp(__s1,pcVar3);
                      iVar8 = 0;
                      if (iVar7 == 0) goto LAB_004526b2;
                    }
LAB_00452674:
                    sVar11 = strlen(__s_00);
                    __s_00 = __s_00 + (ulong)((uint)sVar11 & 0x3fffffff) + 1;
                  } while ((long)__s_00 - (long)pcVar1 < (long)local_48);
                }
                if (*__s != 0) {
                  (**(code **)(*__s + 8))(__s);
                  *__s = 0;
                }
                if (*(code **)(lVar2 + 0x30) != (code *)0x0) {
                  iVar6 = (**(code **)(lVar2 + 0x30))(lVar2,pcVar3,0);
                  sqlite3_free(puVar9);
                  goto LAB_004526c9;
                }
              }
              sqlite3_free(puVar9);
            }
          }
          else {
LAB_00452870:
            sqlite3_free(0);
          }
LAB_004526c9:
          if (*__s != 0) {
            (**(code **)(*__s + 8))(__s);
            *__s = 0;
          }
          sqlite3_free(__s);
        }
      }
    }
  }
  else {
    param_1[0xc] = 0;
    local_98 = (byte)param_2 & 1;
    iVar14 = 0;
    iVar8 = param_2;
LAB_00452330:
    iVar6 = readJournalHdr(param_1,param_2,local_50,&local_64,&local_60);
    uVar5 = local_60;
    if (iVar6 == 0) {
      uVar12 = (ulong)*(uint *)(param_1 + 0x17);
      if (local_64 == -1) {
        local_64 = (int)((long)(local_50 - uVar12) / (param_1[0x18] + 8));
      }
      uVar4 = param_1[0xc];
      if (!(local_64 == 0 && param_2 == 0)) {
LAB_00452387:
        if (uVar4 == uVar12) goto LAB_0045273e;
        goto LAB_00452390;
      }
      if (param_1[0xd] + uVar12 == uVar4) {
        local_64 = (int)((long)(local_50 - uVar4) / (param_1[0x18] + 8));
        goto LAB_00452387;
      }
      if (uVar4 == uVar12) {
LAB_0045273e:
        iVar6 = pager_truncate(param_1,local_60);
        if (iVar6 != 0) goto LAB_00452799;
        *(undefined4 *)(param_1 + 4) = uVar5;
LAB_00452390:
        if (local_64 != 0) {
          iVar13 = local_64 + iVar14;
          iVar6 = iVar14;
          if (iVar8 != 0) {
            lVar2 = param_1[0xe];
            *(int *)((long)param_1 + 0x84) = *(int *)((long)param_1 + 0x84) + 1;
            for (; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x40)) {
              *(undefined4 *)(lVar2 + 0x18) = 1;
            }
            sqlite3PcacheTruncate(param_1[0x23],0);
          }
          do {
            iVar14 = iVar6;
            iVar6 = pager_playback_one_page(param_1,param_1 + 0xc,0,1,0);
            if (iVar6 != 0) {
              if (iVar6 != 0x65) {
                if (iVar6 != 0x20a) goto LAB_00452799;
                goto LAB_004527e6;
              }
              iVar8 = 0;
              param_1[0xc] = local_50;
              break;
            }
            iVar6 = iVar14 + 1;
            iVar8 = 0;
            iVar14 = iVar13;
          } while (iVar6 != iVar13);
        }
      }
      goto LAB_00452330;
    }
    if (iVar6 == 0x65) {
LAB_004527e6:
      local_a8 = iVar14 != 0 & local_98;
      goto LAB_00452425;
    }
LAB_00452799:
    *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    local_a8 = iVar14 != 0 & local_98;
  }
  if (local_a8 != 0) {
    sqlite3_log(0x21b,"recovered %d pages from %s",iVar14,param_1[0x1b]);
  }
LAB_0045226e:
  setSectorSize(param_1);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar6;
}

