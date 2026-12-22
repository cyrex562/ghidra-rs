
/* WARNING: Type propagation algorithm not settling */

uint sqlite3PagerSharedLock(long *param_1)

{
  long lVar1;
  code *pcVar2;
  long *plVar3;
  uint uVar4;
  uint uVar5;
  long lVar6;
  int iVar7;
  long *plVar8;
  long in_FS_OFFSET;
  int local_58;
  int local_54;
  int local_50;
  uint local_4c;
  undefined1 local_48 [16];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1[0x24] != 0) goto LAB_0045fad2;
  if (*(char *)((long)param_1 + 0x15) == '\0') {
    uVar4 = pager_wait_on_lock(param_1,1);
    if (uVar4 != 0) goto LAB_0045fb79;
    if (*(byte *)((long)param_1 + 0x16) < 2) {
      lVar6 = *param_1;
      local_58 = 1;
      lVar1 = *(long *)param_1[10];
      if (lVar1 == 0) {
        uVar4 = (**(code **)(lVar6 + 0x38))(lVar6,param_1[0x1b],0,&local_58);
        if (uVar4 != 0) goto LAB_0045fb79;
        if (local_58 != 0) goto LAB_0045fdcc;
      }
      else {
LAB_0045fdcc:
        local_54 = 0;
        uVar4 = (**(code **)(*(long *)param_1[9] + 0x48))((long *)param_1[9],&local_54);
        if (uVar4 != 0) goto LAB_0045fb79;
        if (local_54 != 0) goto LAB_0045fc48;
        uVar4 = pagerPagecount(param_1,&local_50);
        if (uVar4 != 0) goto LAB_0045fb79;
        if (local_50 == 0) {
          if (lVar1 == 0) {
            if (sqlite3Hooks != (code *)0x0) {
              (*sqlite3Hooks)();
            }
            iVar7 = pagerLockDb(param_1,2);
            if (iVar7 == 0) {
              if (*(code **)(lVar6 + 0x30) != (code *)0x0) {
                (**(code **)(lVar6 + 0x30))(lVar6,param_1[0x1b],0);
              }
              if ((char)param_1[1] == '\0') {
                pagerUnlockDb(param_1,1);
              }
            }
            if (DAT_004db888 != (code *)0x0) {
              (*DAT_004db888)();
            }
            goto LAB_0045fc48;
          }
LAB_0045fe27:
          local_4c = local_4c & 0xffffff00;
          uVar4 = (**(code **)(*(long *)param_1[10] + 0x10))((long *)param_1[10],&local_4c,1,0);
          if (uVar4 != 0x20a) goto LAB_0045fe4c;
        }
        else {
          if (lVar1 != 0) goto LAB_0045fe27;
          local_4c = 0x801;
          uVar4 = (**(code **)(lVar6 + 0x28))(lVar6,param_1[0x1b],param_1[10],0x801,&local_4c);
          if (uVar4 != 0) {
            if (uVar4 == 0xe) goto LAB_0045fbdf;
            goto LAB_0045fb79;
          }
          local_4c = local_4c & 0xffffff00;
          uVar5 = (**(code **)(*(long *)param_1[10] + 0x10))((long *)param_1[10],&local_4c,1,0);
          plVar8 = (long *)param_1[10];
          if (uVar5 != 0x20a) {
            uVar4 = uVar5;
          }
          lVar6 = *plVar8;
          if (lVar6 != 0) {
            (**(code **)(lVar6 + 8))();
            *plVar8 = 0;
          }
LAB_0045fe4c:
          if (uVar4 != 0) goto LAB_0045fb79;
        }
        if ((char)local_4c != '\0') goto LAB_0045fbdf;
      }
LAB_0045fc48:
      if ((char)param_1[2] != '\0') {
LAB_0045fe70:
        if (param_1[0x24] != 0) goto LAB_0045fad2;
        goto LAB_0045fbb0;
      }
      if (*(char *)((long)param_1 + 0x1c) != '\0') {
        uVar4 = (**(code **)(*(long *)param_1[9] + 0x10))((long *)param_1[9],local_48,0x10,0x18);
        if (uVar4 != 0) {
          if (uVar4 != 0x20a) goto LAB_0045fb79;
          local_48 = (undefined1  [16])0x0;
        }
        if (param_1[0x11] != local_48._0_8_ || param_1[0x12] != local_48._8_8_) {
          *(int *)((long)param_1 + 0x84) = *(int *)((long)param_1 + 0x84) + 1;
          for (lVar6 = param_1[0xe]; lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x40)) {
            *(undefined4 *)(lVar6 + 0x18) = 1;
          }
          sqlite3PcacheTruncate(param_1[0x23],0);
          if (*(char *)((long)param_1 + 0x1b) != '\0') {
            (**(code **)(*(long *)param_1[9] + 0x90))((long *)param_1[9],0,0);
          }
        }
        if ((char)param_1[2] != '\0') goto LAB_0045fe70;
      }
      uVar4 = (**(code **)(*param_1 + 0x38))(*param_1,param_1[0x25],0,&local_50);
      if (uVar4 == 0) {
        if (local_50 != 0) {
          uVar4 = pagerPagecount(param_1,&local_4c);
          if (uVar4 != 0) {
            lVar6 = param_1[0x24];
            goto joined_r0x0045fe9b;
          }
          if (local_4c == 0) {
            pcVar2 = *(code **)(*param_1 + 0x30);
            if (pcVar2 == (code *)0x0) {
              lVar6 = param_1[0x24];
              goto joined_r0x0045fd58;
            }
            uVar4 = (*pcVar2)(*param_1,param_1[0x25],0);
          }
          else {
            uVar4 = sqlite3PagerOpenWal(param_1,0);
          }
          if (param_1[0x24] != 0) goto LAB_0045fad2;
          goto LAB_0045fb69;
        }
        lVar6 = param_1[0x24];
        if (*(char *)((long)param_1 + 9) == '\x05') {
          *(undefined1 *)((long)param_1 + 9) = 0;
        }
joined_r0x0045fd58:
        if (lVar6 != 0) goto LAB_0045fad2;
LAB_0045fd60:
        if (((char)param_1[2] != '\0') || (*(char *)((long)param_1 + 0x15) != '\0'))
        goto LAB_0045fbb0;
LAB_0045fd78:
        uVar4 = pagerPagecount(param_1,param_1 + 4);
      }
      else {
        lVar6 = param_1[0x24];
joined_r0x0045fe9b:
        if (lVar6 == 0) goto LAB_0045fb79;
LAB_0045fad2:
        local_4c = 0;
        iVar7 = 0;
        sqlite3WalEndReadTransaction();
        lVar6 = param_1[0x24];
        do {
          iVar7 = iVar7 + 1;
          uVar4 = walTryBeginRead(lVar6,&local_4c,0,iVar7);
        } while (uVar4 == 0xffffffff);
        if (uVar4 == 0 && local_4c == 0) goto LAB_0045fd60;
        *(int *)((long)param_1 + 0x84) = *(int *)((long)param_1 + 0x84) + 1;
        for (lVar6 = param_1[0xe]; lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x40)) {
          *(undefined4 *)(lVar6 + 0x18) = 1;
        }
        sqlite3PcacheTruncate(param_1[0x23],0);
        if (*(char *)((long)param_1 + 0x1b) != '\0') {
          (**(code **)(*(long *)param_1[9] + 0x90))((long *)param_1[9],0,0);
        }
LAB_0045fb69:
        if (((char)param_1[2] == '\0') && (*(char *)((long)param_1 + 0x15) == '\0')) {
          if (uVar4 != 0) goto LAB_0045fb79;
          goto LAB_0045fd78;
        }
      }
      if (uVar4 == 0) goto LAB_0045fbb0;
    }
    else {
LAB_0045fbdf:
      uVar4 = 0x308;
      if ((*(char *)((long)param_1 + 0x12) == '\0') && (uVar4 = pagerLockDb(param_1,4), uVar4 == 0))
      {
        if (*(long *)param_1[10] == 0) {
          lVar6 = *param_1;
          uVar4 = (**(code **)(lVar6 + 0x38))(lVar6,param_1[0x1b],0,&local_50);
          plVar8 = (long *)param_1[10];
          if (uVar4 == 0) {
            if (local_50 == 0) {
              lVar6 = *plVar8;
            }
            else {
              local_4c = 0;
              uVar4 = (**(code **)(lVar6 + 0x28))(lVar6,param_1[0x1b],plVar8,0x802,&local_4c);
              if (uVar4 != 0) {
                if (*(long *)param_1[10] == 0) goto LAB_0045ff42;
                goto LAB_0045fc12;
              }
              if ((local_4c & 1) != 0) {
                sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0xe24a,
                            "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
                plVar8 = (long *)param_1[10];
                if (*plVar8 != 0) {
                  (**(code **)(*plVar8 + 8))(plVar8);
                  plVar3 = (long *)param_1[10];
                  *plVar8 = 0;
                  if (*plVar3 != 0) goto LAB_0045fc12;
                }
                uVar4 = 0xe;
                if ((char)param_1[1] == '\0') {
                  plVar8 = (long *)param_1[9];
                  uVar4 = 0xe;
                  lVar6 = *plVar8;
                  if (lVar6 != 0) goto LAB_0045ff5b;
                  *(char *)((long)param_1 + 0x17) = (char)param_1[2];
                }
                goto LAB_0045fb79;
              }
              lVar6 = *(long *)param_1[10];
            }
            if (lVar6 == 0) {
              uVar4 = 0;
              if ((char)param_1[1] == '\0') {
                plVar8 = (long *)param_1[9];
                lVar6 = *plVar8;
                if (lVar6 != 0) goto LAB_0045ff5b;
                *(char *)((long)param_1 + 0x17) = (char)param_1[2];
              }
              goto LAB_0045fc48;
            }
            goto LAB_0045fc12;
          }
          if (*plVar8 != 0) goto LAB_0045fc12;
LAB_0045ff42:
          if ((char)param_1[1] == '\0') {
            plVar8 = (long *)param_1[9];
            lVar6 = *plVar8;
            if (lVar6 == 0) {
              *(char *)((long)param_1 + 0x17) = (char)param_1[2];
              goto LAB_0045fee0;
            }
LAB_0045ff5b:
            if (*(char *)((long)param_1 + 0x11) == '\0') {
              (**(code **)(lVar6 + 0x40))(plVar8,1);
            }
            if (*(char *)((long)param_1 + 0x16) != '\x05') {
              *(undefined1 *)((long)param_1 + 0x16) = 1;
            }
            *(char *)((long)param_1 + 0x17) = (char)param_1[2];
            goto LAB_0045fc40;
          }
        }
        else {
LAB_0045fc12:
          uVar4 = pagerSyncHotJournal(param_1);
          if (uVar4 == 0) {
            uVar4 = pager_playback(param_1,(char)param_1[2] == '\0');
            *(undefined1 *)((long)param_1 + 0x15) = 0;
LAB_0045fc40:
            if (uVar4 == 0) goto LAB_0045fc48;
          }
        }
LAB_0045fee0:
        if (((char)uVar4 == '\r') || ((uVar4 & 0xff) == 10)) {
          *(uint *)(param_1 + 6) = uVar4;
          *(undefined1 *)((long)param_1 + 0x15) = 6;
          param_1[0x21] = (long)getPageError;
        }
      }
    }
LAB_0045fb79:
    pager_unlock(param_1);
  }
  else {
LAB_0045fbb0:
    *(undefined1 *)((long)param_1 + 0x15) = 1;
    uVar4 = 0;
    *(undefined1 *)((long)param_1 + 0x1c) = 1;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

