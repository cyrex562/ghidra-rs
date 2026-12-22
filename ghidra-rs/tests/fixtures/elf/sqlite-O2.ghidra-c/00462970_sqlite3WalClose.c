
int sqlite3WalClose(long *param_1,undefined8 param_2,undefined4 param_3,undefined4 param_4,
                   long param_5)

{
  long *plVar1;
  long lVar2;
  code *pcVar3;
  int iVar4;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  iVar4 = 0;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 == (long *)0x0) goto LAB_00462a3f;
  if (param_5 == 0) {
LAB_00462aa0:
    walIndexClose(param_1,0);
    plVar1 = (long *)param_1[2];
    if (*plVar1 != 0) {
      (**(code **)(*plVar1 + 8))(plVar1);
      *plVar1 = 0;
    }
LAB_00462ac5:
    iVar4 = 0;
  }
  else {
    iVar4 = (**(code **)(*(long *)param_1[1] + 0x38))((long *)param_1[1],4);
    if (iVar4 == 0) {
      if (*(char *)((long)param_1 + 0x3f) == '\0') {
        *(undefined1 *)((long)param_1 + 0x3f) = 1;
      }
      iVar4 = sqlite3WalCheckpoint(param_1,param_2,0,0,0,param_3,param_4,param_5,0,0);
      if (iVar4 == 0) {
        local_24 = -1;
        lVar2 = *(long *)param_1[1];
        if (lVar2 != 0) {
          (**(code **)(lVar2 + 0x50))((long *)param_1[1],10,&local_24);
          if (local_24 == 1) {
            if (-1 < param_1[4]) {
              walLimitSize(param_1,0);
            }
            goto LAB_00462aa0;
          }
        }
        walIndexClose(param_1,1);
        plVar1 = (long *)param_1[2];
        if (*plVar1 != 0) {
          (**(code **)(*plVar1 + 8))(plVar1);
          *plVar1 = 0;
        }
        if (sqlite3Hooks != (code *)0x0) {
          (*sqlite3Hooks)();
        }
        pcVar3 = *(code **)(*param_1 + 0x30);
        if (pcVar3 != (code *)0x0) {
          (*pcVar3)(*param_1,param_1[0x10],0);
        }
        if (DAT_004db888 == (code *)0x0) goto LAB_00462ac5;
        (*DAT_004db888)();
        iVar4 = 0;
        goto LAB_00462a2e;
      }
    }
    walIndexClose(param_1,0);
    plVar1 = (long *)param_1[2];
    if (*plVar1 != 0) {
      (**(code **)(*plVar1 + 8))(plVar1);
      *plVar1 = 0;
    }
  }
LAB_00462a2e:
  sqlite3_free(param_1[6]);
  sqlite3_free(param_1);
LAB_00462a3f:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

