
int execSql(undefined8 param_1,long *param_2,undefined8 param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  char *pcVar4;
  undefined8 uVar5;
  long lVar6;
  long in_FS_OFFSET;
  long *local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = sqlite3LockAndPrepare(param_1,param_3,0xffffffff,0x80,0,&local_38);
  if (iVar1 == 0) {
    iVar2 = sqlite3_step(local_38);
    if (iVar2 == 100) {
      if (local_38 == (long *)0x0) {
        do {
          iVar2 = sqlite3_step(0);
          if (iVar2 != 100) break;
          iVar2 = sqlite3_step(0);
        } while (iVar2 == 100);
      }
      else {
        do {
          lVar6 = local_38[0x15];
          if ((lVar6 == 0) || ((short)local_38[0x19] == 0)) {
            lVar6 = *local_38;
            *(undefined4 *)(lVar6 + 0x50) = 0x19;
            sqlite3ErrorFinish(lVar6,0x19);
LAB_004b4314:
            if ((*(char *)(*local_38 + 99) == '\0') && ((int)local_38[7] == 0)) {
              *(undefined4 *)(local_38 + 7) = 0;
            }
            else {
              uVar3 = apiHandleError();
              *(undefined4 *)(local_38 + 7) = uVar3;
            }
          }
          else {
            if (((~*(ushort *)(lVar6 + 8) & 0x202) == 0) && (*(char *)(lVar6 + 10) == '\x01')) {
              pcVar4 = *(char **)(lVar6 + 0x10);
              iVar2 = (int)local_38[7];
              if (*(char *)(*local_38 + 99) != '\0') goto LAB_004b4380;
LAB_004b424d:
              uVar3 = 0;
              if (iVar2 != 0) goto LAB_004b4380;
            }
            else {
              if ((*(ushort *)(lVar6 + 8) & 1) != 0) goto LAB_004b4314;
              pcVar4 = (char *)valueToText(lVar6,1);
              iVar2 = (int)local_38[7];
              if (*(char *)(*local_38 + 99) == '\0') goto LAB_004b424d;
LAB_004b4380:
              uVar3 = apiHandleError();
            }
            *(undefined4 *)(local_38 + 7) = uVar3;
            if (((pcVar4 != (char *)0x0) &&
                ((((*pcVar4 == 'C' && (pcVar4[1] == 'R')) && (pcVar4[2] == 'E')) ||
                 (((*pcVar4 == 'I' && (pcVar4[1] == 'N')) && (pcVar4[2] == 'S')))))) &&
               (iVar2 = execSql(param_1,param_2), iVar2 != 0)) break;
          }
          iVar2 = sqlite3_step(local_38);
        } while (iVar2 == 100);
      }
    }
    if ((iVar2 != 0x65) && (iVar2 != 0)) {
      uVar5 = sqlite3_errmsg(param_1);
      if (*param_2 != 0) {
        sqlite3DbFreeNN(param_1);
      }
      lVar6 = sqlite3DbStrDup(param_1,uVar5);
      *param_2 = lVar6;
      iVar1 = iVar2;
    }
    sqlite3_finalize(local_38);
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar1;
}

