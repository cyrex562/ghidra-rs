
void sqlite3Analyze(long *param_1,undefined8 *param_2,long param_3)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  long in_FS_OFFSET;
  undefined8 *local_38;
  long local_30;
  
  lVar4 = *param_1;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = sqlite3ReadSchema();
  if (iVar1 == 0) {
    if (param_2 == (undefined8 *)0x0) {
      iVar1 = 0;
      if (0 < *(int *)(lVar4 + 0x28)) {
        do {
          if (iVar1 != 1) {
            analyzeDatabase(param_1,iVar1);
          }
          iVar1 = iVar1 + 1;
        } while (iVar1 < *(int *)(lVar4 + 0x28));
      }
    }
    else {
      if (*(int *)(param_3 + 8) == 0) {
        lVar2 = sqlite3DbStrNDup(lVar4,*param_2,*(undefined4 *)(param_2 + 1));
        sqlite3Dequote(lVar2);
        iVar1 = sqlite3FindDbName(lVar4,lVar2);
        if (lVar2 != 0) {
          sqlite3DbFreeNN(lVar4,lVar2);
        }
        if (-1 < iVar1) {
          analyzeDatabase(param_1,iVar1);
          goto LAB_004ac240;
        }
      }
      iVar1 = sqlite3TwoPartName(param_1,param_2,param_3,&local_38);
      if (iVar1 != -1) {
        uVar5 = 0;
        if (*(int *)(param_3 + 8) != 0) {
          uVar5 = *(undefined8 *)((long)iVar1 * 0x20 + *(long *)(lVar4 + 0x20));
        }
        if (local_38 != (undefined8 *)0x0) {
          lVar2 = sqlite3DbStrNDup(lVar4,*local_38,*(undefined4 *)(local_38 + 1));
          sqlite3Dequote(lVar2);
          if (lVar2 != 0) {
            lVar3 = sqlite3FindIndex(lVar4,lVar2,uVar5);
            if (lVar3 == 0) {
              lVar3 = sqlite3LocateTable(param_1,0,lVar2,uVar5);
              if (lVar3 != 0) {
                analyzeTable(param_1,lVar3,0);
              }
            }
            else {
              analyzeTable(param_1,*(undefined8 *)(lVar3 + 0x18),lVar3);
            }
            sqlite3DbFreeNN(lVar4,lVar2);
          }
        }
      }
    }
LAB_004ac240:
    if (*(char *)(lVar4 + 0x6c) == '\0') {
      lVar4 = param_1[2];
      if (lVar4 == 0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        lVar4 = sqlite3VdbeCreate(param_1);
        if (lVar4 == 0) goto LAB_004ac296;
      }
      iVar1 = *(int *)(lVar4 + 0x98);
      lVar2 = (long)iVar1;
      if (*(int *)(lVar4 + 0x9c) <= iVar1) {
        if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
          growOp3(lVar4,0xa4,0,0,0);
          return;
        }
        goto LAB_004ac38b;
      }
      *(int *)(lVar4 + 0x98) = iVar1 + 1;
      lVar4 = *(long *)(lVar4 + 0x90);
      *(undefined8 *)(lVar4 + lVar2 * 0x18) = 0xa4;
      *(undefined8 *)(lVar4 + 8 + lVar2 * 0x18) = 0;
      *(undefined8 *)(lVar4 + 0x10 + lVar2 * 0x18) = 0;
    }
  }
LAB_004ac296:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004ac38b:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

