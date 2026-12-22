
void sqlite3Reindex(long *param_1,undefined8 *param_2,long *param_3)

{
  long lVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long in_FS_OFFSET;
  undefined8 *local_38;
  long local_30;
  
  lVar1 = *param_1;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  iVar2 = sqlite3ReadSchema();
  if (iVar2 == 0) {
    if (param_2 == (undefined8 *)0x0) {
      if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
        reindexDatabases(param_1,0);
        return;
      }
      goto LAB_004a006d;
    }
    if ((param_3 == (long *)0x0) || (*param_3 == 0)) {
      lVar3 = sqlite3DbStrNDup(*param_1,*param_2,*(undefined4 *)(param_2 + 1));
      sqlite3Dequote(lVar3);
      if (lVar3 == 0) goto LAB_0049ff30;
      lVar4 = sqlite3FindCollSeq_part_0(lVar1,*(undefined1 *)(lVar1 + 0x60),lVar3,0);
      if (lVar4 != 0) {
        reindexDatabases(param_1);
        if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) goto LAB_004a006d;
        goto LAB_0049fef4;
      }
      sqlite3DbFreeNN(lVar1,lVar3);
    }
    iVar2 = sqlite3TwoPartName(param_1,param_2,param_3,&local_38);
    if ((iVar2 != -1) && (local_38 != (undefined8 *)0x0)) {
      lVar3 = sqlite3DbStrNDup(lVar1,*local_38,*(undefined4 *)(local_38 + 1));
      sqlite3Dequote(lVar3);
      if (lVar3 != 0) {
        lVar4 = sqlite3FindTable(lVar1,lVar3);
        if (lVar4 == 0) {
          lVar4 = sqlite3FindIndex(lVar1,lVar3);
          sqlite3DbFreeNN(lVar1,lVar3);
          if (lVar4 == 0) {
            if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
              sqlite3ErrorMsg(param_1,"unable to identify the object to be reindexed");
              return;
            }
          }
          else {
            sqlite3BeginWriteOperation(param_1,0,iVar2);
            if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
              sqlite3RefillIndex(param_1,lVar4,0xffffffff);
              return;
            }
          }
        }
        else {
          if (*(char *)(lVar4 + 0x3f) != '\x01') {
            reindexTable_part_0(param_1,lVar4,0);
          }
          if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
LAB_0049fef4:
            sqlite3DbFreeNN(lVar1,lVar3);
            return;
          }
        }
        goto LAB_004a006d;
      }
    }
  }
LAB_0049ff30:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004a006d:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

