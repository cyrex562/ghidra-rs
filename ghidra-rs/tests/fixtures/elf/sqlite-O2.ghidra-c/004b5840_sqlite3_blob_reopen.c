
undefined8 sqlite3_blob_reopen(long param_1,undefined8 param_2)

{
  long lVar1;
  int iVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  long local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_1 == 0) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x175a6,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = 0x15;
LAB_004b5891:
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      return uVar3;
    }
  }
  else {
    lVar1 = *(long *)(param_1 + 0x20);
    if (*(long *)(param_1 + 0x18) == 0) {
      iVar2 = 4;
    }
    else {
      *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x38) = 0;
      iVar2 = blobSeekToRow(param_1,param_2,&local_18);
      if (iVar2 == 0) {
        iVar2 = 0;
        uVar3 = 0;
        if (*(char *)(lVar1 + 99) == '\0') goto LAB_004b5891;
      }
      else if (local_18 == 0) {
        sqlite3ErrorWithMsg(lVar1,iVar2,0,0);
      }
      else {
        sqlite3ErrorWithMsg(lVar1,iVar2,&DAT_004b7643);
        sqlite3DbFreeNN(lVar1,local_18);
      }
    }
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      uVar3 = apiHandleError(lVar1,iVar2);
      return uVar3;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

