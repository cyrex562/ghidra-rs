
undefined8 findBtree(undefined8 param_1,long param_2,undefined8 param_3)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  long *plVar5;
  long in_FS_OFFSET;
  byte bVar6;
  long local_1b8;
  long local_1b0;
  undefined4 local_1a0;
  long local_20;
  
  bVar6 = 0;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = sqlite3FindDbName(param_2,param_3);
  if (iVar1 == 1) {
    plVar5 = &local_1b8;
    for (lVar4 = 0x32; lVar4 != 0; lVar4 = lVar4 + -1) {
      *plVar5 = 0;
      plVar5 = plVar5 + (ulong)bVar6 * -2 + 1;
    }
    local_1b8 = param_2;
    iVar2 = sqlite3OpenTempDatabase(&local_1b8);
    lVar4 = local_1b0;
    if (iVar2 != 0) {
      sqlite3ErrorWithMsg(param_1,local_1a0,&DAT_004b7643);
      if (lVar4 == 0) {
        local_1b0 = 0;
        sqlite3ParserReset(&local_1b8);
        uVar3 = 0;
      }
      else {
        sqlite3DbFreeNN(param_1,lVar4);
        sqlite3ParserReset(&local_1b8);
        uVar3 = 0;
      }
      goto LAB_004693b2;
    }
    if (local_1b0 == 0) {
      sqlite3ParserReset(&local_1b8);
    }
    else {
      sqlite3DbFreeNN(param_1,local_1b0);
      sqlite3ParserReset(&local_1b8);
    }
  }
  else if (iVar1 < 0) {
    sqlite3ErrorWithMsg(param_1,1,"unknown database %s",param_3);
    uVar3 = 0;
    goto LAB_004693b2;
  }
  uVar3 = *(undefined8 *)((long)iVar1 * 0x20 + *(long *)(param_2 + 0x20) + 8);
LAB_004693b2:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

