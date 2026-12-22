
long sqlite3WhereFindTerm
               (undefined8 param_1,undefined4 param_2,undefined4 param_3,ulong param_4,
               ushort param_5)

{
  long lVar1;
  long lVar2;
  long in_FS_OFFSET;
  undefined1 auStack_a8 [120];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = whereScanInit(auStack_a8,param_1,param_2,param_3);
  if (lVar1 == 0) {
    lVar2 = 0;
  }
  else {
    lVar2 = 0;
    do {
      if ((*(ulong *)(lVar1 + 0x28) & param_4) == 0) {
        if ((*(ulong *)(lVar1 + 0x28) == 0) && ((*(ushort *)(lVar1 + 0x14) & param_5 & 0x82) != 0))
        {
          lVar2 = lVar1;
          break;
        }
        if (lVar2 == 0) {
          lVar2 = lVar1;
        }
      }
      lVar1 = whereScanNext(auStack_a8);
    } while (lVar1 != 0);
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar2;
}

