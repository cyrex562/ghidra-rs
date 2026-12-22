
undefined8 sqlite3_uri_int64(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  long in_FS_OFFSET;
  undefined8 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = sqlite3_uri_parameter();
  if ((lVar2 != 0) && (iVar1 = sqlite3DecOrHexToI64(lVar2,&local_18), iVar1 == 0)) {
    param_3 = local_18;
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_3;
}

