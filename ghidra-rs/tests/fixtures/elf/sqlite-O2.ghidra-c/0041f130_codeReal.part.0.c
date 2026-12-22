
void codeReal_part_0(undefined8 param_1,char *param_2,int param_3,undefined4 param_4)

{
  size_t sVar1;
  long in_FS_OFFSET;
  ulong local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  sVar1 = strlen(param_2);
  sqlite3AtoF(param_2,&local_38,(uint)sVar1 & 0x3fffffff,1);
  if (param_3 != 0) {
    local_38 = local_38 ^ 0x8000000000000000;
  }
  sqlite3VdbeAddOp4Dup8_constprop_0_isra_0(param_1,0x98,param_4,&local_38,0xfffffff3);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

