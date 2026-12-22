
undefined8 main(int param_1,long param_2)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  undefined8 local_40;
  undefined8 local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_40 = 0;
  iVar1 = sqlite3_open(":memory:",&local_40);
  if (iVar1 == 0) {
    uVar3 = 0;
    if (1 < param_1) {
      puVar2 = (undefined8 *)(param_2 + 8);
      do {
        local_38 = 0;
        iVar1 = sqlite3_exec(local_40,*puVar2,print_row,0,&local_38);
        if (iVar1 != 0) {
          __fprintf_chk(stderr,2,"error: %s\n",local_38);
          sqlite3_free(local_38);
          sqlite3_close(local_40);
          goto LAB_0040266a;
        }
        puVar2 = puVar2 + 1;
      } while (puVar2 != (undefined8 *)(param_2 + 0x10 + (ulong)(param_1 - 2) * 8));
    }
    sqlite3_close(local_40);
  }
  else {
    uVar3 = sqlite3_errmsg(local_40);
    __fprintf_chk(stderr,2,"open: %s\n",uVar3);
LAB_0040266a:
    uVar3 = 1;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

