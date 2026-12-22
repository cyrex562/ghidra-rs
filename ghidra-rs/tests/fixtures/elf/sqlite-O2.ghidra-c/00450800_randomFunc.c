
void randomFunc(long *param_1)

{
  ulong *puVar1;
  int iVar2;
  long in_FS_OFFSET;
  ulong local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  iVar2 = sqlite3_initialize();
  if (iVar2 == 0) {
    sqlite3_randomness_part_0(8,&local_18);
  }
  if ((long)local_18 < 0) {
    local_18 = -(local_18 & 0x7fffffffffffffff);
  }
  puVar1 = (ulong *)*param_1;
  if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
    *puVar1 = local_18;
    *(undefined2 *)(puVar1 + 1) = 4;
    if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
  else if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    vdbeReleaseAndSetInt64();
    return;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

