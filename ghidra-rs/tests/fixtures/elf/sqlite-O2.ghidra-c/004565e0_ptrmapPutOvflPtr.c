
void ptrmapPutOvflPtr(long param_1,long param_2,ulong param_3,int *param_4)

{
  uint uVar1;
  long in_FS_OFFSET;
  undefined1 auStack_48 [16];
  uint local_38;
  ushort local_34;
  ushort local_32;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (*param_4 == 0) {
    (**(code **)(param_1 + 0x80))(param_1,param_3,auStack_48);
    if (local_34 < local_38) {
      if ((*(ulong *)(param_2 + 0x58) < param_3) ||
         (local_34 + param_3 <= *(ulong *)(param_2 + 0x58))) {
        uVar1 = *(uint *)((param_3 - 4) + (ulong)local_32);
        ptrmapPut(*(undefined8 *)(param_1 + 0x48),
                  uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18,3,
                  *(undefined4 *)(param_1 + 4),param_4);
      }
      else {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x105a9,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        *param_4 = 0xb;
      }
    }
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

