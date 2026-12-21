
short flags_pack(byte param_1,byte param_2,short param_3)

{
  long in_FS_OFFSET;
  ushort local_14 [2];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  memset(local_14,0,4);
  local_14[0] = (ushort)(byte)(param_1 & 1 | (param_2 & 7) * '\x02');
  local_14[0] = local_14[0] | param_3 << 4;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_3 * 0x10 + (ushort)((byte)local_14[0] & 1) + (ushort)((byte)local_14[0] >> 1 & 7) * 2
  ;
}

