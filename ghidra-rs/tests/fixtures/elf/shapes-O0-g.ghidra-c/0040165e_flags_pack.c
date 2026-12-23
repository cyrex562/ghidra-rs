
uint flags_pack(int ready,int mode,int count)

{
  long lVar1;
  long in_FS_OFFSET;
  int count_local;
  int mode_local;
  int ready_local;
  flags f;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  memset(&f,0,4);
  f._1_1_ = 0;
  f._0_1_ = (byte)ready & 1 | ((byte)mode & 7) * '\x02';
  f.count = count;
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (uint)(ushort)((ushort)((count & 0xffff0fffU) << 4) >> 4) * 0x10 + f.ready + f.mode * 2;
}

