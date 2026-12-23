
uint union_swap(uint v)

{
  undefined1 uVar1;
  undefined1 uVar2;
  long in_FS_OFFSET;
  uint v_local;
  uchar t;
  word w;
  
  w.b[0] = (uchar)v;
  uVar1 = w.b[0];
  w.b[3] = (uchar)(v >> 0x18);
  w.b[1] = (uchar)(v >> 8);
  uVar2 = w.b[1];
  w.b[2] = (uchar)(v >> 0x10);
  w.b[1] = w.b[2];
  w.b[0] = w.b[3];
  w.b[2] = uVar2;
  w.b[3] = uVar1;
  if (*(long *)(in_FS_OFFSET + 0x28) != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return w.u;
}

