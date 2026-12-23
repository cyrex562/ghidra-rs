
uint flags_pack(int ready,int mode,int count)

{
  return (ready & 1U) + (mode & 7U) * 2 + (count & 0xfffU) * 0x10;
}

