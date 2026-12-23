
c_int ffs(c_int i)

{
  return 0x20 - (int)LZCOUNT(i);
}

