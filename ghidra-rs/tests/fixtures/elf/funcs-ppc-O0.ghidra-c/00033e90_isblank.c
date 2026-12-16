
c_int isblank(c_int c)

{
  return (c_int)((ulonglong)(LZCOUNT(c ^ 0x20) | LZCOUNT(c ^ 9)) >> 5);
}

