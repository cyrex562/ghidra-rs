
c_int __isblank_l(c_int c)

{
  return (c_int)((ulonglong)(LZCOUNT(c ^ 0x20) | LZCOUNT(c ^ 9)) >> 5);
}

