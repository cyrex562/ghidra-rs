
c_int __isprint_l(c_int c)

{
  return (c_int)((c - 0x20U & 0xff) < 0x5f);
}

