
c_int __islower_l(c_int c)

{
  return (c_int)((c - 0x61U & 0xff) < 0x1a);
}

