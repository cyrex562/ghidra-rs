
c_int __isgraph_l(c_int c)

{
  return (c_int)((c - 0x21U & 0xff) < 0x5e);
}

