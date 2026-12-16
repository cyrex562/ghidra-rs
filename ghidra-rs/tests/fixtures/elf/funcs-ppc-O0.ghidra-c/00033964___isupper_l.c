
c_int __isupper_l(c_int c)

{
  return (c_int)((c - 0x41U & 0xff) < 0x1a);
}

