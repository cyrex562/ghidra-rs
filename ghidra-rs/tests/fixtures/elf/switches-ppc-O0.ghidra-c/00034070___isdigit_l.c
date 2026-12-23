
c_int __isdigit_l(c_int c)

{
  return (c_int)((c - 0x30U & 0xff) < 10);
}

