
c_int __isxdigit_l(c_int c)

{
  return (c_int)((c - 0x30U & 0xff) < 10 || ((c & 0xdfU) - 0x41 & 0xff) < 6);
}

