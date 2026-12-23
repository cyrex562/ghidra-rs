
c_int isspace(c_int c)

{
  return (c_int)((c & 0xffU) == 0x20 || (c - 9U & 0xff) < 5);
}

