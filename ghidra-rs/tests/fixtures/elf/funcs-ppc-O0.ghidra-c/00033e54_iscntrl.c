
c_int iscntrl(c_int c)

{
  return (c_int)((c & 0xffU) < 0x20 || (c & 0xffU) == 0x7f);
}

