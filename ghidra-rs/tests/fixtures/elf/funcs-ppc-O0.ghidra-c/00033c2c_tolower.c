
c_int tolower(c_int c)

{
  return (uint)((c - 0x41U & 0xff) < 0x1a) << 5 | c & 0xffU;
}

