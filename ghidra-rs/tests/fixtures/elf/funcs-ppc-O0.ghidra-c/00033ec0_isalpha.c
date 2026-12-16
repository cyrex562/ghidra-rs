
c_int isalpha(c_int c)

{
  return (c_int)(((c & 0xdfU) - 0x41 & 0xff) < 0x1a);
}

