
c_int isascii(c_int c)

{
  return (uint)((~(ulonglong)(uint)c & 0xffffffff) >> 7) & 1;
}

