
c_int abs(c_int a)

{
  return (a ^ a >> 0x1f) - (a >> 0x1f);
}

