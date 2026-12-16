
c_int __toupper_l(c_int c)

{
  return (uint)((c - 0x61U & 0xff) < 0x1a) << 5 ^ c & 0xffU;
}

