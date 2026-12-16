
c_int __iscntrl_l(c_int c)

{
  return (c_int)((c & 0xffU) < 0x20 || (c & 0xffU) == 0x7f);
}

