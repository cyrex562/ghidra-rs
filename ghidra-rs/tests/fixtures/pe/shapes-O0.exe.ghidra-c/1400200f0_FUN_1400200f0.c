
bool FUN_1400200f0(longlong *param_1,longlong *param_2)

{
  return (0x7fff000000000000 < (param_2[1] & 0x7fffffffffffffffU) ||
         0x7fff000000000000 - (param_2[1] & 0x7fffffffffffffffU) < (ulonglong)(*param_2 != 0)) ||
         (0x7fff000000000000 < (param_1[1] & 0x7fffffffffffffffU) ||
         0x7fff000000000000 - (param_1[1] & 0x7fffffffffffffffU) < (ulonglong)(*param_1 != 0));
}

