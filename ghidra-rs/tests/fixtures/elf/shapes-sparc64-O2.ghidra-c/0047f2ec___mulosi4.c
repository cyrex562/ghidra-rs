
/* WARNING: Removing unreachable block (ram,0x0047f2ec) */
/* WARNING: Removing unreachable block (ram,0x0047f31c) */

longlong __mulosi4(longlong param_1,longlong param_2,uint *param_3)

{
  *param_3 = (uint)(param_2 * param_1 - 0x80000000U < 0xffffffff00000000);
  return (longlong)(int)(param_2 * param_1);
}

