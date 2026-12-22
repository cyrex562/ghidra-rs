
/* WARNING: Removing unreachable block (ram,0x00480a68) */
/* WARNING: Removing unreachable block (ram,0x00480ab8) */
/* WARNING: Removing unreachable block (ram,0x00480a88) */

longlong __ashrti3(longlong param_1,undefined8 param_2,int param_3)

{
  if (0x3f < param_3) {
    return param_1 >> 0x3f;
  }
  if (param_3 != 0) {
    param_1 = param_1 >> ((byte)param_3 & 0x3f);
  }
  return param_1;
}

