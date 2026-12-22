
/* WARNING: Removing unreachable block (ram,0x00461fd4) */
/* WARNING: Removing unreachable block (ram,0x00461fe8) */

undefined8 * __fabsx(undefined8 *param_1,undefined8 param_2,ushort param_3)

{
  *(ushort *)(param_1 + 1) = param_3 & 0x7fff;
  *param_1 = param_2;
  return param_1;
}

