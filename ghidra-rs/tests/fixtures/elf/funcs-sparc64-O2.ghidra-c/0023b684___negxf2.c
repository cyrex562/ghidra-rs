
/* WARNING: Removing unreachable block (ram,0x0023b684) */
/* WARNING: Removing unreachable block (ram,0x0023b698) */

undefined8 * __negxf2(undefined8 *param_1,undefined8 param_2,ushort param_3)

{
  *(ushort *)(param_1 + 1) = param_3 ^ 0x8000;
  *param_1 = param_2;
  return param_1;
}

