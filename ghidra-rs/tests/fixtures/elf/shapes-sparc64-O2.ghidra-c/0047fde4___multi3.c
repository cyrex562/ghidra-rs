
/* WARNING: Removing unreachable block (ram,0x0047fde4) */
/* WARNING: Removing unreachable block (ram,0x0047fe44) */

longlong __multi3(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  
  uVar1 = ((param_4 & 0xffffffff) * (param_2 & 0xffffffff) >> 0x20) +
          (param_4 & 0xffffffff) * (param_2 >> 0x20);
  return param_3 * param_2 + param_1 * param_4 + (param_4 >> 0x20) * (param_2 >> 0x20) +
         (uVar1 >> 0x20) +
         ((uVar1 & 0xffffffff) + (param_4 >> 0x20) * (param_2 & 0xffffffff) >> 0x20);
}

