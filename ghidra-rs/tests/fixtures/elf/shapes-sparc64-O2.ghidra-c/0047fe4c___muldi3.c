
/* WARNING: Removing unreachable block (ram,0x0047fe4c) */
/* WARNING: Removing unreachable block (ram,0x0047fec8) */

longlong __muldi3(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar1 = (param_2 & 0xffff) * (param_1 & 0xffff);
  uVar2 = (param_1 & 0xffffffff) >> 0x10;
  uVar4 = (uVar1 >> 0x10) + (param_2 & 0xffff) * uVar2;
  uVar5 = (param_2 & 0xffffffff) >> 0x10;
  uVar3 = (uVar4 & 0xffff) + uVar5 * (param_1 & 0xffff);
  return ((param_2 >> 0x20) * param_1 + (param_1 >> 0x20) * param_2 << 0x20 |
         uVar3 * 0x10000 & 0xffffffff | uVar1 & 0xffff) +
         (((uVar4 & 0xffffffff) >> 0x10) + uVar5 * uVar2 + ((uVar3 & 0xffffffff) >> 0x10) << 0x20);
}

