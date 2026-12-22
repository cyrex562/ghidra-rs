
/* WARNING: Removing unreachable block (ram,0x0048134c) */
/* WARNING: Removing unreachable block (ram,0x004813b4) */

uint __parityti2(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  
  uVar1 = (param_1 ^ param_2) >> 0x20 ^ param_1 ^ param_2;
  uVar1 = uVar1 >> 0x10 ^ uVar1;
  uVar1 = uVar1 >> 8 ^ uVar1;
  return 0x6996U >> (((byte)(uVar1 >> 4) ^ (byte)uVar1) & 0xf) & 1;
}

