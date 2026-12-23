
ulong128 __bswapti2(ulong128 param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar2 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar2 = (uVar2 & 0xff00ff00ff00ff00) >> 8 | (uVar2 & 0xff00ff00ff00ff) << 8;
  uVar2 = (uVar2 & 0xffff0000ffff0000) >> 0x10 | (uVar2 & 0xffff0000ffff) << 0x10;
  uVar1 = ((ulonglong)param_1 & 0xff00ff00ff00ff00) >> 8 |
          ((ulonglong)param_1 & 0xff00ff00ff00ff) << 8;
  uVar1 = (uVar1 & 0xffff0000ffff0000) >> 0x10 | (uVar1 & 0xffff0000ffff) << 0x10;
  return CONCAT88(uVar1 >> 0x20 | uVar1 << 0x20,uVar2 >> 0x20 | uVar2 << 0x20);
}

