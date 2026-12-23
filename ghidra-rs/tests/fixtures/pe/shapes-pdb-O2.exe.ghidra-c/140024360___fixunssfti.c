
ulong128 * __cdecl __fixunssfti(ulong128 *__return_storage_ptr__,float param_1)

{
  ulong128 *puVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint in_XMM0_Da;
  
  uVar5 = in_XMM0_Da >> 0x17 & 0xff;
  puVar1 = (ulong128 *)0x0;
  if ((0x7e < uVar5 && -1 < (int)in_XMM0_Da) &&
     (puVar1 = (ulong128 *)0xffffffffffffffff, uVar5 != 0xff)) {
    uVar4 = in_XMM0_Da & 0x7fffff | 0x800000;
    cVar2 = (char)(in_XMM0_Da >> 0x17);
    if (uVar5 < 0x96) {
      puVar1 = (ulong128 *)(ulonglong)(uVar4 >> (0x16U - cVar2 & 0x1f));
    }
    else {
      bVar3 = cVar2 + 0x6a;
      puVar1 = (ulong128 *)((ulonglong)uVar4 << (bVar3 & 0x3f));
      if ((bVar3 & 0x40) != 0) {
        puVar1 = (ulong128 *)0x0;
      }
    }
  }
  return puVar1;
}

