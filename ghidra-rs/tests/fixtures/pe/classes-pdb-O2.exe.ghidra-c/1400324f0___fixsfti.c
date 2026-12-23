
ulong128 * __cdecl __fixsfti(ulong128 *__return_storage_ptr__,float param_1)

{
  ulong128 *puVar1;
  char cVar2;
  byte bVar3;
  uint uVar4;
  ulong128 *puVar5;
  uint uVar6;
  uint in_XMM0_Da;
  
  uVar6 = in_XMM0_Da >> 0x17 & 0xff;
  puVar1 = (ulong128 *)0x0;
  if (0x7e < uVar6) {
    if (uVar6 - 0xfe < 0xffffff81) {
      puVar1 = (ulong128 *)-(ulonglong)(-1 < (int)in_XMM0_Da);
    }
    else {
      uVar4 = in_XMM0_Da & 0x7fffff | 0x800000;
      cVar2 = (char)(in_XMM0_Da >> 0x17);
      if (uVar6 < 0x96) {
        puVar5 = (ulong128 *)(ulonglong)(uVar4 >> (0x16U - cVar2 & 0x1f));
      }
      else {
        bVar3 = cVar2 + 0x6a;
        puVar5 = (ulong128 *)((ulonglong)uVar4 << (bVar3 & 0x3f));
        if ((bVar3 & 0x40) != 0) {
          puVar5 = (ulong128 *)0x0;
        }
      }
      puVar1 = (ulong128 *)-(longlong)puVar5;
      if (-1 < (int)in_XMM0_Da) {
        puVar1 = puVar5;
      }
    }
  }
  return puVar1;
}

