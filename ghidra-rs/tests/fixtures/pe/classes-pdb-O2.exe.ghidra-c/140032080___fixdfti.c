
ulong128 * __cdecl __fixdfti(ulong128 *__return_storage_ptr__,double param_1)

{
  ulong128 *puVar1;
  char cVar2;
  byte bVar3;
  ulonglong uVar4;
  ulong128 *puVar5;
  uint uVar6;
  ulonglong in_XMM0_Qa;
  
  uVar6 = (uint)(in_XMM0_Qa >> 0x34) & 0x7ff;
  puVar1 = (ulong128 *)0x0;
  if (0x3fe < uVar6) {
    if (uVar6 - 0x47e < 0xffffff81) {
      puVar1 = (ulong128 *)-(ulonglong)(-1 < (longlong)in_XMM0_Qa);
    }
    else {
      uVar4 = (in_XMM0_Qa & 0xfffffffffffff) + 0x10000000000000;
      cVar2 = (char)(in_XMM0_Qa >> 0x34);
      if (uVar6 < 0x433) {
        puVar5 = (ulong128 *)(uVar4 >> (0x33U - cVar2 & 0x3f));
      }
      else {
        bVar3 = cVar2 + 0x4d;
        puVar5 = (ulong128 *)(uVar4 << (bVar3 & 0x3f));
        if ((bVar3 & 0x40) != 0) {
          puVar5 = (ulong128 *)0x0;
        }
      }
      puVar1 = (ulong128 *)-(longlong)puVar5;
      if (-1 < (longlong)in_XMM0_Qa) {
        puVar1 = puVar5;
      }
    }
  }
  return puVar1;
}

