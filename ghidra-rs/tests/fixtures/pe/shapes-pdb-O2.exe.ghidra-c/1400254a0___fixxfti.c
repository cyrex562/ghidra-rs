
ulong128 * __cdecl __fixxfti(ulong128 *__return_storage_ptr__,float10 *param_1)

{
  short sVar1;
  byte bVar2;
  uint uVar3;
  ulong128 *puVar4;
  byte bVar5;
  ulong128 *puVar6;
  
  sVar1 = *(short *)((longlong)__return_storage_ptr__ + 8);
  uVar3 = (int)sVar1 & 0x7fff;
  if (uVar3 < 0x3fff) {
    puVar4 = (ulong128 *)0x0;
  }
  else if (uVar3 - 0x407e < 0xffffff81) {
    puVar4 = (ulong128 *)-(ulonglong)(-1 < sVar1);
  }
  else {
    if (uVar3 < 0x403e) {
      bVar2 = 0x3e - (char)sVar1;
      bVar5 = bVar2 & 0x3f;
      puVar6 = (ulong128 *)((ulonglong)*__return_storage_ptr__ >> bVar5 | 0L << 0x40 - bVar5);
      if ((bVar2 & 0x40) != 0) {
        puVar6 = (ulong128 *)0x0;
      }
    }
    else {
      bVar5 = (char)sVar1 + 0x42;
      puVar6 = (ulong128 *)((ulonglong)*__return_storage_ptr__ << (bVar5 & 0x3f));
      if ((bVar5 & 0x40) != 0) {
        puVar6 = (ulong128 *)0x0;
      }
    }
    puVar4 = (ulong128 *)-(longlong)puVar6;
    if (-1 < sVar1) {
      puVar4 = puVar6;
    }
  }
  return puVar4;
}

