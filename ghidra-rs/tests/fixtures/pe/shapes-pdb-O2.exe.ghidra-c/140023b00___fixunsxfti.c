
ulong128 * __cdecl __fixunsxfti(ulong128 *__return_storage_ptr__,float10 *param_1)

{
  ushort uVar1;
  ulong128 *puVar2;
  uint uVar3;
  
  uVar1 = *(ushort *)((longlong)__return_storage_ptr__ + 8);
  puVar2 = (ulong128 *)(longlong)(short)uVar1;
  uVar3 = (int)(short)uVar1 & 0x7fff;
  if ((0x3ffe < uVar3 && -1 < (longlong)puVar2) && (0xffffff7f < uVar3 - 0x407f)) {
    puVar2 = (ulong128 *)(ulonglong)uVar1;
    if (0x403d < uVar3) {
      puVar2 = (ulong128 *)(ulonglong)CONCAT11((char)(uVar1 >> 8),(char)uVar1 + 'B');
    }
  }
  return puVar2;
}

