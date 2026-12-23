
ulong128 * __cdecl __fixunstfti(ulong128 *__return_storage_ptr__,float16 *param_1)

{
  longlong lVar1;
  uint uVar2;
  
  lVar1 = *(longlong *)((longlong)__return_storage_ptr__ + 8);
  uVar2 = (ushort)((ulonglong)lVar1 >> 0x30) & 0x7fff;
  if ((0x3ffe < uVar2 && -1 < lVar1) && (0xffffff7f < uVar2 - 0x407f)) {
    if (uVar2 < 0x406f) {
      __return_storage_ptr__ =
           (ulong128 *)CONCAT71(0xffffffffff,'o' - (char)((ulonglong)lVar1 >> 0x30));
    }
    else {
      __return_storage_ptr__ = (ulong128 *)0x0;
    }
  }
  return __return_storage_ptr__;
}

