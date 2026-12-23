
ulong128 * __cdecl __fixtfti(ulong128 *__return_storage_ptr__,float16 *param_1)

{
  undefined8 uVar1;
  uint uVar2;
  
  uVar1 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
  uVar2 = (ushort)((ulonglong)uVar1 >> 0x30) & 0x7fff;
  if ((0x3ffe < uVar2) && (0xffffff80 < uVar2 - 0x407e)) {
    if (uVar2 < 0x406f) {
      __return_storage_ptr__ =
           (ulong128 *)
           (CONCAT71((int7)((ulonglong)uVar1 >> 8),'o' - (char)((ulonglong)uVar1 >> 0x30)) &
           0xffffffffffff);
    }
    else {
      __return_storage_ptr__ = (ulong128 *)0x0;
    }
  }
  return __return_storage_ptr__;
}

