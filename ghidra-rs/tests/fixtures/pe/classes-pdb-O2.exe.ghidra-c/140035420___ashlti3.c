
ulong128 * __cdecl __ashlti3(ulong128 *__return_storage_ptr__,ulong128 *param_1,int param_2)

{
  byte bVar1;
  ulong128 *puVar2;
  
  bVar1 = (byte)param_1;
  if ((int)param_1 < 0x40) {
    puVar2 = *(ulong128 **)((longlong)__return_storage_ptr__ + 8);
    if ((int)param_1 != 0) {
      puVar2 = (ulong128 *)
               ((longlong)puVar2 << (bVar1 & 0x3f) |
               (ulonglong)*__return_storage_ptr__ >> (-bVar1 & 0x3f));
    }
  }
  else {
    puVar2 = (ulong128 *)((ulonglong)*__return_storage_ptr__ << (bVar1 & 0x3f));
  }
  return puVar2;
}

