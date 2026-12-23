
ulong128 * __cdecl __lshrti3(ulong128 *__return_storage_ptr__,ulong128 *param_1,int param_2)

{
  ulong128 *puVar1;
  
  puVar1 = *(ulong128 **)((longlong)__return_storage_ptr__ + 8);
  if ((int)param_1 < 0x40) {
    if ((int)param_1 != 0) {
      puVar1 = (ulong128 *)((ulonglong)puVar1 >> ((byte)param_1 & 0x3f));
    }
  }
  else {
    puVar1 = (ulong128 *)0x0;
  }
  return puVar1;
}

