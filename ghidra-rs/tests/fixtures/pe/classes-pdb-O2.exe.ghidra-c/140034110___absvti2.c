
ulong128 * __cdecl __absvti2(ulong128 *__return_storage_ptr__,ulong128 *param_1)

{
  code *pcVar1;
  ulong128 *puVar2;
  ulonglong uVar3;
  
  uVar3 = (longlong)*(ulonglong *)((longlong)__return_storage_ptr__ + 8) >> 0x3f;
  puVar2 = (ulong128 *)
           (((*(ulonglong *)((longlong)__return_storage_ptr__ + 8) ^ uVar3) - uVar3) -
           (ulonglong)(((ulonglong)*__return_storage_ptr__ ^ uVar3) < uVar3));
  if ((longlong)puVar2 < 0) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  return puVar2;
}

