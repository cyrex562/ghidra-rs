
ulong128 * __cdecl __negti2(ulong128 *__return_storage_ptr__,ulong128 *param_1)

{
  return (ulong128 *)
         (-(ulonglong)((longlong)*__return_storage_ptr__ != 0) -
         *(longlong *)((longlong)__return_storage_ptr__ + 8));
}

