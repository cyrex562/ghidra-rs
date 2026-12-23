
float16 * __cdecl __floatunsitf(float16 *__return_storage_ptr__,uint param_1)

{
  int iVar1;
  float16 *in_RAX;
  uint uVar2;
  
  uVar2 = (uint)__return_storage_ptr__;
  if (uVar2 == 0) {
    return in_RAX;
  }
  iVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  return (float16 *)
         (((ulonglong)__return_storage_ptr__ & 0xffffffff) << (0x70U - (char)iVar1 & 0x3f) ^
         0x1000000000000);
}

