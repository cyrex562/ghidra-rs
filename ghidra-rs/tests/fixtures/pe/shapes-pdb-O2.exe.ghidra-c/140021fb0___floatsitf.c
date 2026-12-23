
float16 * __cdecl __floatsitf(float16 *__return_storage_ptr__,int param_1)

{
  int iVar1;
  uint uVar2;
  float16 *in_RAX;
  uint uVar3;
  
  uVar3 = (uint)__return_storage_ptr__;
  if (uVar3 == 0) {
    return in_RAX;
  }
  uVar2 = -uVar3;
  if ((int)-uVar3 < 0) {
    uVar2 = uVar3;
  }
  iVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  return (float16 *)0x0;
}

