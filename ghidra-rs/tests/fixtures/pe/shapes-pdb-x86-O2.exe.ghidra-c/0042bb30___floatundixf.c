
float10 * __cdecl __floatundixf(float10 *__return_storage_ptr__,ulong64 param_1)

{
  int iVar1;
  byte bVar2;
  int iVar3;
  float10 *in_stack_00000008;
  float10 *local_20;
  int local_1c [4];
  
  if (__return_storage_ptr__ != (float10 *)0x0 || in_stack_00000008 != (float10 *)0x0) {
    iVar3 = 0x1f;
    if (__return_storage_ptr__ != (float10 *)0x0) {
      for (; (uint)__return_storage_ptr__ >> iVar3 == 0; iVar3 = iVar3 + -1) {
      }
    }
    iVar1 = 0x1f;
    if (in_stack_00000008 != (float10 *)0x0) {
      for (; (uint)in_stack_00000008 >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    local_20 = __return_storage_ptr__;
    local_1c[2] = 0;
    local_1c[1] = 0;
    bVar2 = (byte)iVar3 ^ 0x1f | 0x20;
    if (in_stack_00000008 != (float10 *)0x0) {
      bVar2 = (byte)iVar1 ^ 0x1f;
    }
    iVar3 = (int)(char)-(bVar2 >> 3 & 0xc);
    in_stack_00000008 =
         (float10 *)
         (*(int *)((int)local_1c + iVar3) << (bVar2 & 0x1f) |
          *(uint *)((int)local_1c + iVar3 + -4) >> 0x20 - (bVar2 & 0x1f) | 0x80000000);
  }
  return in_stack_00000008;
}

