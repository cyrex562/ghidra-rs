
float16 * __cdecl __extendxftf2(float16 *__return_storage_ptr__,float10 param_1)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint in_stack_00000008;
  
  uVar4 = param_1._4_2_ & 0x7fff;
  if ((in_stack_00000008 == 0 && param_1._0_4_ == 0) && uVar4 == 0) {
    iVar1 = 0;
    uVar2 = 0;
    uVar3 = 0;
  }
  else if (uVar4 == 0x7fff) {
    uVar2 = param_1._0_4_ << 0x11 | in_stack_00000008 >> 0xf;
    iVar1 = in_stack_00000008 << 0x11;
    uVar3 = param_1._0_4_ >> 0xf | 0x7fff0000;
  }
  else {
    if ((int)param_1._0_4_ < 0) {
      uVar2 = param_1._0_4_ << 0x11 | in_stack_00000008 >> 0xf;
      uVar3 = (uint)uVar4 << 0x10 | (param_1._0_4_ & 0x7fff8000) >> 0xf;
    }
    else {
      uVar2 = param_1._0_4_ << 0x11 | in_stack_00000008 >> 0xf;
      uVar3 = (param_1._0_4_ & 0x7fff8000) >> 0xf;
    }
    iVar1 = in_stack_00000008 << 0x11;
  }
  *(int *)((int)__return_storage_ptr__ + 4) = iVar1;
  *(uint *)((int)__return_storage_ptr__ + 8) = uVar2;
  *(uint *)((int)__return_storage_ptr__ + 0xc) = (param_1._4_2_ & 0x8000) << 0x10 | uVar3;
  *(undefined4 *)__return_storage_ptr__ = 0;
  return __return_storage_ptr__;
}

